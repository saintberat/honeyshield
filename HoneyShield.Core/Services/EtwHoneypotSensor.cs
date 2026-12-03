using System.Collections.Concurrent;
using HoneyShield.Core.Models;
using HoneyShield.Core.Native;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace HoneyShield.Core.Services;

public sealed record RawHoneypotEtwHit(
    DateTime TimestampUtc,
    int ProcessId,
    string ProcessName,
    string HoneypotPath,
    HoneypotAccessOperation Operation);

internal sealed record ProcessKernelFileRecord(
    int EventId,
    int ProcessId,
    string? ProcessName,
    ulong FileObject,
    ulong FileKey,
    string? RawFileName,
    uint? CreateOptions,
    DateTime TimestampUtc,
    bool IsRundown = false);

public sealed class EtwHoneypotSensor : IDisposable
{
    public const string SessionName = "HoneyShield-ETW-Monitor";

    private static readonly Guid KernelFileProviderGuid = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    private static readonly Guid KernelProcessProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");

    private const ulong KernelFileKeywords = 0x1FB0UL;

    private const ulong KernelProcessKeywords = 0x0010UL;

    private const uint FileDirectoryFileFlag = 0x00000001;

    private readonly HoneypotManager _honeypotManager;
    private readonly ProcessInspector _processInspector;
    private readonly DevicePathMapper _pathMapper;
    private readonly int _selfPid = Environment.ProcessId;

    private readonly ConcurrentDictionary<ulong, string> _fileObjectToPath = new();
    private readonly ConcurrentDictionary<ulong, string> _fileKeyToPath = new();
    private readonly ConcurrentDictionary<(int Pid, string Path), (DateTime TimeUtc, HoneypotAccessOperation Op)> _recentHits = new();

    private TraceEventSession? _session;
    private ETWTraceEventSource? _source;
    private Task? _processingTask;
    private CancellationTokenSource? _cts;

    public event Action<RawHoneypotEtwHit>? HoneypotTouched;
    public event Action<string>? DiagnosticMessage;
    public event Action<bool>? RunningStateChanged;

    public bool IsRunning { get; private set; }

    public EtwHoneypotSensor(
        HoneypotManager honeypotManager,
        ProcessInspector processInspector,
        DevicePathMapper? pathMapper = null)
    {
        _honeypotManager = honeypotManager;
        _processInspector = processInspector;
        _pathMapper = pathMapper ?? new DevicePathMapper();
    }

    public void Start()
    {
        if (IsRunning)
            return;

        if (!TraceEventSession.IsElevated().GetValueOrDefault(false))
        {
            throw new UnauthorizedAccessException("Gerçek zamanlı ETW çekirdek dosya izlemesi için Yönetici (Administrator) yetkisi gereklidir.");
        }

        _cts = new CancellationTokenSource();
        _session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create)
        {
            StopOnDispose = true
        };

        _session.EnableProvider(
            KernelProcessProviderGuid,
            TraceEventLevel.Informational,
            KernelProcessKeywords);

        _session.EnableProvider(
            KernelFileProviderGuid,
            TraceEventLevel.Informational,
            KernelFileKeywords);

        _source = new ETWTraceEventSource(SessionName, TraceEventSourceType.Session);
        _source.Dynamic.All += OnDynamicEvent;

        int seededHandles = SeedPreExistingOpenHandles();
        try
        {
            _session.CaptureState(KernelFileProviderGuid, KernelFileKeywords, 0, null);
        }
        catch
        {

        }

        IsRunning = true;
        RunningStateChanged?.Invoke(true);
        DiagnosticMessage?.Invoke(seededHandles > 0
            ? $"ETW oturumu başlatıldı ({SessionName}; {seededHandles} önceden açık yem handle eşlendi)."
            : $"ETW oturumu başlatıldı ({SessionName}).");

        _processingTask = Task.Run(() =>
        {
            try
            {
                _source.Process();
            }
            catch (Exception ex) when (!_cts.IsCancellationRequested)
            {
                DiagnosticMessage?.Invoke($"ETW akışı sonlandı: {ex.Message}");
            }
            finally
            {
                IsRunning = false;
                RunningStateChanged?.Invoke(false);
            }
        }, _cts.Token);
    }

    public void Stop()
    {
        if (!IsRunning && _session is null)
            return;

        try
        {
            _cts?.Cancel();
            _source?.StopProcessing();
            _session?.Stop(noThrow: true);
            _processingTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {

        }
        finally
        {
            _source?.Dispose();
            _source = null;
            _session?.Dispose();
            _session = null;
            _cts?.Dispose();
            _cts = null;
            _fileObjectToPath.Clear();
            _fileKeyToPath.Clear();
            IsRunning = false;
            RunningStateChanged?.Invoke(false);
        }
    }

    private void OnDynamicEvent(TraceEvent data)
    {
        if (data.ProviderGuid == KernelProcessProviderGuid)
        {
            HandleKernelProcessEvent(data);
            return;
        }

        if (data.ProviderGuid == KernelFileProviderGuid)
        {
            HandleKernelFileEvent(data);
        }
    }

    private void HandleKernelProcessEvent(TraceEvent data)
    {
        int eventId = (int)data.ID;
        if (eventId == 1)
        {
            int pid = TryGetIntPayload(data, "ProcessID") ?? data.ProcessID;
            int ppid = TryGetIntPayload(data, "ParentProcessID") ?? 0;
            string? image = TryGetStringPayload(data, "ImageName") ?? TryGetStringPayload(data, "ImageFileName");
            string? cmd = TryGetStringPayload(data, "CommandLine");
            _processInspector.RecordProcessStart(pid, ppid, image, cmd);
        }
        else if (eventId == 2)
        {
            int pid = TryGetIntPayload(data, "ProcessID") ?? data.ProcessID;
            _processInspector.RecordProcessStop(pid);
        }
    }

    internal int SeedPreExistingOpenHandles(Func<IReadOnlyList<(ulong FileObject, string Path)>>? enumerator = null)
    {
        IReadOnlyList<(ulong FileObject, string Path)> openFiles;
        try
        {
            openFiles = enumerator is not null
                ? enumerator()
                : Win32ProcessNative.EnumerateOpenDiskFileHandles()
                    .Select(static x => (x.FileObject, x.Path))
                    .ToList();
        }
        catch
        {
            return 0;
        }

        int seeded = 0;
        foreach (var (fileObject, rawPath) in openFiles)
        {
            if (fileObject == 0 || string.IsNullOrWhiteSpace(rawPath))
                continue;

            string normalized = _pathMapper.NormalizePath(rawPath);
            if (_honeypotManager.IsNormalizedHoneypotPath(normalized, out var honeypot) && honeypot is not null)
            {
                _fileObjectToPath[fileObject] = honeypot.FilePath;
                seeded++;
            }
        }

        return seeded;
    }

    internal bool TryResolveCachedPath(ulong fileObject, ulong fileKey, out string path)
    {
        if (fileObject != 0 && _fileObjectToPath.TryGetValue(fileObject, out string? byObj))
        {
            path = byObj;
            return true;
        }

        if (fileKey != 0 && _fileKeyToPath.TryGetValue(fileKey, out string? byKey))
        {
            path = byKey;
            return true;
        }

        path = string.Empty;
        return false;
    }

    private void HandleKernelFileEvent(TraceEvent data)
    {
        int eventId = (int)data.ID;
        bool isRundown = eventId == 36
            || (int)data.Opcode == 36
            || (data.EventName?.Contains("Rundown", StringComparison.OrdinalIgnoreCase) ?? false)
            || (data.EventName?.Contains("DCStart", StringComparison.OrdinalIgnoreCase) ?? false);

        var record = new ProcessKernelFileRecord(
            EventId: eventId,
            ProcessId: data.ProcessID,
            ProcessName: data.ProcessName,
            FileObject: TryGetUInt64Payload(data, "FileObject"),
            FileKey: TryGetUInt64Payload(data, "FileKey"),
            RawFileName: TryGetStringPayload(data, "FileName") ?? TryGetStringPayload(data, "FilePath"),
            CreateOptions: TryGetUInt32Payload(data, "CreateOptions"),
            TimestampUtc: data.TimeStamp.ToUniversalTime(),
            IsRundown: isRundown);

        HandleKernelFileRecord(record);
    }

    internal void HandleKernelFileRecord(ProcessKernelFileRecord record)
    {
        int eventId = record.EventId;
        int pid = record.ProcessId;
        ulong fileObject = record.FileObject;
        ulong fileKey = record.FileKey;

        string normalizedPath = !string.IsNullOrWhiteSpace(record.RawFileName)
            ? _pathMapper.NormalizePath(record.RawFileName)
            : string.Empty;

        if (!string.IsNullOrWhiteSpace(normalizedPath))
        {
            if (fileObject != 0)
                _fileObjectToPath[fileObject] = normalizedPath;
            if (fileKey != 0)
                _fileKeyToPath[fileKey] = normalizedPath;

            TrimHandleCachesIfNeeded();
        }
        else
        {
            if (fileObject != 0 && _fileObjectToPath.TryGetValue(fileObject, out string? byObj))
            {
                normalizedPath = byObj;
                if (fileKey != 0)
                    _fileKeyToPath.TryAdd(fileKey, normalizedPath);
            }
            else if (fileKey != 0 && _fileKeyToPath.TryGetValue(fileKey, out string? byKey))
            {
                normalizedPath = byKey;
            }
        }

        if (eventId == 14)
        {
            if (fileObject != 0)
                _fileObjectToPath.TryRemove(fileObject, out _);
            return;
        }

        if (record.IsRundown || eventId is 10 or 11 or 13 or 32 or 36)
            return;

        if (pid <= 4 || pid == _selfPid)
            return;

        if (string.IsNullOrWhiteSpace(normalizedPath))
            return;

        if (!_honeypotManager.IsNormalizedHoneypotPath(normalizedPath, out var honeypot) || honeypot is null)
            return;

        bool isDirectoryOpen = record.CreateOptions.HasValue && (record.CreateOptions.Value & FileDirectoryFileFlag) != 0;
        HoneypotAccessOperation? operation = eventId switch
        {
            12 or 30 => isDirectoryOpen ? null : HoneypotAccessOperation.Open,
            15 => HoneypotAccessOperation.Read,
            16 => HoneypotAccessOperation.Write,
            18 or 26 or 35 => HoneypotAccessOperation.Delete,
            19 or 27 or 28 => HoneypotAccessOperation.Rename,
            _ => null
        };

        if (operation is null)
            return;

        if (!ShouldEmitHit(pid, honeypot.FilePath, operation.Value))
            return;

        HoneypotTouched?.Invoke(new RawHoneypotEtwHit(
            TimestampUtc: record.TimestampUtc,
            ProcessId: pid,
            ProcessName: record.ProcessName ?? string.Empty,
            HoneypotPath: honeypot.FilePath,
            Operation: operation.Value));
    }

    private bool ShouldEmitHit(int pid, string honeypotPath, HoneypotAccessOperation operation)
    {
        DateTime now = DateTime.UtcNow;
        var key = (pid, honeypotPath);

        if (_recentHits.TryGetValue(key, out var previous))
        {
            bool escalated = operation is HoneypotAccessOperation.Write or HoneypotAccessOperation.Delete or HoneypotAccessOperation.Rename
                && previous.Op is HoneypotAccessOperation.Open or HoneypotAccessOperation.Read;

            if (!escalated && (now - previous.TimeUtc).TotalSeconds < 3.0)
                return false;
        }

        _recentHits[key] = (now, operation);

        if (_recentHits.Count > 512)
        {
            DateTime cutoff = now.AddSeconds(-30);
            foreach (var item in _recentHits)
            {
                if (item.Value.TimeUtc < cutoff)
                    _recentHits.TryRemove(item.Key, out _);
            }
        }

        return true;
    }

    private void TrimHandleCachesIfNeeded()
    {
        TrimDictionaryPreservingHoneypots(_fileObjectToPath);
        TrimDictionaryPreservingHoneypots(_fileKeyToPath);
    }

    private void TrimDictionaryPreservingHoneypots(ConcurrentDictionary<ulong, string> cache)
    {
        if (cache.Count <= 32768)
            return;

        int removed = 0;
        foreach (var kvp in cache)
        {
            if (_honeypotManager.IsNormalizedHoneypotPath(kvp.Value, out _))
                continue;

            if (cache.TryRemove(kvp.Key, out _))
            {
                removed++;
                if (cache.Count <= 16384)
                    return;
            }
        }

        if (cache.Count > 32768 && removed == 0)
        {

            foreach (var kvp in cache)
            {
                if (cache.TryRemove(kvp.Key, out _) && cache.Count <= 24576)
                    break;
            }
        }
    }

    private static string? TryGetStringPayload(TraceEvent data, string fieldName)
    {
        try
        {
            int idx = data.PayloadIndex(fieldName);
            if (idx < 0)
                return null;
            return data.PayloadValue(idx)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static int? TryGetIntPayload(TraceEvent data, string fieldName)
    {
        try
        {
            int idx = data.PayloadIndex(fieldName);
            if (idx < 0)
                return null;
            object? val = data.PayloadValue(idx);
            return val is null ? null : Convert.ToInt32(val);
        }
        catch
        {
            return null;
        }
    }

    private static uint? TryGetUInt32Payload(TraceEvent data, string fieldName)
    {
        try
        {
            int idx = data.PayloadIndex(fieldName);
            if (idx < 0)
                return null;
            object? val = data.PayloadValue(idx);
            return val is null ? null : Convert.ToUInt32(val);
        }
        catch
        {
            return null;
        }
    }

    private static ulong TryGetUInt64Payload(TraceEvent data, string fieldName)
    {
        try
        {
            int idx = data.PayloadIndex(fieldName);
            if (idx < 0)
                return 0;
            object? val = data.PayloadValue(idx);
            return val is null ? 0 : Convert.ToUInt64(val);
        }
        catch
        {
            return 0;
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
