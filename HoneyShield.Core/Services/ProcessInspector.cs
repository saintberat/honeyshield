using System.Collections.Concurrent;
using System.Diagnostics;
using HoneyShield.Core.Models;
using HoneyShield.Core.Native;

namespace HoneyShield.Core.Services;

public sealed class ProcessInspector
{
    public sealed record TrackedProcessInfo(
        int Pid,
        int ParentPid,
        string ProcessName,
        string ImagePath,
        string CommandLine,
        DateTime ObservedUtc,
        bool HasExited = false,
        bool SnapshotChecked = false);

    private sealed record BinaryMetadataCacheEntry(
        DateTime LastWriteUtc,
        string Sha256,
        SignatureTrust Trust,
        string SignerSubject);

    private static readonly HashSet<string> InterpreterExeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "python.exe", "pythonw.exe", "node.exe", "bash.exe"
    };

    private static readonly HashSet<string> InteractiveShellOrSystemParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "svchost.exe", "services.exe", "wininit.exe", "userinit.exe",
        "windowsterminal.exe", "wt.exe", "code.exe", "devenv.exe", "rider64.exe",
        "conhost.exe", "openconsole.exe"
    };

    private static readonly HashSet<string> ProtectedSystemProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
        "lsass.exe", "winlogon.exe", "dwm.exe", "svchost.exe", "explorer.exe",
        "msmpeng.exe", "mpdefendercoreservice.exe", "mpdefendercorservice.exe", "searchindexer.exe",
        "searchprotocolhost.exe", "searchfilterhost.exe", "taskmgr.exe"
    };

    private readonly DevicePathMapper _pathMapper;
    private readonly ConcurrentDictionary<int, TrackedProcessInfo> _processCache = new();
    private readonly ConcurrentDictionary<string, BinaryMetadataCacheEntry> _binaryCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, object> _binaryComputeLocks = new(StringComparer.OrdinalIgnoreCase);

    public ProcessInspector(DevicePathMapper? pathMapper = null)
    {
        _pathMapper = pathMapper ?? new DevicePathMapper();
        SeedRunningProcesses();
    }

    public void SeedRunningProcesses()
    {
        var parents = Win32ProcessNative.SnapshotProcessParents();
        foreach (var kvp in parents)
        {
            int pid = kvp.Key;
            int ppid = kvp.Value.ParentPid;
            string exeName = kvp.Value.ExeName;
            string? fullPath = Win32ProcessNative.TryGetProcessImagePath(pid);
            string normalizedPath = _pathMapper.NormalizePath(fullPath);

            _processCache[pid] = new TrackedProcessInfo(
                Pid: pid,
                ParentPid: ppid,
                ProcessName: !string.IsNullOrWhiteSpace(normalizedPath) ? Path.GetFileName(normalizedPath) : exeName,
                ImagePath: normalizedPath,
                CommandLine: string.Empty,
                ObservedUtc: DateTime.UtcNow);
        }
    }

    public void RecordProcessStart(int pid, int parentPid, string? rawImagePath, string? commandLine)
    {
        if (pid <= 0)
            return;

        string normalized = _pathMapper.NormalizePath(rawImagePath);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            normalized = _pathMapper.NormalizePath(Win32ProcessNative.TryGetProcessImagePath(pid));
        }

        string procName = !string.IsNullOrWhiteSpace(normalized)
            ? Path.GetFileName(normalized)
            : string.Empty;

        _processCache[pid] = new TrackedProcessInfo(
            Pid: pid,
            ParentPid: parentPid,
            ProcessName: procName,
            ImagePath: normalized,
            CommandLine: commandLine ?? string.Empty,
            ObservedUtc: DateTime.UtcNow);

        PruneOldExitedEntriesIfNeeded();
    }

    public void RecordProcessStop(int pid)
    {
        if (_processCache.TryGetValue(pid, out var existing))
        {
            _processCache[pid] = existing with { HasExited = true, ObservedUtc = DateTime.UtcNow };
        }
    }

    internal IReadOnlyDictionary<int, TrackedProcessInfo> GetTrackedProcessesSnapshot() =>
        new Dictionary<int, TrackedProcessInfo>(_processCache);

    internal bool IsKnownTrustedBinary(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
            return false;

        if (!_binaryCache.TryGetValue(imagePath, out var existing))
            return false;

        try
        {
            if (File.GetLastWriteTimeUtc(imagePath) != existing.LastWriteUtc)
                return false;
        }
        catch
        {
            return false;
        }

        return existing.Trust == SignatureTrust.TrustedMicrosoft;
    }

    public ProcessContext InspectProcess(int pid, string? fallbackProcessName = null)
    {
        Dictionary<int, (int ParentPid, string ExeName)>? sharedSnapshot = null;
        TrackedProcessInfo? direct = ResolveTrackedInfo(pid, fallbackProcessName, ref sharedSnapshot);

        int parentPid = direct?.ParentPid ?? 0;
        string procName = direct?.ProcessName ?? fallbackProcessName ?? $"PID:{pid}";
        string imagePath = direct?.ImagePath ?? string.Empty;
        string commandLine = direct?.CommandLine ?? string.Empty;

        var context = new ProcessContext
        {
            Pid = pid,
            ParentPid = parentPid,
            ProcessName = procName,
            ImagePath = imagePath,
            CommandLine = commandLine,
            IsProtectedSystemProcess = IsProtectedSystemBinary(pid, procName, imagePath)
        };

        if (InterpreterExeNames.Contains(procName) && parentPid > 4)
        {
            TrackedProcessInfo? attributed = FindNonInteractiveParent(parentPid, ref sharedSnapshot);
            if (attributed is not null && !string.IsNullOrWhiteSpace(attributed.ImagePath))
            {
                context.AttributedPid = attributed.Pid;
                context.AttributedProcessName = attributed.ProcessName;
                context.AttributedImagePath = attributed.ImagePath;
            }
        }

        string targetBinaryPath = context.EffectiveImagePath;
        if (!string.IsNullOrWhiteSpace(targetBinaryPath) && File.Exists(targetBinaryPath))
        {
            var meta = GetOrComputeBinaryMetadata(targetBinaryPath);
            context.Sha256 = meta.Sha256;
            context.SignatureTrust = meta.Trust;
            context.SignerSubject = meta.SignerSubject;
            context.IsProtectedSystemProcess = context.IsProtectedSystemProcess
                || IsProtectedSystemBinary(context.EffectivePid, context.EffectiveProcessName, targetBinaryPath);
        }

        return context;
    }

    private TrackedProcessInfo? ResolveTrackedInfo(
        int pid,
        string? fallbackName,
        ref Dictionary<int, (int ParentPid, string ExeName)>? sharedSnapshot)
    {
        if (pid <= 4)
        {
            return new TrackedProcessInfo(pid, 0, pid == 0 ? "Idle" : "System", string.Empty, string.Empty, DateTime.UtcNow, SnapshotChecked: true);
        }

        _processCache.TryGetValue(pid, out var cached);

        string imagePath = cached?.ImagePath ?? string.Empty;
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            imagePath = _pathMapper.NormalizePath(Win32ProcessNative.TryGetProcessImagePath(pid));
        }

        int parentPid = cached?.ParentPid ?? 0;
        string procName = cached?.ProcessName ?? string.Empty;
        bool snapshotChecked = cached?.SnapshotChecked ?? false;

        if ((parentPid == 0 || string.IsNullOrWhiteSpace(procName)) && !snapshotChecked)
        {
            sharedSnapshot ??= Win32ProcessNative.SnapshotProcessParents();
            snapshotChecked = true;
            if (sharedSnapshot.TryGetValue(pid, out var entry))
            {
                if (parentPid == 0)
                    parentPid = entry.ParentPid;
                if (string.IsNullOrWhiteSpace(procName))
                    procName = entry.ExeName;
            }
        }

        if (string.IsNullOrWhiteSpace(procName) && !string.IsNullOrWhiteSpace(imagePath))
            procName = Path.GetFileName(imagePath);

        if (string.IsNullOrWhiteSpace(procName) && !string.IsNullOrWhiteSpace(fallbackName))
            procName = fallbackName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? fallbackName
                : fallbackName + ".exe";

        if (string.IsNullOrWhiteSpace(imagePath))
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (string.IsNullOrWhiteSpace(procName))
                    procName = p.ProcessName + ".exe";
            }
            catch
            {

            }
        }

        var updated = new TrackedProcessInfo(
            pid,
            parentPid,
            procName,
            imagePath,
            cached?.CommandLine ?? string.Empty,
            DateTime.UtcNow,
            cached?.HasExited ?? false,
            snapshotChecked);

        _processCache[pid] = updated;
        return updated;
    }

    private TrackedProcessInfo? FindNonInteractiveParent(
        int startingParentPid,
        ref Dictionary<int, (int ParentPid, string ExeName)>? sharedSnapshot)
    {
        int currentPid = startingParentPid;
        var visited = new HashSet<int>();

        for (int depth = 0; depth < 4 && currentPid > 4; depth++)
        {
            if (!visited.Add(currentPid))
                break;

            var info = ResolveTrackedInfo(currentPid, null, ref sharedSnapshot);
            if (info is null || string.IsNullOrWhiteSpace(info.ProcessName))
                break;

            if (InteractiveShellOrSystemParents.Contains(info.ProcessName))
                return null;

            if (!InterpreterExeNames.Contains(info.ProcessName))
                return info;

            currentPid = info.ParentPid;
        }

        return null;
    }

    private BinaryMetadataCacheEntry GetOrComputeBinaryMetadata(string path)
    {
        DateTime lastWrite = DateTime.MinValue;
        try
        {
            lastWrite = File.GetLastWriteTimeUtc(path);
        }
        catch
        {

        }

        if (_binaryCache.TryGetValue(path, out var existing) && existing.LastWriteUtc == lastWrite)
            return existing;

        object pathLock = _binaryComputeLocks.GetOrAdd(path, static _ => new object());
        lock (pathLock)
        {
            if (_binaryCache.TryGetValue(path, out existing) && existing.LastWriteUtc == lastWrite)
                return existing;

            string sha256 = string.Empty;
            try
            {
                sha256 = HoneypotManager.ComputeSha256(path);
            }
            catch
            {

            }

            var (trust, subject) = Win32ProcessNative.VerifyAuthenticodeSignature(path);
            var computed = new BinaryMetadataCacheEntry(lastWrite, sha256, trust, subject);
            _binaryCache[path] = computed;
            return computed;
        }
    }

    public static bool IsProtectedSystemBinary(int pid, string processName, string imagePath)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
            return true;

        if (ProtectedSystemProcessNames.Contains(processName))
        {
            if (string.IsNullOrWhiteSpace(imagePath))
                return true;

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (imagePath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase)
                || imagePath.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void PruneOldExitedEntriesIfNeeded()
    {
        if (_processCache.Count < 4096)
            return;

        DateTime cutoff = DateTime.UtcNow.AddMinutes(-10);
        foreach (var kvp in _processCache)
        {
            if (kvp.Value.HasExited && kvp.Value.ObservedUtc < cutoff)
            {
                _processCache.TryRemove(kvp.Key, out _);
            }
        }
    }
}
