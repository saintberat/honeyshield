using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using HoneyShield.Core.Models;
using HoneyShield.Core.Native;

namespace HoneyShield.Core.Services;

public sealed class ProtectionEngine : IDisposable
{
    private static readonly JsonSerializerOptions CloneJsonOptions = new();

    private readonly string _dataDirectory;
    private readonly SelfDefenseService _selfDefenseService;
    private readonly ActivityLogStore _activityLogStore;
    private readonly SettingsStore _settingsStore;
    private readonly DevicePathMapper _pathMapper;
    private readonly ProcessInspector _processInspector;
    private readonly AllowlistEngine _allowlistEngine;
    private readonly ContainmentService _containmentService;
    private readonly PersistenceCleanerService _persistenceCleaner;
    private readonly StartupTaskService _startupTaskService;
    private readonly MinifilterStatusProbe _minifilterProbe;
    private readonly EtwHoneypotSensor _etwSensor;
    private readonly ConcurrentDictionary<Guid, HoneypotAccessEvent> _pendingOrRecentEvents = new();
    private readonly ConcurrentDictionary<int, DateTime> _recentEtwHitPids = new();
    private readonly object _settingsLock = new();
    private readonly string _windowsDir;

    public string DataDirectory => _dataDirectory;
    public SelfDefenseStatus SelfDefense { get; private set; }
    public KernelSensorStatus SensorStatus => _minifilterProbe.Probe();
    public bool IsDataDirectoryReadOnly => SelfDefense.IsReadOnlyFallback;

    public HoneyShieldSettings Settings { get; private set; }
    public HoneypotManager Honeypots { get; }
    public QuarantineVaultService Quarantine { get; }

    public bool IsElevated => Win32ProcessNative.IsCurrentProcessElevated();
    public bool IsMonitoringActive => _etwSensor.IsRunning;

    public event Action<HoneypotAccessEvent>? ThreatAlertRaised;
    public event Action<ActivityLogEntry>? ActivityLogged;
    public event Action? QuarantineChanged;
    public event Action? HoneypotsChanged;
    public event Action<bool>? MonitoringStateChanged;

    public ProtectionEngine(string? customDataDirectory = null)
        : this(customDataDirectory, containmentServiceOverride: null)
    {
    }

    internal ProtectionEngine(string? customDataDirectory, ContainmentService? containmentServiceOverride)
    {
        _windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        _selfDefenseService = new SelfDefenseService();
        bool isDefaultDataDir = customDataDirectory is null;
        _dataDirectory = customDataDirectory ?? SelfDefenseService.GetDefaultDataDirectory();

        if (!Directory.Exists(_dataDirectory))
        {
            try
            {
                Directory.CreateDirectory(_dataDirectory);
            }
            catch (UnauthorizedAccessException)
            {

            }
        }

        if (isDefaultDataDir)
        {
            _selfDefenseService.MigrateFromLegacyIfNeeded(_dataDirectory);
            if (IsElevated)
            {
                _selfDefenseService.ApplyDataDirectoryAcls(_dataDirectory);
            }
        }

        SelfDefense = _selfDefenseService.EvaluateStatus(_dataDirectory, IsElevated);

        _pathMapper = new DevicePathMapper();
        _activityLogStore = new ActivityLogStore(_dataDirectory);
        _settingsStore = new SettingsStore(_dataDirectory);
        Settings = _settingsStore.Load();

        Honeypots = new HoneypotManager(_dataDirectory, _pathMapper);
        Quarantine = new QuarantineVaultService(Path.Combine(_dataDirectory, "Quarantine"));
        _processInspector = new ProcessInspector(_pathMapper);
        _allowlistEngine = new AllowlistEngine();
        _containmentService = containmentServiceOverride ?? new ContainmentService(_processInspector);
        _persistenceCleaner = new PersistenceCleanerService();
        _startupTaskService = new StartupTaskService();
        _minifilterProbe = new MinifilterStatusProbe();
        _etwSensor = new EtwHoneypotSensor(Honeypots, _processInspector, _pathMapper);

        _etwSensor.HoneypotTouched += hit => _ = Task.Run(() => HandleEtwHitAsync(hit));
        _etwSensor.DiagnosticMessage += msg => Log("INFO", "ETW", msg);
        _etwSensor.RunningStateChanged += running => MonitoringStateChanged?.Invoke(running);

        if (isDefaultDataDir && Settings.StartWithWindowsElevated && IsElevated && !IsRunningUnderTestHost())
        {
            string? processPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(processPath))
            {
                _startupTaskService.SyncPathIfEnabled(processPath);
            }
        }

        if (IsDataDirectoryReadOnly)
        {
            Log("WARN", "Öz-Savunma", SelfDefense.Summary);
        }
    }

    public void InitializeDefaultHoneypotsIfEmpty()
    {
        if (Honeypots.GetAllHoneypots().Count == 0)
        {
            DeployConfiguredHoneypots();
        }
        else
        {
            var issues = Honeypots.VerifyIntegrity();
            foreach (var (entry, issue) in issues)
            {
                Log("WARN", "Bütünlük", $"{entry.FilePath}: {issue}");
            }
        }
    }

    public IReadOnlyList<HoneypotEntry> DeployConfiguredHoneypots()
    {
        var snapshot = SnapshotSettings();

        int pruned = Honeypots.CleanupOrphanedBuiltInHoneypots(
            snapshot.ProtectedDirectories,
            snapshot.SelectedTemplateIds);

        var deployed = Honeypots.DeployHoneypots(
            snapshot.ProtectedDirectories,
            snapshot.SelectedTemplateIds,
            snapshot.HideHoneypotFiles);

        if (pruned > 0)
            Log("INFO", "Yem", $"{pruned} eski yem dosyası temizlendi.");

        Log("INFO", "Yem", $"{deployed.Count} yem dosyası dağıtıldı/güncellendi.");
        HoneypotsChanged?.Invoke();
        return deployed;
    }

    public HoneypotEntry DeployCustomHoneypot(string filePath, string? content, bool hideFile)
    {
        var entry = Honeypots.DeployCustomHoneypot(filePath, content, hideFile);
        Log("INFO", "Yem", $"Özel yem dosyası oluşturuldu: {entry.FilePath}");
        HoneypotsChanged?.Invoke();
        return entry;
    }

    public int RemoveProtectedDirectory(string directory, bool removeDeployedHoneypots = true)
    {
        if (string.IsNullOrWhiteSpace(directory))
            return 0;

        bool removedFromSettings = false;
        TryUpdateSettings(s =>
        {
            int count = s.ProtectedDirectories.RemoveAll(d => DevicePathMapper.ArePathsEqual(d, directory));
            removedFromSettings = count > 0;
        }, out _);

        int removedFiles = 0;
        if (removeDeployedHoneypots)
        {
            removedFiles = Honeypots.RemoveHoneypotsInDirectory(directory, includeCustom: false, deleteFilesFromDisk: true);
        }

        if (removedFromSettings || removedFiles > 0)
        {
            Log("INFO", "Yem", $"Korunan klasör kaldırıldı: {directory} ({removedFiles} yem dosyası temizlendi).");
            HoneypotsChanged?.Invoke();
        }

        return removedFiles;
    }

    public bool TrySetWindowsBootAutoStart(bool enable, string executablePath, out string message)
    {
        bool ok = enable
            ? _startupTaskService.Enable(executablePath, out message)
            : _startupTaskService.Disable(out message);

        if (ok)
        {
            TryUpdateSettings(s => s.StartWithWindowsElevated = enable, out _);
            Log("INFO", "Başlangıç", message);
        }
        else
        {
            Log("WARN", "Başlangıç", message);
        }

        return ok;
    }

    public bool IsWindowsBootAutoStartEnabled() => _startupTaskService.IsEnabled();

    public IReadOnlyList<ActivityLogEntry> GetRecentActivityLogs(int maxCount = 300) =>
        _activityLogStore.LoadRecent(maxCount);

    public void ClearActivityLogs() =>
        _activityLogStore.Clear();

    public bool TryStartMonitoring(out string statusMessage)
    {
        if (_etwSensor.IsRunning)
        {
            statusMessage = "ETW gerçek zamanlı koruma zaten aktif.";
            return true;
        }

        if (!IsElevated)
        {
            statusMessage = "ETW çekirdek dosya izlemesi için uygulamayı Yönetici (Administrator) olarak başlatmalısınız.";
            Log("WARN", "Yetki", statusMessage);
            return false;
        }

        try
        {
            _etwSensor.Start();
            statusMessage = "ETW gerçek zamanlı koruma aktif.";
            return true;
        }
        catch (Exception ex)
        {
            statusMessage = $"ETW başlatılamadı: {ex.Message}";
            Log("ERROR", "ETW", statusMessage);
            return false;
        }
    }

    public void StopMonitoring()
    {
        _etwSensor.Stop();
        Log("INFO", "ETW", "ETW gerçek zamanlı koruma durduruldu.");
    }

    public void UpdateSettings(Action<HoneyShieldSettings> mutate)
    {
        if (!TryUpdateSettings(mutate, out string? errorMessage) && !string.IsNullOrWhiteSpace(errorMessage))
        {
            Log("WARN", "Ayarlar", errorMessage);
        }
    }

    public bool TryUpdateSettings(Action<HoneyShieldSettings> mutate, out string? errorMessage)
    {
        if (IsDataDirectoryReadOnly)
        {
            errorMessage = "Veri klasörü yalnızca okunabilir (yönetici yetkisi gerekli).";
            return false;
        }

        lock (_settingsLock)
        {
            string backupJson = JsonSerializer.Serialize(Settings, CloneJsonOptions);
            try
            {
                mutate(Settings);
                if (!_settingsStore.TrySave(Settings, out errorMessage))
                {
                    var restored = JsonSerializer.Deserialize<HoneyShieldSettings>(backupJson, CloneJsonOptions);
                    if (restored is not null)
                        Settings = restored;
                    return false;
                }

                errorMessage = null;
                return true;
            }
            catch (Exception ex)
            {
                var restored = JsonSerializer.Deserialize<HoneyShieldSettings>(backupJson, CloneJsonOptions);
                if (restored is not null)
                    Settings = restored;
                errorMessage = ex.Message;
                return false;
            }
        }
    }

    public async Task<HoneypotAccessEvent?> HandleEtwHitAsync(RawHoneypotEtwHit hit)
    {
        if (hit.ProcessId > 4 && hit.ProcessId != Environment.ProcessId)
        {
            DateTime now = DateTime.UtcNow;
            if (_recentEtwHitPids.TryGetValue(hit.ProcessId, out DateTime lastSeen)
                && (now - lastSeen).TotalSeconds < 15)
            {
                return null;
            }
            _recentEtwHitPids[hit.ProcessId] = now;
        }

        HoneyShieldSettings settingsSnap = SnapshotSettings();
        int? preSuspendedPid = null;

        if (settingsSnap.Mode != ProtectionMode.MonitorOnly
            && hit.ProcessId > 4
            && hit.ProcessId != Environment.ProcessId)
        {
            string fastPath = _pathMapper.NormalizePath(Win32ProcessNative.TryGetProcessImagePath(hit.ProcessId));
            bool shouldPreSuspend =
                !ProcessInspector.IsProtectedSystemBinary(hit.ProcessId, hit.ProcessName, fastPath)
                && !IsInsideWindowsDirectory(fastPath)
                && !_processInspector.IsKnownTrustedBinary(fastPath)
                && !AllowlistEngine.MatchesUserAllowlist(fastPath, string.Empty, settingsSnap.Allowlist);

            if (shouldPreSuspend && Win32ProcessNative.TrySuspendProcess(hit.ProcessId, out _))
            {
                preSuspendedPid = hit.ProcessId;
            }
        }

        bool ownershipTransferred = false;
        try
        {
            ProcessContext proc = _processInspector.InspectProcess(hit.ProcessId, hit.ProcessName);
            var accessEvent = await EvaluateAndRespondInternalAsync(
                honeypotPath: hit.HoneypotPath,
                operation: hit.Operation,
                process: proc,
                isSimulated: false,
                preSuspendedPid: preSuspendedPid);

            ownershipTransferred = true;
            return accessEvent;
        }
        finally
        {
            if (!ownershipTransferred && preSuspendedPid is int strandedPid)
            {
                _containmentService.ResumeProcess(strandedPid, out _);
            }
        }
    }

    public bool IsProcessCurrentlyAllowlisted(ProcessContext process, HoneypotAccessOperation operation)
    {
        HoneyShieldSettings currentSettings = SnapshotSettings();
        var verdict = _allowlistEngine.Evaluate(process, operation, currentSettings);
        return verdict is ThreatVerdict.IgnoredSelf or ThreatVerdict.IgnoredAllowlisted;
    }

    public Task<HoneypotAccessEvent?> EvaluateAndRespondAsync(
        string honeypotPath,
        HoneypotAccessOperation operation,
        ProcessContext process,
        bool isSimulated) =>
        EvaluateAndRespondInternalAsync(honeypotPath, operation, process, isSimulated, preSuspendedPid: null);

    private async Task<HoneypotAccessEvent?> EvaluateAndRespondInternalAsync(
        string honeypotPath,
        HoneypotAccessOperation operation,
        ProcessContext process,
        bool isSimulated,
        int? preSuspendedPid)
    {
        HoneyShieldSettings currentSettings = SnapshotSettings();

        ThreatVerdict verdict = _allowlistEngine.Evaluate(process, operation, currentSettings);
        if (verdict is ThreatVerdict.IgnoredSelf or ThreatVerdict.IgnoredAllowlisted)
        {
            if (preSuspendedPid is int pidToResume)
            {
                _containmentService.ResumeProcess(pidToResume, out _);
            }
            return null;
        }

        bool attributedViaParent = process.AttributedPid > 0;

        if (currentSettings.Mode == ProtectionMode.MonitorOnly)
        {
            if (preSuspendedPid is int pidToResume)
            {
                _containmentService.ResumeProcess(pidToResume, out _);
            }

            var monitorEvent = new HoneypotAccessEvent
            {
                EventId = Guid.NewGuid(),
                TimestampUtc = DateTime.UtcNow,
                HoneypotPath = honeypotPath,
                Operation = operation,
                Process = process,
                TriggeredByParentAttribution = attributedViaParent,
                Verdict = verdict,
                IsSimulated = isSimulated,
                IsResolved = true,
                ResolutionNote = "Yalnızca İzleme modunda bildirildi."
            };

            Log("ALERT", "Tespit",
                $"{process.EffectiveProcessName} (PID {process.EffectivePid}) yem dosyasına {operation} işlemi yaptı: {honeypotPath}");

            _pendingOrRecentEvents[monitorEvent.EventId] = monitorEvent;
            ThreatAlertRaised?.Invoke(monitorEvent);
            return monitorEvent;
        }

        Log("ALERT", "Tespit",
            $"{process.EffectiveProcessName} (PID {process.EffectivePid}) yem dosyasına {operation} işlemi yaptı: {honeypotPath}");

        if (verdict == ThreatVerdict.AutoQuarantineRecommended
            && !string.IsNullOrWhiteSpace(process.EffectiveImagePath)
            && File.Exists(process.EffectiveImagePath)
            && ContainmentService.CanContain(process, out _))
        {
            _containmentService.SuspendProcessTree(process, out var autoSuspendedPids, out _, alreadySuspendedPid: preSuspendedPid);
            _containmentService.TerminateProcessTree(process, autoSuspendedPids, out string termMsg);

            var autoEvent = new HoneypotAccessEvent
            {
                EventId = Guid.NewGuid(),
                TimestampUtc = DateTime.UtcNow,
                HoneypotPath = honeypotPath,
                Operation = operation,
                Process = process,
                TriggeredByParentAttribution = attributedViaParent,
                Verdict = verdict,
                SuspendedPids = autoSuspendedPids,
                IsSimulated = isSimulated
            };

            try
            {
                var record = await Quarantine.QuarantineFileAsync(
                    process.EffectiveImagePath,
                    process,
                    honeypotPath,
                    $"Otomatik Karantina: Yem dosyaya ({operation}) erişimi.");

                var cleaned = _persistenceCleaner.CleanForExecutable(process.EffectiveImagePath);
                if (cleaned.Count > 0)
                {
                    await Quarantine.AttachCleanedPersistenceArtifactsAsync(record.Id, cleaned);
                    Log("ACTION", "Kalıcılık", $"{cleaned.Count} kalıcılık kalıntısı temizlendi ({process.EffectiveProcessName}).");
                }

                autoEvent.IsResolved = true;
                autoEvent.ResolutionNote = $"Otomatik karantinaya alındı. {termMsg}";
                Log("ACTION", "Karantina", $"{process.EffectiveProcessName} otomatik olarak karantinaya alındı.");
                QuarantineChanged?.Invoke();
            }
            catch (Exception ex)
            {
                autoEvent.ResolutionNote = $"Otomatik karantina başarısız: {ex.Message}";
                Log("ERROR", "Karantina", autoEvent.ResolutionNote);
            }

            _pendingOrRecentEvents[autoEvent.EventId] = autoEvent;
            ThreatAlertRaised?.Invoke(autoEvent);
            return autoEvent;
        }

        IReadOnlyList<int> suspendedPids = [];
        bool isSuspended = false;
        string initialNote = string.Empty;

        if (ContainmentService.CanContain(process, out string guardNote))
        {
            if (_containmentService.SuspendProcessTree(process, out suspendedPids, out string suspendMsg, alreadySuspendedPid: preSuspendedPid))
            {
                isSuspended = true;
                Log("ACTION", "Müdahale", suspendMsg);
            }
            else
            {
                Log("WARN", "Müdahale", suspendMsg);
            }
        }
        else
        {
            if (preSuspendedPid is int pidToResume)
            {
                _containmentService.ResumeProcess(pidToResume, out _);
            }
            initialNote = guardNote;
            Log("WARN", "Koruma", guardNote);
        }

        var accessEvent = new HoneypotAccessEvent
        {
            EventId = Guid.NewGuid(),
            TimestampUtc = DateTime.UtcNow,
            HoneypotPath = honeypotPath,
            Operation = operation,
            Process = process,
            TriggeredByParentAttribution = attributedViaParent,
            Verdict = verdict,
            IsProcessSuspended = isSuspended,
            SuspendedPids = suspendedPids,
            ResolutionNote = initialNote,
            IsSimulated = isSimulated
        };

        _pendingOrRecentEvents[accessEvent.EventId] = accessEvent;
        ThreatAlertRaised?.Invoke(accessEvent);
        return accessEvent;
    }

    public async Task<string> ResolveThreatAsync(Guid eventId, UserThreatAction action)
    {
        if (!_pendingOrRecentEvents.TryGetValue(eventId, out var ev))
            return "Olay kaydı bulunamadı.";

        var process = ev.Process;
        string resultMessage;

        switch (action)
        {
            case UserThreatAction.TerminateAndQuarantine:
            {
                _containmentService.TerminateProcessTree(process, ev.SuspendedPids, out string termMsg);
                string exePath = process.EffectiveImagePath;
                if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
                {
                    var record = await Quarantine.QuarantineFileAsync(
                        exePath,
                        process,
                        ev.HoneypotPath,
                        $"Kullanıcı onayıyla karantina: {ev.Operation} -> {ev.HoneypotPath}");

                    var cleaned = _persistenceCleaner.CleanForExecutable(exePath);
                    if (cleaned.Count > 0)
                    {
                        await Quarantine.AttachCleanedPersistenceArtifactsAsync(record.Id, cleaned);
                        Log("ACTION", "Kalıcılık", $"{cleaned.Count} kalıcılık kalıntısı temizlendi ({Path.GetFileName(exePath)}).");
                    }

                    resultMessage = $"Süreç sonlandırıldı ve dosya şifreli karantinaya alındı ({Path.GetFileName(exePath)}).";
                    QuarantineChanged?.Invoke();
                }
                else
                {
                    resultMessage = $"{termMsg} (Çalıştırılabilir dosya diskte bulunamadı.)";
                }
                ev.IsProcessSuspended = false;
                ev.IsResolved = true;
                ev.ResolutionNote = resultMessage;
                break;
            }

            case UserThreatAction.ResumeAndAllowlist:
            {
                if (ev.IsProcessSuspended)
                {
                    var pidsToResume = ev.SuspendedPids.Count > 0 ? ev.SuspendedPids : [process.EffectivePid];
                    _containmentService.ResumeProcessTree(pidsToResume, out _);
                }

                UpdateSettings(s =>
                {
                    if (!AllowlistEngine.MatchesUserAllowlist(process.EffectiveImagePath, process.Sha256, s.Allowlist))
                    {
                        if (!string.IsNullOrWhiteSpace(process.Sha256))
                        {
                            s.Allowlist.Add(new AllowlistEntry
                            {
                                Kind = AllowlistKind.Sha256,
                                Value = process.Sha256,
                                Note = $"{process.EffectiveProcessName} (Kullanıcı izni)"
                            });
                        }
                        else if (!string.IsNullOrWhiteSpace(process.EffectiveImagePath))
                        {
                            s.Allowlist.Add(new AllowlistEntry
                            {
                                Kind = AllowlistKind.ExactPath,
                                Value = process.EffectiveImagePath,
                                Note = $"{process.EffectiveProcessName} (Kullanıcı izni)"
                            });
                        }
                    }
                });

                resultMessage = $"{process.EffectiveProcessName} devam ettirildi ve güvenilir listeye eklendi.";
                ev.IsProcessSuspended = false;
                ev.IsResolved = true;
                ev.ResolutionNote = resultMessage;
                break;
            }

            case UserThreatAction.TerminateOnly:
            {
                _containmentService.TerminateProcessTree(process, ev.SuspendedPids, out resultMessage);
                ev.IsProcessSuspended = false;
                ev.IsResolved = true;
                ev.ResolutionNote = resultMessage;
                break;
            }

            default:
            {
                if (ev.IsProcessSuspended)
                {
                    var pidsToResume = ev.SuspendedPids.Count > 0 ? ev.SuspendedPids : [process.EffectivePid];
                    _containmentService.ResumeProcessTree(pidsToResume, out _);
                }
                resultMessage = $"{process.EffectiveProcessName} için işlem yoksayıldı.";
                ev.IsProcessSuspended = false;
                ev.IsResolved = true;
                ev.ResolutionNote = resultMessage;
                break;
            }
        }

        Log("INFO", "Karar", resultMessage);
        return resultMessage;
    }

    public async Task<string> RestoreFromQuarantineAsync(Guid recordId, bool addToAllowlist)
    {
        var record = Quarantine.ListRecords().FirstOrDefault(r => r.Id == recordId);
        if (record is null)
            return "Karantina kaydı bulunamadı.";

        string restoredPath = await Quarantine.RestoreFileAsync(recordId);
        if (addToAllowlist && !string.IsNullOrWhiteSpace(record.Sha256))
        {
            UpdateSettings(s =>
            {
                if (!AllowlistEngine.MatchesUserAllowlist(restoredPath, record.Sha256, s.Allowlist))
                {
                    s.Allowlist.Add(new AllowlistEntry
                    {
                        Kind = AllowlistKind.Sha256,
                        Value = record.Sha256,
                        Note = $"{record.OriginalFileName} (Karantinadan geri yüklendi)"
                    });
                }
            });
        }

        QuarantineChanged?.Invoke();
        string msg = $"Geri yüklendi: {restoredPath}";
        Log("INFO", "Karantina", msg);
        return msg;
    }

    private HoneyShieldSettings SnapshotSettings()
    {
        lock (_settingsLock)
        {
            return new HoneyShieldSettings
            {
                Mode = Settings.Mode,
                ProtectedDirectories = [.. Settings.ProtectedDirectories],
                SelectedTemplateIds = [.. Settings.SelectedTemplateIds],
                HideHoneypotFiles = Settings.HideHoneypotFiles,
                AutoStartMonitoring = Settings.AutoStartMonitoring,
                StartWithWindowsElevated = Settings.StartWithWindowsElevated,
                IgnoreTrustedWindowsClients = Settings.IgnoreTrustedWindowsClients,
                Allowlist = [.. Settings.Allowlist]
            };
        }
    }

    private bool IsInsideWindowsDirectory(string? path) =>
        !string.IsNullOrWhiteSpace(path)
        && !string.IsNullOrWhiteSpace(_windowsDir)
        && path.StartsWith(_windowsDir + "\\", StringComparison.OrdinalIgnoreCase);

    private static bool IsRunningUnderTestHost()
    {
        string? exeName = Path.GetFileName(Environment.ProcessPath);
        return string.Equals(exeName, "testhost.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(exeName, "dotnet.exe", StringComparison.OrdinalIgnoreCase);
    }

    private void Log(string level, string category, string message)
    {
        var entry = new ActivityLogEntry(DateTime.Now, level, category, message);
        _activityLogStore.Append(entry);
        ActivityLogged?.Invoke(entry);
    }

    public void Dispose()
    {
        _etwSensor.Dispose();
    }
}
