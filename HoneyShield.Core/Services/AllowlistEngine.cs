using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class AllowlistEngine
{
    private static readonly HashSet<string> SilentSystemNoiseProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system",
        "idle",
        "svchost.exe",
        "searchindexer.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "searchhost.exe",
        "msmpeng.exe",
        "mpdefendercoreservice.exe",
        "onedrive.exe",
        "onedrive.sync.service.exe",
        "onedrivestandaloneupdater.exe",
        "microsoft.sharepoint.exe",
        "filecoauth.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "runtimebroker.exe",
        "backgroundtaskhost.exe",
        "taskhostw.exe",
        "sihost.exe",
        "dllhost.exe",
        "applicationframehost.exe",
        "pickerhost.exe",
        "prevhost.exe",
        "phoneexperiencehost.exe",
        "widgetservice.exe",
        "widgets.exe",
        "smartscreen.exe",
        "sgrmbroker.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "werfault.exe",
        "wermgr.exe",
        "vssvc.exe",
        "wbengine.exe",
        "dwm.exe",
        "csrss.exe",
        "services.exe",
        "lsass.exe",
        "smss.exe"
    };

    private static readonly HashSet<string> MonitoredLolbinProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "bitsadmin.exe",
        "certutil.exe",
        "msiexec.exe",
        "forfiles.exe",
        "bash.exe",
        "wsl.exe"
    };

    private readonly int _selfPid;
    private readonly string? _selfPath;
    private readonly string _windowsDir;
    private readonly string[] _trustedMicrosoftRoots;

    public AllowlistEngine(int? selfPid = null, string? windowsDir = null, string? selfPath = null)
    {
        _selfPid = selfPid ?? Environment.ProcessId;
        _selfPath = selfPath ?? Environment.ProcessPath;
        _windowsDir = (windowsDir ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)).TrimEnd('\\');

        var roots = new List<string> { _windowsDir + "\\" };
        AddRootIfNonEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        AddRootIfNonEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft OneDrive");
        AddRootIfNonEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft OneDrive");
        AddRootIfNonEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows Defender");
        AddRootIfNonEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\OneDrive");
        _trustedMicrosoftRoots = roots.ToArray();
    }

    public ThreatVerdict Evaluate(
        ProcessContext process,
        HoneypotAccessOperation operation,
        HoneyShieldSettings settings)
    {
        if (process.Pid == _selfPid || process.EffectivePid == _selfPid)
            return ThreatVerdict.IgnoredSelf;

        if (!string.IsNullOrWhiteSpace(_selfPath)
            && !string.IsNullOrWhiteSpace(process.EffectiveImagePath)
            && DevicePathMapper.ArePathsEqual(process.EffectiveImagePath, _selfPath))
        {
            return ThreatVerdict.IgnoredSelf;
        }

        if (process.Pid <= 4)
            return ThreatVerdict.IgnoredAllowlisted;

        string effectiveName = process.EffectiveProcessName;
        string effectivePath = process.EffectiveImagePath;

        if (MatchesUserAllowlist(effectivePath, process.Sha256, settings.Allowlist))
            return ThreatVerdict.IgnoredAllowlisted;

        if (effectiveName.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)
            && process.SignatureTrust == SignatureTrust.TrustedMicrosoft
            && IsInsideWindowsFolder(effectivePath)
            && operation is HoneypotAccessOperation.Open or HoneypotAccessOperation.Read)
        {
            return ThreatVerdict.IgnoredAllowlisted;
        }

        if (SilentSystemNoiseProcesses.Contains(effectiveName)
            && process.SignatureTrust == SignatureTrust.TrustedMicrosoft)
        {
            return ThreatVerdict.IgnoredAllowlisted;
        }

        if (settings.IgnoreTrustedWindowsClients
            && process.SignatureTrust == SignatureTrust.TrustedMicrosoft
            && !MonitoredLolbinProcesses.Contains(effectiveName)
            && IsInsideTrustedMicrosoftRoot(effectivePath))
        {
            return ThreatVerdict.IgnoredAllowlisted;
        }

        if (process.SignatureTrust is SignatureTrust.TrustedMicrosoft or SignatureTrust.TrustedThirdParty)
        {
            return ThreatVerdict.SuspiciousRequiresDecision;
        }

        return settings.Mode == ProtectionMode.AutoQuarantineUnsigned
            ? ThreatVerdict.AutoQuarantineRecommended
            : ThreatVerdict.SuspiciousRequiresDecision;
    }

    private bool IsInsideWindowsFolder(string path) =>
        !string.IsNullOrWhiteSpace(path)
        && path.StartsWith(_windowsDir + "\\", StringComparison.OrdinalIgnoreCase);

    private bool IsInsideTrustedMicrosoftRoot(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        foreach (string root in _trustedMicrosoftRoots)
        {
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static void AddRootIfNonEmpty(List<string> roots, string baseDir, string subDir)
    {
        if (!string.IsNullOrWhiteSpace(baseDir))
        {
            roots.Add(Path.Combine(baseDir, subDir).TrimEnd('\\') + "\\");
        }
    }

    public static bool MatchesUserAllowlist(string imagePath, string sha256, IEnumerable<AllowlistEntry> entries)
    {
        foreach (var entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.Value))
                continue;

            switch (entry.Kind)
            {
                case AllowlistKind.ExactPath:
                    if (!string.IsNullOrWhiteSpace(imagePath)
                        && DevicePathMapper.ArePathsEqual(imagePath, entry.Value))
                    {
                        return true;
                    }
                    break;

                case AllowlistKind.Sha256:
                    if (!string.IsNullOrWhiteSpace(sha256)
                        && string.Equals(sha256, entry.Value.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;

                case AllowlistKind.DirectoryPrefix:
                    string prefix = entry.Value.TrimEnd('\\') + "\\";
                    if (!string.IsNullOrWhiteSpace(imagePath)
                        && imagePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;
            }
        }

        return false;
    }
}
