namespace HoneyShield.Core.Models;

public enum HoneypotAccessOperation
{
    Open,
    Read,
    Write,
    Delete,
    Rename,
    Unknown
}

public enum ProtectionMode
{

    AskFirst,

    AutoQuarantineUnsigned,

    MonitorOnly
}

public enum SignatureTrust
{
    TrustedMicrosoft,
    TrustedThirdParty,
    Unsigned,
    InvalidOrTampered,
    Unknown
}

public enum ThreatVerdict
{
    IgnoredSelf,
    IgnoredAllowlisted,
    SuspiciousRequiresDecision,
    AutoQuarantineRecommended
}

public enum UserThreatAction
{
    TerminateAndQuarantine,
    ResumeAndAllowlist,
    TerminateOnly,
    IgnoreOnce
}

public sealed record HoneypotTemplate(
    string Id,
    string DisplayName,
    string FileName,
    string DefaultContent,
    string Description);

public sealed class HoneypotEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string FilePath { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string? CustomContent { get; set; } = null;
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public string Sha256 { get; set; } = string.Empty;
    public bool IsHidden { get; set; }
    public bool IsActive { get; set; } = true;
}

public sealed class ProcessContext
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public int AttributedPid { get; set; }
    public string AttributedProcessName { get; set; } = string.Empty;
    public string AttributedImagePath { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public SignatureTrust SignatureTrust { get; set; } = SignatureTrust.Unknown;
    public string SignerSubject { get; set; } = string.Empty;
    public bool IsProtectedSystemProcess { get; set; }

    public int EffectivePid => AttributedPid > 0 ? AttributedPid : Pid;
    public string EffectiveProcessName => !string.IsNullOrWhiteSpace(AttributedProcessName) ? AttributedProcessName : ProcessName;
    public string EffectiveImagePath => !string.IsNullOrWhiteSpace(AttributedImagePath) ? AttributedImagePath : ImagePath;
}

public sealed class HoneypotAccessEvent
{
    public Guid EventId { get; set; } = Guid.NewGuid();
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string HoneypotPath { get; set; } = string.Empty;
    public HoneypotAccessOperation Operation { get; set; }
    public ProcessContext Process { get; set; } = new();
    public bool TriggeredByParentAttribution { get; set; }
    public ThreatVerdict Verdict { get; set; }
    public bool IsProcessSuspended { get; set; }
    public IReadOnlyList<int> SuspendedPids { get; init; } = [];
    public bool IsResolved { get; set; }
    public string ResolutionNote { get; set; } = string.Empty;
    public bool IsSimulated { get; set; }
}

public sealed class QuarantineRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public DateTime QuarantinedUtc { get; set; } = DateTime.UtcNow;
    public string OriginalPath { get; set; } = string.Empty;
    public string OriginalFileName { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public int Pid { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string EncryptedFileName { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string HoneypotPathTouched { get; set; } = string.Empty;
    public string SignerSubject { get; set; } = string.Empty;
    public SignatureTrust SignatureTrust { get; set; }
    public long FileSizeBytes { get; set; }
    public List<string> CleanedPersistenceArtifacts { get; set; } = [];
}

public enum AllowlistKind
{
    ExactPath,
    Sha256,
    DirectoryPrefix
}

public sealed class AllowlistEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public AllowlistKind Kind { get; set; }
    public string Value { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
    public DateTime AddedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class HoneyShieldSettings
{
    public ProtectionMode Mode { get; set; } = ProtectionMode.AskFirst;
    public List<string> ProtectedDirectories { get; set; } = [];
    public List<string> SelectedTemplateIds { get; set; } =
    [
        "priority_passwords",
        "passwords",
        "crypto_seed",
        "env_secrets"
    ];
    public bool HideHoneypotFiles { get; set; } = false;
    public bool AutoStartMonitoring { get; set; } = true;
    public bool StartWithWindowsElevated { get; set; } = false;
    public bool IgnoreTrustedWindowsClients { get; set; } = true;
    public List<AllowlistEntry> Allowlist { get; set; } = [];
}

public sealed record ActivityLogEntry(
    DateTime TimestampLocal,
    string Level,
    string Category,
    string Message);

public sealed record SelfDefenseStatus(
    string DataDirectory,
    bool IsProtectedByAcl,
    bool IsReadOnlyFallback,
    string Summary);

public sealed record KernelSensorStatus(
    bool MinifilterInstalled,
    string ModeDisplayName,
    string Details);
