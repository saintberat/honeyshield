using System.Security.AccessControl;
using System.Security.Principal;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class SelfDefenseServiceTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldSelfDefTests_" + Guid.NewGuid().ToString("N"));
    private string? _lockedDir;

    [Fact]
    public void MigrateFromLegacy_CopiesAllArtifactsOnceAndIsIdempotent()
    {
        string legacyDir = Path.Combine(_tempRoot, "legacy");
        string targetDir = Path.Combine(_tempRoot, "programdata");
        Directory.CreateDirectory(Path.Combine(legacyDir, "Quarantine"));
        Directory.CreateDirectory(Path.Combine(legacyDir, "Logs"));

        File.WriteAllText(Path.Combine(legacyDir, "settings.json"), "{\"HideHoneypotFiles\":true}");
        File.WriteAllText(Path.Combine(legacyDir, "honeypots.json"), "[]");
        File.WriteAllBytes(Path.Combine(legacyDir, "Quarantine", "vault.key.dpapi"), [10, 20, 30]);
        File.WriteAllText(Path.Combine(legacyDir, "Quarantine", "abc.meta.json"), "{}");
        File.WriteAllText(Path.Combine(legacyDir, "Logs", "events.jsonl"), "{}\n");

        var sd = new SelfDefenseService();
        Assert.True(sd.MigrateFromLegacy(legacyDir, targetDir));

        Assert.True(File.Exists(Path.Combine(targetDir, ".migration-v1.done")));
        Assert.Contains("true", File.ReadAllText(Path.Combine(targetDir, "settings.json")));
        Assert.True(File.Exists(Path.Combine(targetDir, "Quarantine", "vault.key.dpapi")));
        Assert.True(File.Exists(Path.Combine(targetDir, "Quarantine", "abc.meta.json")));
        Assert.True(File.Exists(Path.Combine(targetDir, "Logs", "events.jsonl")));

        File.WriteAllText(Path.Combine(legacyDir, "settings.json"), "{\"HideHoneypotFiles\":false}");
        Assert.False(sd.MigrateFromLegacy(legacyDir, targetDir));
        Assert.Contains("true", File.ReadAllText(Path.Combine(targetDir, "settings.json")));
    }

    [Fact]
    public void ProtectionEngine_ReadOnlyDirectory_FallsBackGracefullyWithoutCrashing()
    {
        string roDataDir = Path.Combine(_tempRoot, "ro_data");
        string quarDir = Path.Combine(roDataDir, "Quarantine");
        string logsDir = Path.Combine(roDataDir, "Logs");
        Directory.CreateDirectory(quarDir);
        Directory.CreateDirectory(logsDir);

        File.WriteAllText(Path.Combine(roDataDir, "settings.json"), "{\"Mode\":0}");
        File.WriteAllText(Path.Combine(roDataDir, "honeypots.json"), "[]");

        _lockedDir = roDataDir;
        var currentUser = WindowsIdentity.GetCurrent().User!;
        var dirInfo = new DirectoryInfo(roDataDir);
        var sec = dirInfo.GetAccessControl();
        var denyRule = new FileSystemAccessRule(
            currentUser,
            FileSystemRights.WriteData | FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories | FileSystemRights.DeleteSubdirectoriesAndFiles,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Deny);
        sec.AddAccessRule(denyRule);
        dirInfo.SetAccessControl(sec);

        using var engine = new ProtectionEngine(roDataDir);
        Assert.Equal(roDataDir, engine.DataDirectory);
        Assert.True(engine.IsDataDirectoryReadOnly);
        Assert.True(engine.SelfDefense.IsReadOnlyFallback);
        Assert.Empty(engine.Quarantine.ListRecords());

        bool updated = engine.TryUpdateSettings(s => s.HideHoneypotFiles = true, out string? error);
        Assert.False(updated);
        Assert.False(string.IsNullOrWhiteSpace(error));
        Assert.False(engine.Settings.HideHoneypotFiles);

        engine.UpdateSettings(s => s.AutoStartMonitoring = false);
        Assert.True(engine.Settings.AutoStartMonitoring);
    }

    public void Dispose()
    {
        if (!string.IsNullOrWhiteSpace(_lockedDir) && Directory.Exists(_lockedDir))
        {
            try
            {
                var currentUser = WindowsIdentity.GetCurrent().User!;
                var dirInfo = new DirectoryInfo(_lockedDir);
                var sec = dirInfo.GetAccessControl();
                foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType == AccessControlType.Deny && rule.IdentityReference.Equals(currentUser))
                        sec.RemoveAccessRule(rule);
                }
                dirInfo.SetAccessControl(sec);
            }
            catch
            {

            }
        }

        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
