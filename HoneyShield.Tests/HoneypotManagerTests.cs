using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class HoneypotManagerTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldTests_" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void DeployAndVerifyIntegrity_CreatesFilesAndDetectsTampering()
    {
        string dataDir = Path.Combine(_tempRoot, "data");
        string targetDir = Path.Combine(_tempRoot, "decoy_target");
        var manager = new HoneypotManager(dataDir);

        var deployed = manager.DeployHoneypots(
            [targetDir],
            ["priority_passwords", "passwords", "crypto_seed"],
            hideFiles: true);

        Assert.Equal(3, deployed.Count);
        Assert.All(deployed, entry =>
        {
            Assert.True(File.Exists(entry.FilePath));
            Assert.True((File.GetAttributes(entry.FilePath) & FileAttributes.Hidden) != 0);
            Assert.True(manager.IsHoneypotPath(entry.FilePath.ToUpperInvariant(), out _));
        });

        Assert.Empty(manager.VerifyIntegrity());

        var target = deployed.First();
        File.SetAttributes(target.FilePath, FileAttributes.Normal);
        File.WriteAllText(target.FilePath, "ENCRYPTED_BY_RANSOMWARE");

        var issues = manager.VerifyIntegrity();
        Assert.Single(issues);
        Assert.Equal(target.FilePath, issues[0].Entry.FilePath);

        int repaired = manager.RepairMissingOrTampered(hideFiles: true);
        Assert.Equal(1, repaired);
        Assert.Empty(manager.VerifyIntegrity());
    }

    [Fact]
    public void IsHoneypotPath_MatchesNtDevicePathViaDevicePathMapper()
    {
        string dataDir = Path.Combine(_tempRoot, "data2");
        string targetDir = Path.Combine(_tempRoot, "target2");
        string rootDrive = Path.GetPathRoot(targetDir)!.TrimEnd('\\');

        var mapper = new DevicePathMapper(
            () => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"\Device\HarddiskVolume9"] = rootDrive
            },
            Environment.GetFolderPath(Environment.SpecialFolder.Windows));

        var manager = new HoneypotManager(dataDir, mapper);
        var entry = manager.DeployCustomHoneypot(Path.Combine(targetDir, "passwords.txt"));

        string relative = entry.FilePath[rootDrive.Length..];
        string ntPath = @"\Device\HarddiskVolume9" + relative;

        Assert.True(manager.IsHoneypotPath(ntPath, out var found));
        Assert.NotNull(found);
        Assert.Equal(entry.Id, found!.Id);
    }

    [Fact]
    public void DeployCustomHoneypot_PersistsCustomContentAndRepairsWithoutOverwritingTemplate()
    {
        string dataDir = Path.Combine(_tempRoot, "data_custom");
        string targetDir = Path.Combine(_tempRoot, "custom_target");
        var manager = new HoneypotManager(dataDir);

        const string customPayload = "TOP_SECRET_CUSTOM_CANARY_TOKEN_98765";
        string customPath = Path.Combine(targetDir, "api_keys.json");
        var entry = manager.DeployCustomHoneypot(customPath, customPayload, hideFile: false);

        Assert.Equal("custom", entry.TemplateId);
        Assert.Equal(customPayload, entry.CustomContent);
        Assert.Equal(customPayload, File.ReadAllText(customPath));

        var reloaded = new HoneypotManager(dataDir);
        var loadedEntry = reloaded.GetAllHoneypots().Single();
        Assert.Equal("custom", loadedEntry.TemplateId);
        Assert.Equal(customPayload, loadedEntry.CustomContent);

        File.WriteAllText(customPath, "TAMPERED");
        int repaired = reloaded.RepairMissingOrTampered(hideFiles: true);
        Assert.Equal(1, repaired);

        var repairedEntry = reloaded.GetAllHoneypots().Single();
        Assert.Equal("custom", repairedEntry.TemplateId);
        Assert.Equal(customPayload, repairedEntry.CustomContent);
        Assert.Equal(customPayload, File.ReadAllText(customPath));
        Assert.False(repairedEntry.IsHidden);
    }

    [Fact]
    public void CleanupOrphanedBuiltInHoneypots_AndRemoveHoneypotsInDirectory_PreserveCustomEntries()
    {
        string dataDir = Path.Combine(_tempRoot, "data_prune");
        string dirA = Path.Combine(_tempRoot, "dirA");
        string dirB = Path.Combine(_tempRoot, "dirB");
        var manager = new HoneypotManager(dataDir);

        manager.DeployHoneypots([dirA, dirB], ["passwords", "crypto_seed"], hideFiles: false);
        var customInB = manager.DeployCustomHoneypot(Path.Combine(dirB, "my_secret.txt"), "MY_CUSTOM_CONTENT");

        Assert.Equal(5, manager.GetAllHoneypots().Count);

        int removedFromB = manager.RemoveHoneypotsInDirectory(dirB);
        Assert.Equal(2, removedFromB);
        Assert.False(File.Exists(Path.Combine(dirB, "passwords.txt")));
        Assert.False(File.Exists(Path.Combine(dirB, "crypto_wallet_seed.txt")));
        Assert.True(File.Exists(customInB.FilePath));

        int pruned = manager.CleanupOrphanedBuiltInHoneypots([dirA], ["passwords"]);
        Assert.Equal(1, pruned);
        Assert.False(File.Exists(Path.Combine(dirA, "crypto_wallet_seed.txt")));
        Assert.True(File.Exists(Path.Combine(dirA, "passwords.txt")));
        Assert.True(File.Exists(customInB.FilePath));
        Assert.Equal(2, manager.GetAllHoneypots().Count);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
