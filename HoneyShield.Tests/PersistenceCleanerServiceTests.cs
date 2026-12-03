using System.Security.Cryptography;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class PersistenceCleanerServiceTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldPersistTests_" + Guid.NewGuid().ToString("N"));

    private sealed class InMemoryRegistryRunStore : PersistenceCleanerService.IRegistryRunStore
    {
        public Dictionary<(bool IsMachine, bool Is64Bit, bool IsRunOnce, string Name), string> Values { get; } = new();

        public IReadOnlyList<PersistenceCleanerService.RegistryRunValue> GetRunValues(bool isMachine, bool is64BitView, bool isRunOnce)
        {
            string hive = isMachine ? "HKLM" : "HKCU";
            string view = is64BitView ? "64-bit" : "WOW6432Node";
            string sub = isRunOnce ? "RunOnce" : "Run";
            return Values
                .Where(kvp => kvp.Key.IsMachine == isMachine && kvp.Key.Is64Bit == is64BitView && kvp.Key.IsRunOnce == isRunOnce)
                .Select(kvp => new PersistenceCleanerService.RegistryRunValue(kvp.Key.Name, kvp.Value, $"{hive} ({view})\\{sub}"))
                .ToList();
        }

        public bool DeleteRunValue(bool isMachine, bool is64BitView, bool isRunOnce, string valueName) =>
            Values.Remove((isMachine, is64BitView, isRunOnce, valueName));
    }

    private sealed class TempStartupFolderProvider(string startupDir) : PersistenceCleanerService.IStartupFolderProvider
    {
        public IEnumerable<(string FolderPath, string ScopeLabel)> GetStartupFolders()
        {
            yield return (startupDir, "TestStartup");
        }
    }

    [Fact]
    public void CleanForExecutable_RemovesRunKeysRealLnkShortcutsScriptsAndNonHoneyShieldTasks()
    {
        Directory.CreateDirectory(_tempRoot);
        string malwarePath = Path.Combine(_tempRoot, "evil_stealer.exe");
        string benignPath = Path.Combine(_tempRoot, "legit_tool.exe");
        string startupDir = Path.Combine(_tempRoot, "Startup");
        Directory.CreateDirectory(startupDir);

        File.WriteAllBytes(malwarePath, [0x4D, 0x5A, 0x01]);
        File.WriteAllBytes(benignPath, [0x4D, 0x5A, 0x02]);

        string maliciousLnk = Path.Combine(startupDir, "EvilUpdater.lnk");
        string benignLnk = Path.Combine(startupDir, "LegitTool.lnk");
        Assert.True(PersistenceCleanerService.TryCreateShortcut(maliciousLnk, malwarePath, "--persist"));
        Assert.True(PersistenceCleanerService.TryCreateShortcut(benignLnk, benignPath));

        string maliciousBat = Path.Combine(startupDir, "boot.bat");
        File.WriteAllText(maliciousBat, $"@echo off\r\nstart \"\" \"{malwarePath}\" --bg\r\n");

        var regStore = new InMemoryRegistryRunStore();
        regStore.Values[(false, true, false, "EvilRun")] = $"\"{malwarePath}\" --silent";
        regStore.Values[(true, false, true, "EvilWowRunOnce")] = $"{malwarePath} -run";
        regStore.Values[(false, true, false, "LegitApp")] = $"\"{benignPath}\"";

        var deletedTasks = new List<string>();
        string taskXml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Tasks>
              <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                <RegistrationInfo><URI>\EvilPersistenceTask</URI></RegistrationInfo>
                <Actions><Exec><Command>{malwarePath}</Command></Exec></Actions>
              </Task>
              <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                <RegistrationInfo><URI>\HoneyShieldAutoStart</URI></RegistrationInfo>
                <Actions><Exec><Command>{malwarePath}</Command></Exec></Actions>
              </Task>
            </Tasks>
            """;

        var cleaner = new PersistenceCleanerService(
            regStore,
            new TempStartupFolderProvider(startupDir),
            (_, args) =>
            {
                if (args.StartsWith("/Query", StringComparison.OrdinalIgnoreCase))
                    return (0, taskXml, "");
                if (args.StartsWith("/Delete", StringComparison.OrdinalIgnoreCase))
                {
                    deletedTasks.Add(args);
                    return (0, "SUCCESS", "");
                }
                return (1, "", "");
            });

        var cleaned = cleaner.CleanForExecutable(malwarePath);

        Assert.Equal(5, cleaned.Count);
        Assert.False(regStore.Values.ContainsKey((false, true, false, "EvilRun")));
        Assert.False(regStore.Values.ContainsKey((true, false, true, "EvilWowRunOnce")));
        Assert.True(regStore.Values.ContainsKey((false, true, false, "LegitApp")));

        Assert.False(File.Exists(maliciousLnk));
        Assert.False(File.Exists(maliciousBat));
        Assert.True(File.Exists(benignLnk));

        Assert.Single(deletedTasks);
        Assert.Contains("\\EvilPersistenceTask", deletedTasks[0]);
        Assert.DoesNotContain(deletedTasks, d => d.Contains("HoneyShieldAutoStart", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task QuarantineVault_AttachCleanedPersistenceArtifactsAsync_PersistsInMetadata()
    {
        string vaultDir = Path.Combine(_tempRoot, "vault");
        string binDir = Path.Combine(_tempRoot, "bin");
        Directory.CreateDirectory(binDir);
        string exe = Path.Combine(binDir, "sample.exe");
        await File.WriteAllBytesAsync(exe, [1, 2, 3, 4]);

        var vault = new QuarantineVaultService(vaultDir, RandomNumberGenerator.GetBytes(32), @"C:\Windows");
        var record = await vault.QuarantineFileAsync(
            exe,
            new ProcessContext { Pid = 4444, ProcessName = "sample.exe", ImagePath = exe },
            "passwords.txt",
            "Test");

        await vault.AttachCleanedPersistenceArtifactsAsync(record.Id, ["Registry: HKCU\\Run\\Evil", "Startup Kısayolu: evil.lnk"]);

        var reloaded = vault.ListRecords().Single();
        Assert.Equal(2, reloaded.CleanedPersistenceArtifacts.Count);
        Assert.Contains("Registry: HKCU\\Run\\Evil", reloaded.CleanedPersistenceArtifacts);
    }

    [Fact]
    public void CommandMatchesTarget_DoesNotMatchBackupSuffix_QuotedOrUnquoted()
    {
        string target = @"C:\Dir\app.exe";

        Assert.False(PersistenceCleanerService.CommandMatchesTarget("\"C:\\Dir\\app.exe.bak\" --flag", target));
        Assert.False(PersistenceCleanerService.CommandMatchesTarget(@"C:\Dir\app.exe.bak --flag", target));
        Assert.False(PersistenceCleanerService.CommandMatchesTarget(@"C:\Dir\app.exe.bak", target));

        Assert.True(PersistenceCleanerService.CommandMatchesTarget("\"C:\\Dir\\app.exe\" --flag", target));
        Assert.True(PersistenceCleanerService.CommandMatchesTarget(@"C:\Dir\app.exe --flag", target));
        Assert.True(PersistenceCleanerService.CommandMatchesTarget(@"C:\Dir\app.exe.bak && C:\Dir\app.exe --run", target));
    }

    [Fact]
    public void ExtractExecutablePath_HandlesDotExeInDirectoryNameAndSuffixes()
    {
        Assert.Equal(@"C:\My.exe.Tools\payload.exe", PersistenceCleanerService.ExtractExecutablePath(@"C:\My.exe.Tools\payload.exe --arg"));
        Assert.Equal(@"C:\My.exe.Tools\payload.exe", PersistenceCleanerService.ExtractExecutablePath(@"C:\My.exe.Tools\payload.exe"));
        Assert.Equal(@"C:\Dir\app.exe.bak", PersistenceCleanerService.ExtractExecutablePath(@"C:\Dir\app.exe.bak --arg"));
        Assert.Equal(@"C:\Dir\app.exe.bak", PersistenceCleanerService.ExtractExecutablePath("\"C:\\Dir\\app.exe.bak\" --arg"));
    }

    [Fact]
    public void CommandMatchesTarget_MatchesNormalizedParentTraversalAndEnvVars()
    {
        Directory.CreateDirectory(_tempRoot);
        string target = Path.Combine(_tempRoot, "Malware", "app.exe");
        string startupDir = Path.Combine(_tempRoot, "Startup");
        Directory.CreateDirectory(startupDir);

        string envVarName = "HS_TEST_ROOT_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(envVarName, Path.Combine(_tempRoot, "SubDir"));
        try
        {
            string cmd = $"cmd.exe /c \"%{envVarName}%\\..\\Malware\\app.exe\" --silent";
            Assert.True(PersistenceCleanerService.CommandMatchesTarget(cmd, target));
            Assert.True(PersistenceCleanerService.CommandMatchesTarget($@"cmd.exe /c %{envVarName}%/../Malware/app.exe", target));
            Assert.False(PersistenceCleanerService.CommandMatchesTarget("app.exe --local", target));

            string benignBat = Path.Combine(startupDir, "keep_bak.bat");
            File.WriteAllText(benignBat, $"@echo off\r\n\"{target}.bak\" --ok\r\n");

            var cleaner = new PersistenceCleanerService(
                new InMemoryRegistryRunStore(),
                new TempStartupFolderProvider(startupDir),
                (_, _) => (1, "", ""));

            var cleaned = cleaner.CleanForExecutable(target);
            Assert.Empty(cleaned);
            Assert.True(File.Exists(benignBat));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVarName, null);
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
