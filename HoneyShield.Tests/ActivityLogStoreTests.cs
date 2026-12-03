using System.Security.AccessControl;
using System.Security.Principal;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class ActivityLogStoreTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldLogTests_" + Guid.NewGuid().ToString("N"));
    private string? _lockedDir;

    [Fact]
    public void AppendAndLoadRecent_PersistsAcrossInstancesNewestFirst()
    {
        var store1 = new ActivityLogStore(_tempRoot);
        store1.Append(new ActivityLogEntry(new DateTime(2026, 1, 1, 10, 0, 1), "INFO", "A", "First"));
        store1.Append(new ActivityLogEntry(new DateTime(2026, 1, 1, 10, 0, 2), "WARN", "B", "Second"));
        store1.Append(new ActivityLogEntry(new DateTime(2026, 1, 1, 10, 0, 3), "ALERT", "C", "Third"));

        var store2 = new ActivityLogStore(_tempRoot);
        var loaded = store2.LoadRecent(10);

        Assert.Equal(3, loaded.Count);
        Assert.Equal("Third", loaded[0].Message);
        Assert.Equal("Second", loaded[1].Message);
        Assert.Equal("First", loaded[2].Message);

        byte[] raw = File.ReadAllBytes(store2.LogFilePath);
        Assert.False(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF);
    }

    [Fact]
    public void Append_RotatesArchivesAtThresholdAndCapsAtThreeArchives()
    {
        var store = new ActivityLogStore(_tempRoot, maxFileBytes: 250);
        for (int i = 1; i <= 30; i++)
        {
            store.Append(new ActivityLogEntry(DateTime.UtcNow, "INFO", "Rot", $"Event_{i:D2}_PaddingTextToTriggerRotation"));
        }

        string logsDir = Path.Combine(_tempRoot, "Logs");
        Assert.True(File.Exists(Path.Combine(logsDir, "events.jsonl")));
        Assert.True(File.Exists(Path.Combine(logsDir, "events.1.jsonl")));
        Assert.True(File.Exists(Path.Combine(logsDir, "events.2.jsonl")));
        Assert.True(File.Exists(Path.Combine(logsDir, "events.3.jsonl")));
        Assert.False(File.Exists(Path.Combine(logsDir, "events.4.jsonl")));

        var recent = store.LoadRecent(15);
        Assert.InRange(recent.Count, 4, 12);
        Assert.StartsWith("Event_30", recent[0].Message);
        Assert.StartsWith("Event_29", recent[1].Message);
    }

    [Fact]
    public void LoadRecent_SkipsCorruptLinesGracefully()
    {
        var store = new ActivityLogStore(_tempRoot);
        store.Append(new ActivityLogEntry(DateTime.Now, "INFO", "Test", "Valid1"));
        File.AppendAllText(store.LogFilePath, "{corrupt_json_line\n\n");
        store.Append(new ActivityLogEntry(DateTime.Now, "ALERT", "Test", "Valid2"));

        var loaded = store.LoadRecent();
        Assert.Equal(2, loaded.Count);
        Assert.Equal("Valid2", loaded[0].Message);
        Assert.Equal("Valid1", loaded[1].Message);
    }

    [Fact]
    public async Task Append_IsThreadSafeUnderConcurrentWrites()
    {
        var store = new ActivityLogStore(_tempRoot);
        var tasks = Enumerable.Range(0, 80)
            .Select(i => Task.Run(() =>
                store.Append(new ActivityLogEntry(DateTime.Now, "INFO", "Conc", $"Msg_{i}"))))
            .ToArray();

        await Task.WhenAll(tasks);

        var loaded = store.LoadRecent(200);
        Assert.Equal(80, loaded.Count);
    }

    [Fact]
    public void Clear_RemovesActiveAndArchivedFiles()
    {
        var store = new ActivityLogStore(_tempRoot, maxFileBytes: 120);
        for (int i = 0; i < 10; i++)
            store.Append(new ActivityLogEntry(DateTime.Now, "INFO", "Clear", $"Entry_{i}_0123456789abcdef"));

        store.Clear();
        Assert.Empty(store.LoadRecent());
        Assert.Empty(Directory.EnumerateFiles(Path.Combine(_tempRoot, "Logs"), "events*.jsonl"));
    }

    [Fact]
    public void ReadOnlyLogsDirectory_DoesNotThrowOnAppendOrClear()
    {
        string roRoot = Path.Combine(_tempRoot, "ro_logs");
        string logsDir = Path.Combine(roRoot, "Logs");
        Directory.CreateDirectory(logsDir);
        _lockedDir = logsDir;

        var currentUser = WindowsIdentity.GetCurrent().User!;
        var dirInfo = new DirectoryInfo(logsDir);
        var sec = dirInfo.GetAccessControl();
        var denyRule = new FileSystemAccessRule(
            currentUser,
            FileSystemRights.WriteData | FileSystemRights.CreateFiles | FileSystemRights.DeleteSubdirectoriesAndFiles,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Deny);
        sec.AddAccessRule(denyRule);
        dirInfo.SetAccessControl(sec);

        var store = new ActivityLogStore(roRoot);
        store.Append(new ActivityLogEntry(DateTime.Now, "INFO", "RO", "ShouldNotCrash"));
        store.Clear();
        Assert.Empty(store.LoadRecent());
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
