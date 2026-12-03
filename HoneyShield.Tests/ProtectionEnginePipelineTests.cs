using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class ProtectionEnginePipelineTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldEngineTests_" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task EnginePipeline_DetectsQuarantinesRestoresAndAllowlists()
    {
        string dataDir = Path.Combine(_tempRoot, "data");
        string decoyDir = Path.Combine(_tempRoot, "decoys");
        string binDir = Path.Combine(_tempRoot, "untrusted_app");
        Directory.CreateDirectory(binDir);

        using var engine = new ProtectionEngine(dataDir);
        engine.UpdateSettings(s =>
        {
            s.Mode = ProtectionMode.AskFirst;
            s.ProtectedDirectories = [decoyDir];
            s.SelectedTemplateIds = ["passwords"];
        });

        var deployed = engine.DeployConfiguredHoneypots();
        Assert.Single(deployed);

        string fakeAppPath = Path.Combine(binDir, "untrusted_stealer.exe");
        await File.WriteAllBytesAsync(fakeAppPath, "UNTRUSTED_STEALER_BYTES_v1"u8.ToArray());
        string expectedSha = HoneypotManager.ComputeSha256(fakeAppPath);

        HoneypotAccessEvent? raisedEvent = null;
        engine.ThreatAlertRaised += ev => raisedEvent = ev;

        var procCtx = new ProcessContext
        {
            Pid = 999999,
            ProcessName = "untrusted_stealer.exe",
            ImagePath = fakeAppPath,
            Sha256 = expectedSha,
            SignatureTrust = SignatureTrust.Unsigned
        };

        var result = await engine.EvaluateAndRespondAsync(
            deployed[0].FilePath,
            HoneypotAccessOperation.Read,
            procCtx,
            isSimulated: true);

        Assert.NotNull(result);
        Assert.NotNull(raisedEvent);
        Assert.Equal(result!.EventId, raisedEvent!.EventId);

        await engine.ResolveThreatAsync(result.EventId, UserThreatAction.TerminateAndQuarantine);

        Assert.False(File.Exists(fakeAppPath));
        var records = engine.Quarantine.ListRecords();
        Assert.Single(records);
        Assert.Equal(expectedSha, records[0].Sha256);

        await engine.RestoreFromQuarantineAsync(records[0].Id, addToAllowlist: true);
        Assert.True(File.Exists(fakeAppPath));
        Assert.Empty(engine.Quarantine.ListRecords());

        var secondResult = await engine.EvaluateAndRespondAsync(
            deployed[0].FilePath,
            HoneypotAccessOperation.Read,
            procCtx,
            isSimulated: true);

        Assert.Null(secondResult);
    }

    [Fact]
    public void ProcessInspector_AttributesInterpreterChildToUntrustedParent_NotExplorer()
    {
        string tempBinDir = Path.Combine(_tempRoot, "attrib");
        Directory.CreateDirectory(tempBinDir);
        string dropperPath = Path.Combine(tempBinDir, "dropper.exe");
        File.WriteAllBytes(dropperPath, [0x4D, 0x5A, 0x01, 0x02]);

        var inspector = new ProcessInspector();

        inspector.RecordProcessStart(91001, 500, dropperPath, null);
        inspector.RecordProcessStart(91002, 91001, @"C:\Windows\System32\cmd.exe", "cmd.exe /c type passwords.txt");

        var ctxFromDropper = inspector.InspectProcess(91002, "cmd.exe");
        Assert.Equal(91001, ctxFromDropper.EffectivePid);
        Assert.Equal("dropper.exe", ctxFromDropper.EffectiveProcessName);
        Assert.Equal(dropperPath, ctxFromDropper.EffectiveImagePath);
        Assert.Equal(SignatureTrust.Unsigned, ctxFromDropper.SignatureTrust);

        inspector.RecordProcessStart(92001, 500, @"C:\Windows\explorer.exe", null);
        inspector.RecordProcessStart(92002, 92001, @"C:\Windows\System32\cmd.exe", "cmd.exe");

        var ctxFromExplorer = inspector.InspectProcess(92002, "cmd.exe");
        Assert.Equal(92002, ctxFromExplorer.EffectivePid);
        Assert.Equal("cmd.exe", ctxFromExplorer.EffectiveProcessName);
    }

    [Fact]
    public void ProtectionEngine_PersistsLogsAcrossInstancesAndExposesSensorAndDirectoryCleanup()
    {
        string dataDir = Path.Combine(_tempRoot, "persist_data");
        string dirA = Path.Combine(_tempRoot, "dirA");
        string dirB = Path.Combine(_tempRoot, "dirB");

        using (var engine1 = new ProtectionEngine(dataDir))
        {
            Assert.Equal(dataDir, engine1.DataDirectory);
            Assert.NotNull(engine1.SensorStatus);
            engine1.UpdateSettings(s =>
            {
                s.ProtectedDirectories = [dirA, dirB];
                s.SelectedTemplateIds = ["passwords"];
            });
            engine1.DeployConfiguredHoneypots();
            engine1.DeployCustomHoneypot(Path.Combine(dirB, "custom_canary.txt"), "CUSTOM", hideFile: false);

            int removed = engine1.RemoveProtectedDirectory(dirB, removeDeployedHoneypots: true);
            Assert.Equal(1, removed);
            Assert.Single(engine1.Settings.ProtectedDirectories);
            Assert.True(File.Exists(Path.Combine(dirB, "custom_canary.txt")));
            Assert.False(File.Exists(Path.Combine(dirB, "passwords.txt")));
        }

        using (var engine2 = new ProtectionEngine(dataDir))
        {
            var logs = engine2.GetRecentActivityLogs();
            Assert.NotEmpty(logs);
            engine2.ClearActivityLogs();
            Assert.Empty(engine2.GetRecentActivityLogs());
        }
    }

    [Fact]
    public async Task EvaluateAndRespond_AutoQuarantine_PopulatesSuspendedPidsOnEvent()
    {
        string dataDir = Path.Combine(_tempRoot, "auto_data");
        string decoyDir = Path.Combine(_tempRoot, "auto_decoys");
        string binDir = Path.Combine(_tempRoot, "auto_bin");
        Directory.CreateDirectory(binDir);

        var baseTime = new DateTime(2026, 11, 30, 11, 0, 0, DateTimeKind.Utc);
        var snapshot = new Dictionary<int, ContainmentService.ProcessTreeNode>
        {
            [5001] = new(5001, 500, "dropper.exe", Path.Combine(binDir, "dropper.exe"), baseTime),
            [5002] = new(5002, 5001, "worker.exe", Path.Combine(binDir, "worker.exe"), baseTime.AddMilliseconds(50))
        };
        var containment = new ContainmentService(
            () => snapshot,
            _ => (true, "ok"),
            _ => (true, "ok"),
            _ => (true, "ok"),
            selfPid: 99999);

        using var engine = new ProtectionEngine(dataDir, containment);
        engine.UpdateSettings(s =>
        {
            s.Mode = ProtectionMode.AutoQuarantineUnsigned;
            s.ProtectedDirectories = [decoyDir];
            s.SelectedTemplateIds = ["passwords"];
        });

        var deployed = engine.DeployConfiguredHoneypots();
        string dropperPath = Path.Combine(binDir, "dropper.exe");
        await File.WriteAllBytesAsync(dropperPath, "UNSIGNED_DROPPER_BYTES"u8.ToArray());

        var procCtx = new ProcessContext
        {
            Pid = 5001,
            ProcessName = "dropper.exe",
            ImagePath = dropperPath,
            Sha256 = HoneypotManager.ComputeSha256(dropperPath),
            SignatureTrust = SignatureTrust.Unsigned
        };

        var ev = await engine.EvaluateAndRespondAsync(
            deployed[0].FilePath,
            HoneypotAccessOperation.Read,
            procCtx,
            isSimulated: true);

        Assert.NotNull(ev);
        Assert.True(ev!.IsResolved);
        Assert.Equal([5001, 5002], ev.SuspendedPids);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
