using HoneyShield.Core.Models;
using HoneyShield.Core.Native;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class EtwHoneypotSensorTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldEtwTests_" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void HandleKernelFileRecord_EventId36Rundown_CachesMappingWithoutEmittingHit_ThenReadWithNullNameHits()
    {
        string dataDir = Path.Combine(_tempRoot, "data");
        string decoyDir = Path.Combine(_tempRoot, "decoys");
        string rootDrive = Path.GetPathRoot(decoyDir)!.TrimEnd('\\');

        var mapper = new DevicePathMapper(
            () => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"\Device\HarddiskVolume7"] = rootDrive
            },
            Environment.GetFolderPath(Environment.SpecialFolder.Windows));

        var manager = new HoneypotManager(dataDir, mapper);
        var entry = manager.DeployCustomHoneypot(Path.Combine(decoyDir, "secret.txt"), "CANARY");
        var inspector = new ProcessInspector(mapper);
        using var sensor = new EtwHoneypotSensor(manager, inspector, mapper);

        var hits = new List<RawHoneypotEtwHit>();
        sensor.HoneypotTouched += hits.Add;

        string ntDecoyPath = @"\Device\HarddiskVolume7" + entry.FilePath[rootDrive.Length..];
        const ulong fileObj = 0xFFFF880012345678UL;
        const ulong fileKey = 0xFFFF8800AABBCCDDUL;

        sensor.HandleKernelFileRecord(new ProcessKernelFileRecord(
            EventId: 36,
            ProcessId: 4444,
            ProcessName: "reader.exe",
            FileObject: fileObj,
            FileKey: fileKey,
            RawFileName: ntDecoyPath,
            CreateOptions: null,
            TimestampUtc: DateTime.UtcNow,
            IsRundown: true));

        Assert.Empty(hits);
        Assert.True(sensor.TryResolveCachedPath(fileObj, fileKey, out string cached));
        Assert.Equal(entry.FilePath, cached);

        sensor.HandleKernelFileRecord(new ProcessKernelFileRecord(
            EventId: 15,
            ProcessId: 4444,
            ProcessName: "reader.exe",
            FileObject: fileObj,
            FileKey: 0,
            RawFileName: null,
            CreateOptions: null,
            TimestampUtc: DateTime.UtcNow));

        Assert.Single(hits);
        Assert.Equal(HoneypotAccessOperation.Read, hits[0].Operation);
        Assert.Equal(entry.FilePath, hits[0].HoneypotPath);
    }

    [Fact]
    public void SeedPreExistingOpenHandles_FiltersToTrackedHoneypotsAndSurvivesLargeHandleTraffic()
    {
        string dataDir = Path.Combine(_tempRoot, "data2");
        string decoyDir = Path.Combine(_tempRoot, "decoys2");
        var mapper = new DevicePathMapper(
            () => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows));

        var manager = new HoneypotManager(dataDir, mapper);
        var entry = manager.DeployCustomHoneypot(Path.Combine(decoyDir, "vault.txt"), "CANARY");
        using var sensor = new EtwHoneypotSensor(manager, new ProcessInspector(mapper), mapper);

        var hits = new List<RawHoneypotEtwHit>();
        sensor.HoneypotTouched += hits.Add;

        const ulong decoyFileObj = 0xFFFF990000001111UL;
        var simulatedHandles = new List<(ulong FileObject, string Path)>(40_005);
        for (int i = 0; i < 40_000; i++)
        {
            simulatedHandles.Add(((ulong)(i + 100), $@"C:\Windows\System32\noise_{i}.dll"));
        }
        simulatedHandles.Add((decoyFileObj, entry.FilePath));

        int seeded = sensor.SeedPreExistingOpenHandles(() => simulatedHandles);
        Assert.Equal(1, seeded);

        for (int i = 0; i < 33_000; i++)
        {
            sensor.HandleKernelFileRecord(new ProcessKernelFileRecord(
                EventId: 10,
                ProcessId: 5000,
                ProcessName: "noise.exe",
                FileObject: (ulong)(1_000_000 + i),
                FileKey: 0,
                RawFileName: $@"C:\Temp\noise_file_{i}.tmp",
                CreateOptions: null,
                TimestampUtc: DateTime.UtcNow));
        }

        Assert.True(sensor.TryResolveCachedPath(decoyFileObj, 0, out string resolved));
        Assert.Equal(entry.FilePath, resolved);

        sensor.HandleKernelFileRecord(new ProcessKernelFileRecord(
            EventId: 15,
            ProcessId: 7777,
            ProcessName: "preexisting.exe",
            FileObject: decoyFileObj,
            FileKey: 0,
            RawFileName: null,
            CreateOptions: null,
            TimestampUtc: DateTime.UtcNow));

        Assert.Single(hits);
        Assert.Equal(7777, hits[0].ProcessId);
    }

    [Fact]
    public void Win32ProcessNative_EnumerateOpenDiskFileHandles_CompletesWithoutDeadlock()
    {
        var handles = Win32ProcessNative.EnumerateOpenDiskFileHandles();
        Assert.NotNull(handles);
        Assert.All(handles, h =>
        {
            Assert.True(h.Pid > 4);
            Assert.NotEqual(0UL, h.FileObject);
            Assert.False(string.IsNullOrWhiteSpace(h.Path));
        });
    }

    [Fact]
    public void Win32ProcessNative_TryEnableSeDebugPrivilege_DoesNotThrow()
    {
        Exception? ex = Record.Exception(() =>
        {
            _ = Win32ProcessNative.TryEnableSeDebugPrivilege();
        });
        Assert.Null(ex);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
