using HoneyShield.Core.Models;
using HoneyShield.Core.Native;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class AllowlistAndSignatureTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "HoneyShieldSigTests_" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void VerifyAuthenticodeSignature_RecognizesCatalogSignedWindowsBinaries()
    {
        string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        foreach (string exe in new[] { "svchost.exe", "SearchProtocolHost.exe", "SearchIndexer.exe", "SearchFilterHost.exe" })
        {
            string fullPath = Path.Combine(sysDir, exe);
            if (!File.Exists(fullPath))
                continue;

            var (trust, subject) = Win32ProcessNative.VerifyAuthenticodeSignature(fullPath);
            Assert.True(trust == SignatureTrust.TrustedMicrosoft, $"{exe} returned {trust} (subject='{subject}')");
            Assert.Contains("Microsoft", subject, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void VerifyAuthenticodeSignature_DetectsUnsignedBinary()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeExe = Path.Combine(_tempDir, "unsigned_probe.exe");
        File.WriteAllBytes(fakeExe, [0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03]);

        var (trust, _) = Win32ProcessNative.VerifyAuthenticodeSignature(fakeExe);
        Assert.Equal(SignatureTrust.Unsigned, trust);
    }

    [Fact]
    public void AllowlistEngine_AllowsTrustedMicrosoftNoise_BlocksMasqueradingUnsignedBinary()
    {
        var engine = new AllowlistEngine(selfPid: 99999, windowsDir: @"C:\Windows");
        var settings = new HoneyShieldSettings { Mode = ProtectionMode.AutoQuarantineUnsigned };

        var realDefender = new ProcessContext
        {
            Pid = 1200,
            ProcessName = "MsMpEng.exe",
            ImagePath = @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            SignatureTrust = SignatureTrust.TrustedMicrosoft
        };
        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(realDefender, HoneypotAccessOperation.Read, settings));

        var fakeOneDrive = new ProcessContext
        {
            Pid = 4321,
            ProcessName = "OneDrive.exe",
            ImagePath = @"C:\Users\victim\AppData\Local\Temp\OneDrive.exe",
            SignatureTrust = SignatureTrust.Unsigned
        };
        Assert.Equal(ThreatVerdict.AutoQuarantineRecommended, engine.Evaluate(fakeOneDrive, HoneypotAccessOperation.Read, settings));

        var explorerRead = new ProcessContext
        {
            Pid = 5000,
            ProcessName = "explorer.exe",
            ImagePath = @"C:\Windows\explorer.exe",
            SignatureTrust = SignatureTrust.TrustedMicrosoft
        };
        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(explorerRead, HoneypotAccessOperation.Read, settings));
        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(explorerRead, HoneypotAccessOperation.Delete, settings));

        var windowsApp = new ProcessContext
        {
            Pid = 5100,
            ProcessName = "Microsoft.Photos.exe",
            ImagePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"WindowsApps\Microsoft.Windows.Photos\Microsoft.Photos.exe"),
            SignatureTrust = SignatureTrust.TrustedMicrosoft
        };
        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(windowsApp, HoneypotAccessOperation.Open, settings));

        var dllHost = new ProcessContext
        {
            Pid = 5200,
            ProcessName = "dllhost.exe",
            ImagePath = @"C:\Windows\System32\dllhost.exe",
            SignatureTrust = SignatureTrust.TrustedMicrosoft
        };
        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(dllHost, HoneypotAccessOperation.Read, settings));

        var powershell = new ProcessContext
        {
            Pid = 5300,
            ProcessName = "powershell.exe",
            ImagePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            SignatureTrust = SignatureTrust.TrustedMicrosoft
        };
        Assert.Equal(ThreatVerdict.SuspiciousRequiresDecision, engine.Evaluate(powershell, HoneypotAccessOperation.Read, settings));
    }

    [Fact]
    public void AllowlistEngine_RespectsUserSha256Rule()
    {
        var engine = new AllowlistEngine(selfPid: 99999);
        var settings = new HoneyShieldSettings
        {
            Mode = ProtectionMode.AskFirst,
            Allowlist =
            [
                new AllowlistEntry
                {
                    Kind = AllowlistKind.Sha256,
                    Value = "ABCD1234",
                    Note = "Trusted tool"
                }
            ]
        };

        var ctx = new ProcessContext
        {
            Pid = 7777,
            ProcessName = "custom_backup.exe",
            ImagePath = @"D:\Tools\custom_backup.exe",
            Sha256 = "abcd1234",
            SignatureTrust = SignatureTrust.Unsigned
        };

        Assert.Equal(ThreatVerdict.IgnoredAllowlisted, engine.Evaluate(ctx, HoneypotAccessOperation.Read, settings));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
