using System.Security.Cryptography;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class QuarantineVaultServiceTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "HoneyShieldQuarTests_" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task QuarantineAndRestore_EncryptsDeletesAndVerifiesIntegrity()
    {
        string vaultDir = Path.Combine(_tempRoot, "vault");
        string sampleDir = Path.Combine(_tempRoot, "malware_sandbox");
        Directory.CreateDirectory(sampleDir);

        byte[] originalPayload = "FAKE_MALWARE_BINARY_SIGNATURE_PAYLOAD_1234567890"u8.ToArray();
        string originalExe = Path.Combine(sampleDir, "stealer_test.exe");
        await File.WriteAllBytesAsync(originalExe, originalPayload);

        byte[] testKey = RandomNumberGenerator.GetBytes(32);
        var vault = new QuarantineVaultService(vaultDir, testKey, @"C:\Windows");

        var process = new ProcessContext
        {
            Pid = 8888,
            ProcessName = "stealer_test.exe",
            ImagePath = originalExe,
            SignatureTrust = SignatureTrust.Unsigned
        };

        var record = await vault.QuarantineFileAsync(
            originalExe,
            process,
            @"C:\Users\test\Desktop\passwords.txt",
            "Read attempt on honeypot");

        Assert.False(File.Exists(originalExe));
        string quarPath = Path.Combine(vaultDir, record.EncryptedFileName);
        Assert.True(File.Exists(quarPath));

        byte[] encryptedBlob = await File.ReadAllBytesAsync(quarPath);
        Assert.True(encryptedBlob.Length >= 12 + 16 + originalPayload.Length);
        Assert.False(encryptedBlob.AsSpan(0, 12).SequenceEqual("FAKE_MALWARE"u8));
        Assert.False(encryptedBlob.SequenceEqual(originalPayload));

        string restoredPath = await vault.RestoreFileAsync(record.Id);
        Assert.Equal(originalExe, restoredPath);
        Assert.True(File.Exists(originalExe));
        Assert.Equal(originalPayload, await File.ReadAllBytesAsync(originalExe));
        Assert.Empty(vault.ListRecords());
    }

    [Fact]
    public async Task RestoreFile_ThrowsIfEncryptedVaultBlobIsTampered()
    {
        string vaultDir = Path.Combine(_tempRoot, "vault_tamper");
        string sampleDir = Path.Combine(_tempRoot, "sandbox2");
        Directory.CreateDirectory(sampleDir);

        string originalExe = Path.Combine(sampleDir, "bad.exe");
        await File.WriteAllBytesAsync(originalExe, [1, 2, 3, 4, 5, 6, 7, 8]);

        var vault = new QuarantineVaultService(vaultDir, RandomNumberGenerator.GetBytes(32), @"C:\Windows");
        var record = await vault.QuarantineFileAsync(
            originalExe,
            new ProcessContext { Pid = 9191, ProcessName = "bad.exe", ImagePath = originalExe },
            "passwords.txt",
            "Test");

        string quarPath = Path.Combine(vaultDir, record.EncryptedFileName);
        byte[] bytes = await File.ReadAllBytesAsync(quarPath);
        bytes[^1] ^= 0xFF;
        await File.WriteAllBytesAsync(quarPath, bytes);

        await Assert.ThrowsAnyAsync<CryptographicException>(() => vault.RestoreFileAsync(record.Id));
    }

    [Fact]
    public async Task QuarantineFile_BlocksSystem32Binaries()
    {
        var vault = new QuarantineVaultService(Path.Combine(_tempRoot, "vault_sys"), RandomNumberGenerator.GetBytes(32), @"C:\Windows");
        var ctx = new ProcessContext
        {
            Pid = 555,
            ProcessName = "notepad.exe",
            ImagePath = @"C:\Windows\System32\notepad.exe",
            IsProtectedSystemProcess = false
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            vault.QuarantineFileAsync(@"C:\Windows\System32\notepad.exe", ctx, "passwords.txt", "Test"));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
            Directory.Delete(_tempRoot, recursive: true);
    }
}
