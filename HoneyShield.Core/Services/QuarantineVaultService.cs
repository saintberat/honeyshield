using System.Security.Cryptography;
using System.Text.Json;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class QuarantineVaultService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly string _vaultDirectory;
    private readonly string _keyFilePath;
    private readonly string _windowsDir;
    private readonly byte[]? _overrideKeyForTests;
    private readonly object _lock = new();

    public QuarantineVaultService(string vaultDirectory)
        : this(vaultDirectory, null, Environment.GetFolderPath(Environment.SpecialFolder.Windows))
    {
    }

    internal QuarantineVaultService(string vaultDirectory, byte[]? testMasterKey, string windowsDirectory)
    {
        _vaultDirectory = vaultDirectory;
        _keyFilePath = Path.Combine(vaultDirectory, "vault.key.dpapi");
        _overrideKeyForTests = testMasterKey;
        _windowsDir = windowsDirectory.TrimEnd('\\');
        if (!Directory.Exists(_vaultDirectory))
        {
            try
            {
                Directory.CreateDirectory(_vaultDirectory);
            }
            catch (UnauthorizedAccessException)
            {

            }
        }
    }

    public string VaultDirectory => _vaultDirectory;

    public IReadOnlyList<QuarantineRecord> ListRecords()
    {
        var records = new List<QuarantineRecord>();
        if (!Directory.Exists(_vaultDirectory))
            return records;

        IEnumerable<string> metaFiles;
        try
        {
            metaFiles = Directory.EnumerateFiles(_vaultDirectory, "*.meta.json").ToList();
        }
        catch (UnauthorizedAccessException)
        {
            return records;
        }
        catch (IOException)
        {
            return records;
        }

        foreach (string metaFile in metaFiles)
        {
            try
            {
                string json = File.ReadAllText(metaFile);
                var record = JsonSerializer.Deserialize<QuarantineRecord>(json, JsonOptions);
                if (record is not null)
                    records.Add(record);
            }
            catch
            {

            }
        }

        return records.OrderByDescending(r => r.QuarantinedUtc).ToList();
    }

    public async Task<QuarantineRecord> QuarantineFileAsync(
        string executablePath,
        ProcessContext process,
        string honeypotPathTouched,
        string reason,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            throw new ArgumentException("Karantinaya alınacak dosya yolu boş olamaz.", nameof(executablePath));

        string fullPath = Path.GetFullPath(executablePath);
        ValidateSafeToQuarantine(fullPath, process);

        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Karantinaya alınacak çalıştırılabilir dosya bulunamadı.", fullPath);

        byte[] plainBytes = await ReadAllBytesWithRetryAsync(fullPath, cancellationToken);
        string sha256 = string.IsNullOrWhiteSpace(process.Sha256)
            ? Convert.ToHexString(SHA256.HashData(plainBytes))
            : process.Sha256;

        Guid id = Guid.NewGuid();
        string encryptedFileName = $"{id:N}.quar";
        string encryptedFilePath = Path.Combine(_vaultDirectory, encryptedFileName);
        string metaFilePath = Path.Combine(_vaultDirectory, $"{id:N}.meta.json");

        byte[] key = GetOrCreateMasterKey();
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plainBytes.Length];
        byte[] tag = new byte[TagSize];

        using (var aes = new AesGcm(key, TagSize))
        {
            aes.Encrypt(nonce, plainBytes, ciphertext, tag);
        }

        await using (var fs = new FileStream(encryptedFilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            await fs.WriteAsync(nonce, cancellationToken);
            await fs.WriteAsync(tag, cancellationToken);
            await fs.WriteAsync(ciphertext, cancellationToken);
        }

        var record = new QuarantineRecord
        {
            Id = id,
            QuarantinedUtc = DateTime.UtcNow,
            OriginalPath = fullPath,
            OriginalFileName = Path.GetFileName(fullPath),
            ProcessName = process.EffectiveProcessName,
            Pid = process.EffectivePid,
            Sha256 = sha256,
            EncryptedFileName = encryptedFileName,
            Reason = reason,
            HoneypotPathTouched = honeypotPathTouched,
            SignerSubject = process.SignerSubject,
            SignatureTrust = process.SignatureTrust,
            FileSizeBytes = plainBytes.LongLength
        };

        string metaJson = JsonSerializer.Serialize(record, JsonOptions);
        await File.WriteAllTextAsync(metaFilePath, metaJson, cancellationToken);

        await DeleteFileWithRetryAsync(fullPath, cancellationToken);

        return record;
    }

    public async Task AttachCleanedPersistenceArtifactsAsync(
        Guid recordId,
        IReadOnlyList<string> artifacts,
        CancellationToken cancellationToken = default)
    {
        if (artifacts.Count == 0)
            return;

        string metaPath = Path.Combine(_vaultDirectory, $"{recordId:N}.meta.json");
        if (!File.Exists(metaPath))
            return;

        string json = await File.ReadAllTextAsync(metaPath, cancellationToken);
        var record = JsonSerializer.Deserialize<QuarantineRecord>(json, JsonOptions);
        if (record is null)
            return;

        lock (_lock)
        {
            record.CleanedPersistenceArtifacts = artifacts.ToList();
            string updatedJson = JsonSerializer.Serialize(record, JsonOptions);
            File.WriteAllText(metaPath, updatedJson);
        }
    }

    public async Task<string> RestoreFileAsync(Guid recordId, string? targetPath = null, CancellationToken cancellationToken = default)
    {
        string metaPath = Path.Combine(_vaultDirectory, $"{recordId:N}.meta.json");
        if (!File.Exists(metaPath))
            throw new FileNotFoundException("Karantina kaydı bulunamadı.", metaPath);

        string json = await File.ReadAllTextAsync(metaPath, cancellationToken);
        var record = JsonSerializer.Deserialize<QuarantineRecord>(json, JsonOptions)
            ?? throw new InvalidDataException("Karantina metadata dosyası okunamadı.");

        string quarPath = Path.Combine(_vaultDirectory, record.EncryptedFileName);
        if (!File.Exists(quarPath))
            throw new FileNotFoundException("Şifreli karantina dosyası bulunamadı.", quarPath);

        byte[] payload = await File.ReadAllBytesAsync(quarPath, cancellationToken);
        if (payload.Length < NonceSize + TagSize)
            throw new InvalidDataException("Karantina dosyası bozuk.");

        ReadOnlySpan<byte> span = payload;
        ReadOnlySpan<byte> nonce = span[..NonceSize];
        ReadOnlySpan<byte> tag = span.Slice(NonceSize, TagSize);
        ReadOnlySpan<byte> ciphertext = span[(NonceSize + TagSize)..];

        byte[] plaintext = new byte[ciphertext.Length];
        byte[] key = GetOrCreateMasterKey();

        using (var aes = new AesGcm(key, TagSize))
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
        }

        string actualSha = Convert.ToHexString(SHA256.HashData(plaintext));
        if (!string.Equals(actualSha, record.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("Geri yüklenen dosyanın SHA-256 bütünlük doğrulaması başarısız.");

        string destination = string.IsNullOrWhiteSpace(targetPath) ? record.OriginalPath : Path.GetFullPath(targetPath);
        string? dir = Path.GetDirectoryName(destination);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        await File.WriteAllBytesAsync(destination, plaintext, cancellationToken);

        File.Delete(quarPath);
        File.Delete(metaPath);

        return destination;
    }

    public bool DeletePermanently(Guid recordId)
    {
        string metaPath = Path.Combine(_vaultDirectory, $"{recordId:N}.meta.json");
        string quarPath = Path.Combine(_vaultDirectory, $"{recordId:N}.quar");

        bool removed = false;
        if (File.Exists(quarPath))
        {
            File.Delete(quarPath);
            removed = true;
        }
        if (File.Exists(metaPath))
        {
            File.Delete(metaPath);
            removed = true;
        }

        return removed;
    }

    private void ValidateSafeToQuarantine(string fullPath, ProcessContext process)
    {
        if (process.IsProtectedSystemProcess)
            throw new InvalidOperationException($"Korunan sistem süreci karantinaya alınamaz: {process.EffectiveProcessName}");

        string[] blockedSystemDirs =
        [
            Path.Combine(_windowsDir, "System32"),
            Path.Combine(_windowsDir, "SysWOW64"),
            Path.Combine(_windowsDir, "WinSxS")
        ];

        foreach (string sysDir in blockedSystemDirs)
        {
            if (fullPath.StartsWith(sysDir + "\\", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Windows sistem dizinindeki dosya karantinaya alınamaz: {fullPath}");
        }

        string? selfExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(selfExe) && DevicePathMapper.ArePathsEqual(fullPath, selfExe))
            throw new InvalidOperationException("HoneyShield kendi çalıştırılabilir dosyasını karantinaya alamaz.");
    }

    private byte[] GetOrCreateMasterKey()
    {
        if (_overrideKeyForTests is not null)
            return _overrideKeyForTests;

        lock (_lock)
        {
            if (File.Exists(_keyFilePath))
            {
                byte[] protectedKey = File.ReadAllBytes(_keyFilePath);
                return ProtectedData.Unprotect(protectedKey, null, DataProtectionScope.CurrentUser);
            }

            byte[] rawKey = RandomNumberGenerator.GetBytes(32);
            byte[] encryptedKey = ProtectedData.Protect(rawKey, null, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(_keyFilePath, encryptedKey);
            return rawKey;
        }
    }

    private static async Task<byte[]> ReadAllBytesWithRetryAsync(string path, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 8; attempt++)
        {
            try
            {
                await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var ms = new MemoryStream();
                await fs.CopyToAsync(ms, ct);
                return ms.ToArray();
            }
            catch (IOException) when (attempt < 7)
            {
                await Task.Delay(150, ct);
            }
        }

        return await File.ReadAllBytesAsync(path, ct);
    }

    private static async Task DeleteFileWithRetryAsync(string path, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                if (!File.Exists(path))
                    return;

                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);

                File.Delete(path);
                return;
            }
            catch (Exception ex) when ((ex is IOException || ex is UnauthorizedAccessException) && attempt < 9)
            {
                await Task.Delay(200, ct);
            }
        }
    }
}
