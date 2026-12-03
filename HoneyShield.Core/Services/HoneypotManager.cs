using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class HoneypotManager
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _dataDirectory;
    private readonly string _manifestPath;
    private readonly DevicePathMapper _pathMapper;
    private readonly ConcurrentDictionary<string, HoneypotEntry> _byPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _persistLock = new();

    public static IReadOnlyList<HoneypotTemplate> BuiltInTemplates { get; } =
    [
        new(
            Id: "priority_passwords",
            DisplayName: "Öncelikli Şifre Yem Dosyası (!00_passwords.txt)",
            FileName: "!00_passwords.txt",
            Description: "Alfabetik tarayan ransomware ve stealer zararlılarını ilk adımda yakalamak için başa yerleşir.",
            DefaultContent: """
                # HONEYSHIELD CANARY DECOY - DO NOT MODIFY OR OPEN
                # Synthetic credentials for intrusion/ransomware detection
                [Corporate VPN]
                host=vpn-decoy.internal.local
                username=admin_canary
                password=Canary!Trap#9482_Synthetic

                [Cloud Root]
                portal=https://console.decoy.local
                api_key=HS_DECOY_KEY_0000000000000000
                secret=HS_DECOY_SECRET_999999999999
                """),
        new(
            Id: "passwords",
            DisplayName: "Klasik Şifre Dosyası (passwords.txt)",
            FileName: "passwords.txt",
            Description: "Infostealer zararlılarının ilk aradığı klasik dosya adı.",
            DefaultContent: """
                # HONEYSHIELD DECOY FILE
                Bank Portal: canary-user / TrapPass_48291!
                Email Backup: recovery@decoy.local / Decoy#7710
                SSH Root Key Passphrase: synthetic_canary_phrase_do_not_use
                """),
        new(
            Id: "crypto_seed",
            DisplayName: "Kripto Cüzdan Seed Yemi (crypto_wallet_seed.txt)",
            FileName: "crypto_wallet_seed.txt",
            Description: "Kripto cüzdan hırsızı (clipper/stealer) yazılımları tetikleyen sahte seed dosyası.",
            DefaultContent: """
                # HONEYSHIELD CRYPTO DECOY - SYNTHETIC WORDS
                wallet_type=decoy_ledger_vault
                seed_words=canary trap shield decoy monitor alert guard protect verify trace lock vault
                """),
        new(
            Id: "env_secrets",
            DisplayName: "Geliştirici Ortam Değişkenleri (.env.backup)",
            FileName: ".env.backup",
            Description: "Geliştirici ortam anahtarlarını tarayan zararlılar için sahte .env dosyası.",
            DefaultContent: """
                # HONEYSHIELD CANARY ENV
                AWS_ACCESS_KEY_ID=AKIADECOY00000000000
                AWS_SECRET_ACCESS_KEY=synthetic_decoy_secret_key_for_honeypot_only
                STRIPE_LIVE_KEY=sk_live_decoy_000000000000000000
                DATABASE_URL=postgres://canary:decoy@127.0.0.1:5432/decoy_db
                """),
        new(
            Id: "tail_backup",
            DisplayName: "Sonda Duran Yedek Kodlar (zzz_backup_codes.txt)",
            FileName: "zzz_backup_codes.txt",
            Description: "Klasörü tersten veya sondan şifreleyen ransomware zararlılarını yakalar.",
            DefaultContent: """
                # HONEYSHIELD TAIL CANARY
                2FA_RECOVERY_1=0000-1111-DECOY
                2FA_RECOVERY_2=2222-3333-TRAP
                """)
    ];

    public HoneypotManager(string dataDirectory, DevicePathMapper? pathMapper = null)
    {
        _dataDirectory = dataDirectory;
        if (!Directory.Exists(dataDirectory))
        {
            try
            {
                Directory.CreateDirectory(dataDirectory);
            }
            catch (UnauthorizedAccessException)
            {

            }
        }
        _manifestPath = Path.Combine(dataDirectory, "honeypots.json");
        _pathMapper = pathMapper ?? new DevicePathMapper();
        LoadManifest();
    }

    public IReadOnlyCollection<HoneypotEntry> GetAllHoneypots() =>
        _byPath.Values.OrderBy(x => x.FilePath, StringComparer.OrdinalIgnoreCase).ToList();

    public bool IsHoneypotPath(string? rawPath, out HoneypotEntry? entry)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(rawPath))
            return false;

        if (_byPath.TryGetValue(rawPath, out var direct) && direct.IsActive)
        {
            entry = direct;
            return true;
        }

        string normalized = _pathMapper.NormalizePath(rawPath);
        if (!string.Equals(normalized, rawPath, StringComparison.OrdinalIgnoreCase)
            && _byPath.TryGetValue(normalized, out var found)
            && found.IsActive)
        {
            entry = found;
            return true;
        }

        return false;
    }

    internal bool IsNormalizedHoneypotPath(string? normalizedPath, out HoneypotEntry? entry)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(normalizedPath))
            return false;

        if (_byPath.TryGetValue(normalizedPath, out var found) && found.IsActive)
        {
            entry = found;
            return true;
        }

        return false;
    }

    public IReadOnlyList<HoneypotEntry> DeployHoneypots(
        IEnumerable<string> directories,
        IEnumerable<string> templateIds,
        bool hideFiles)
    {
        var templates = BuiltInTemplates
            .Where(t => templateIds.Contains(t.Id, StringComparer.OrdinalIgnoreCase))
            .ToList();

        var deployed = new List<HoneypotEntry>();

        foreach (string dir in directories.Where(d => !string.IsNullOrWhiteSpace(d)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            string normalizedDir = _pathMapper.NormalizePath(dir);
            Directory.CreateDirectory(normalizedDir);

            foreach (var template in templates)
            {
                string filePath = Path.Combine(normalizedDir, template.FileName);
                var entry = DeploySingleFile(filePath, template.Id, template.DefaultContent, hideFiles);
                deployed.Add(entry);
            }
        }

        SaveManifest();
        return deployed;
    }

    public HoneypotEntry DeployCustomHoneypot(string filePath, string? content = null, bool hideFile = false)
    {
        string normalized = _pathMapper.NormalizePath(filePath);
        string? parent = Path.GetDirectoryName(normalized);
        if (!string.IsNullOrWhiteSpace(parent))
            Directory.CreateDirectory(parent);

        string payload = content ?? BuiltInTemplates[1].DefaultContent;
        var entry = DeploySingleFile(normalized, "custom", payload, hideFile, customContent: payload);
        SaveManifest();
        return entry;
    }

    public IReadOnlyList<(HoneypotEntry Entry, string Issue)> VerifyIntegrity()
    {
        var issues = new List<(HoneypotEntry, string)>();

        foreach (var entry in _byPath.Values.Where(x => x.IsActive))
        {
            if (!File.Exists(entry.FilePath))
            {
                issues.Add((entry, "Yem dosyası silinmiş veya taşınmış."));
                continue;
            }

            string currentHash = ComputeSha256(entry.FilePath);
            if (!string.Equals(currentHash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                issues.Add((entry, "Yem dosyasının içeriği değiştirilmiş (olası şifreleme/müdahale)."));
            }
        }

        return issues;
    }

    public int RepairMissingOrTampered(bool hideFiles)
    {
        int repaired = 0;
        foreach (var entry in _byPath.Values.Where(x => x.IsActive).ToList())
        {
            bool needsRepair = !File.Exists(entry.FilePath)
                || !string.Equals(ComputeSha256(entry.FilePath), entry.Sha256, StringComparison.OrdinalIgnoreCase);

            if (!needsRepair)
                continue;

            string? dir = Path.GetDirectoryName(entry.FilePath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            if (entry.TemplateId.Equals("custom", StringComparison.OrdinalIgnoreCase))
            {
                string customPayload = entry.CustomContent ?? BuiltInTemplates[1].DefaultContent;
                DeploySingleFile(entry.FilePath, "custom", customPayload, entry.IsHidden, customContent: entry.CustomContent ?? customPayload);
            }
            else
            {
                var template = BuiltInTemplates.FirstOrDefault(t => t.Id.Equals(entry.TemplateId, StringComparison.OrdinalIgnoreCase))
                    ?? BuiltInTemplates[1];
                DeploySingleFile(entry.FilePath, template.Id, template.DefaultContent, hideFiles);
            }
            repaired++;
        }

        if (repaired > 0)
            SaveManifest();

        return repaired;
    }

    public int RemoveHoneypotsInDirectory(string directory, bool includeCustom = false, bool deleteFilesFromDisk = true)
    {
        if (string.IsNullOrWhiteSpace(directory))
            return 0;

        string normalizedDir = _pathMapper.NormalizePath(directory).TrimEnd('\\');
        int removed = 0;

        foreach (var entry in _byPath.Values.ToList())
        {
            if (!includeCustom && entry.TemplateId.Equals("custom", StringComparison.OrdinalIgnoreCase))
                continue;

            string? parentDir = Path.GetDirectoryName(entry.FilePath);
            if (!DevicePathMapper.ArePathsEqual(parentDir, normalizedDir))
                continue;

            if (_byPath.TryRemove(entry.FilePath, out _))
            {
                if (deleteFilesFromDisk)
                    TryDeleteDecoyFile(entry.FilePath);
                removed++;
            }
        }

        if (removed > 0)
            SaveManifest();

        return removed;
    }

    public int CleanupOrphanedBuiltInHoneypots(
        IEnumerable<string> activeDirectories,
        IEnumerable<string> activeTemplateIds,
        bool deleteFilesFromDisk = true)
    {
        var activeDirSet = new HashSet<string>(
            activeDirectories
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(d => _pathMapper.NormalizePath(d).TrimEnd('\\')),
            StringComparer.OrdinalIgnoreCase);

        var activeTemplateSet = new HashSet<string>(
            activeTemplateIds.Where(t => !string.IsNullOrWhiteSpace(t)),
            StringComparer.OrdinalIgnoreCase);

        int removed = 0;
        foreach (var entry in _byPath.Values.ToList())
        {

            if (entry.TemplateId.Equals("custom", StringComparison.OrdinalIgnoreCase))
                continue;

            string parentDir = (Path.GetDirectoryName(entry.FilePath) ?? string.Empty).TrimEnd('\\');
            bool keep = activeDirSet.Contains(parentDir) && activeTemplateSet.Contains(entry.TemplateId);
            if (keep)
                continue;

            if (_byPath.TryRemove(entry.FilePath, out _))
            {
                if (deleteFilesFromDisk)
                    TryDeleteDecoyFile(entry.FilePath);
                removed++;
            }
        }

        if (removed > 0)
            SaveManifest();

        return removed;
    }

    public bool RemoveHoneypot(Guid id, bool deleteFileFromDisk = true)
    {
        var target = _byPath.Values.FirstOrDefault(x => x.Id == id);
        if (target is null)
            return false;

        _byPath.TryRemove(target.FilePath, out _);

        if (deleteFileFromDisk && File.Exists(target.FilePath))
        {
            ClearReadOnlyAndHidden(target.FilePath);
            File.Delete(target.FilePath);
        }

        SaveManifest();
        return true;
    }

    private HoneypotEntry DeploySingleFile(
        string normalizedPath,
        string templateId,
        string content,
        bool hideFile,
        string? customContent = null)
    {
        if (File.Exists(normalizedPath))
        {
            ClearReadOnlyAndHidden(normalizedPath);
        }

        File.WriteAllText(normalizedPath, content);

        if (hideFile)
        {
            File.SetAttributes(normalizedPath, File.GetAttributes(normalizedPath) | FileAttributes.Hidden);
        }

        var existingId = _byPath.TryGetValue(normalizedPath, out var existing) ? existing.Id : Guid.NewGuid();
        var entry = new HoneypotEntry
        {
            Id = existingId,
            FilePath = normalizedPath,
            TemplateId = templateId,
            CustomContent = customContent,
            CreatedUtc = DateTime.UtcNow,
            Sha256 = ComputeSha256(normalizedPath),
            IsHidden = hideFile,
            IsActive = true
        };

        _byPath[normalizedPath] = entry;
        return entry;
    }

    private static void TryDeleteDecoyFile(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                ClearReadOnlyAndHidden(filePath);
                File.Delete(filePath);
            }
        }
        catch
        {

        }
    }

    private static void ClearReadOnlyAndHidden(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            attrs &= ~(FileAttributes.ReadOnly | FileAttributes.Hidden);
            File.SetAttributes(path, attrs);
        }
        catch
        {

        }
    }

    public static string ComputeSha256(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash);
    }

    private void LoadManifest()
    {
        if (!File.Exists(_manifestPath))
            return;

        try
        {
            string json = File.ReadAllText(_manifestPath);
            var items = JsonSerializer.Deserialize<List<HoneypotEntry>>(json, JsonOptions);
            if (items is null)
                return;

            foreach (var item in items)
            {
                string norm = _pathMapper.NormalizePath(item.FilePath);
                item.FilePath = norm;
                _byPath[norm] = item;
            }
        }
        catch
        {

        }
    }

    private void SaveManifest()
    {
        TrySaveManifest(out _);
    }

    internal bool TrySaveManifest(out string? errorMessage)
    {
        lock (_persistLock)
        {
            try
            {
                if (!Directory.Exists(_dataDirectory))
                    Directory.CreateDirectory(_dataDirectory);

                var items = _byPath.Values.OrderBy(x => x.FilePath, StringComparer.OrdinalIgnoreCase).ToList();
                string json = JsonSerializer.Serialize(items, JsonOptions);
                File.WriteAllText(_manifestPath, json);
                errorMessage = null;
                return true;
            }
            catch (UnauthorizedAccessException ex)
            {
                errorMessage = $"Yem listesi kaydedilemedi (yönetici izni gerekiyor): {ex.Message}";
                return false;
            }
            catch (IOException ex)
            {
                errorMessage = $"Yem listesi kaydedilemedi: {ex.Message}";
                return false;
            }
        }
    }
}
