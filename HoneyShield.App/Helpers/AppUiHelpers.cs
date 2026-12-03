using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.App.Helpers;

internal static partial class AppUiHelpers
{
    private static readonly char[] InvalidFileNameChars = Path.GetInvalidFileNameChars();

    public static bool FilterLogEntry(ActivityLogEntry? entry, string? selectedLevel, string? searchQuery)
    {
        if (entry is null)
            return false;

        if (!string.IsNullOrWhiteSpace(selectedLevel)
            && !selectedLevel.Equals("Tümü", StringComparison.OrdinalIgnoreCase)
            && !entry.Level.Equals(selectedLevel.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string query = searchQuery?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(query))
            return true;

        return entry.TimestampLocal.ToString("dd.MM HH:mm:ss", CultureInfo.InvariantCulture).Contains(query, StringComparison.OrdinalIgnoreCase)
            || entry.TimestampLocal.ToString("HH:mm:ss", CultureInfo.InvariantCulture).Contains(query, StringComparison.OrdinalIgnoreCase)
            || entry.Level.Contains(query, StringComparison.OrdinalIgnoreCase)
            || entry.Category.Contains(query, StringComparison.OrdinalIgnoreCase)
            || entry.Message.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    public static bool ValidateCustomHoneypotPath(
        string? selectedDirectory,
        string? rawFileName,
        out string fullPath,
        out string errorMessage)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(selectedDirectory))
        {
            errorMessage = "Lütfen yem dosyasının oluşturulacağı hedef klasörü seçin.";
            return false;
        }

        string dirTrimmed = selectedDirectory.Trim();
        if (!Path.IsPathFullyQualified(dirTrimmed))
        {
            errorMessage = "Hedef klasör tam yol olmalıdır.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(rawFileName))
        {
            errorMessage = "Lütfen bir dosya adı girin (ör. gizli_anahtar.txt).";
            return false;
        }

        string nameTrimmed = rawFileName.Trim();
        if (nameTrimmed is "." or ".."
            || nameTrimmed.Contains('\\')
            || nameTrimmed.Contains('/')
            || nameTrimmed.Contains(':')
            || nameTrimmed.Contains("..", StringComparison.Ordinal)
            || nameTrimmed.IndexOfAny(InvalidFileNameChars) >= 0)
        {
            errorMessage = "Dosya adı geçersiz karakterler veya klasör ayırıcıları (\\, /, :, ..) içeremez.";
            return false;
        }

        try
        {
            string normalizedDir = Path.GetFullPath(dirTrimmed)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            string combined = Path.GetFullPath(Path.Combine(normalizedDir, nameTrimmed));

            if (!combined.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(Path.GetFileName(combined), nameTrimmed, StringComparison.Ordinal))
            {
                errorMessage = "Dosya yolu seçilen klasör dışına çıkamaz.";
                return false;
            }

            fullPath = combined;
            errorMessage = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Geçersiz dosya yolu: {ex.Message}";
            return false;
        }
    }

    public static bool TryNormalizeSha256(string? input, out string normalizedUpperHex, out string errorMessage)
    {
        normalizedUpperHex = string.Empty;
        if (string.IsNullOrWhiteSpace(input))
        {
            errorMessage = "Lütfen 64 karakterlik bir SHA-256 hash değeri girin.";
            return false;
        }

        string trimmed = input.Trim();
        if (!Sha256HexRegex().IsMatch(trimmed))
        {
            errorMessage = "Geçersiz SHA-256 biçimi. Tam olarak 64 adet hexadecimal (0-9, A-F) karakter girilmelidir.";
            return false;
        }

        normalizedUpperHex = trimmed.ToUpperInvariant();
        errorMessage = string.Empty;
        return true;
    }

    public static bool ContainsAllowlistDuplicate(
        IEnumerable<AllowlistEntry> existing,
        AllowlistKind kind,
        string candidateValue)
    {
        string trimmed = candidateValue.Trim();
        foreach (var entry in existing)
        {
            if (entry.Kind != kind || string.IsNullOrWhiteSpace(entry.Value))
                continue;

            switch (kind)
            {
                case AllowlistKind.Sha256:
                    if (string.Equals(entry.Value.Trim(), trimmed, StringComparison.OrdinalIgnoreCase))
                        return true;
                    break;

                case AllowlistKind.ExactPath:
                    if (DevicePathMapper.ArePathsEqual(entry.Value, trimmed))
                        return true;
                    break;

                case AllowlistKind.DirectoryPrefix:
                    string normExisting = entry.Value.Trim().TrimEnd('\\', '/');
                    string normCandidate = trimmed.TrimEnd('\\', '/');
                    if (DevicePathMapper.ArePathsEqual(normExisting, normCandidate))
                        return true;
                    break;
            }
        }

        return false;
    }

    public static string FormatByteSize(long bytes)
    {
        if (bytes < 0)
            return "0 B";
        if (bytes < 1024)
            return $"{bytes} B";
        if (bytes < 1024 * 1024)
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KB");
        return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F2} MB");
    }

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256HexRegex();
}
