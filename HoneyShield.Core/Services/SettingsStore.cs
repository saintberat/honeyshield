using System.Text.Json;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _settingsPath;
    private readonly string _dataDirectory;

    public SettingsStore(string dataDirectory)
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
        _settingsPath = Path.Combine(dataDirectory, "settings.json");
    }

    public HoneyShieldSettings Load()
    {
        if (File.Exists(_settingsPath))
        {
            try
            {
                string json = File.ReadAllText(_settingsPath);
                var loaded = JsonSerializer.Deserialize<HoneyShieldSettings>(json, JsonOptions);
                if (loaded is not null)
                {
                    if (loaded.ProtectedDirectories.Count == 0)
                        loaded.ProtectedDirectories = GetDefaultProtectedDirectories();
                    if (loaded.SelectedTemplateIds.Count == 0)
                        loaded.SelectedTemplateIds = ["priority_passwords", "passwords", "crypto_seed", "env_secrets"];
                    return loaded;
                }
            }
            catch
            {

            }
        }

        var defaults = new HoneyShieldSettings
        {
            ProtectedDirectories = GetDefaultProtectedDirectories()
        };
        TrySave(defaults, out _);
        return defaults;
    }

    public void Save(HoneyShieldSettings settings)
    {
        if (!Directory.Exists(_dataDirectory))
            Directory.CreateDirectory(_dataDirectory);

        string json = JsonSerializer.Serialize(settings, JsonOptions);
        File.WriteAllText(_settingsPath, json);
    }

    public bool TrySave(HoneyShieldSettings settings, out string? errorMessage)
    {
        try
        {
            Save(settings);
            errorMessage = null;
            return true;
        }
        catch (UnauthorizedAccessException ex)
        {
            errorMessage = $"Ayarlar yazılamadı (yönetici izni gerekiyor): {ex.Message}";
            return false;
        }
        catch (IOException ex)
        {
            errorMessage = $"Ayarlar dosyasına yazılamadı: {ex.Message}";
            return false;
        }
    }

    public static List<string> GetDefaultProtectedDirectories()
    {
        var dirs = new List<string>();
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (!string.IsNullOrWhiteSpace(desktop))
            dirs.Add(desktop);
        if (!string.IsNullOrWhiteSpace(docs))
            dirs.Add(docs);
        if (!string.IsNullOrWhiteSpace(userProfile))
            dirs.Add(Path.Combine(userProfile, "Downloads"));

        return dirs.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
