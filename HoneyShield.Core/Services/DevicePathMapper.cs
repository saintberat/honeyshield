using System.Collections.Concurrent;
using HoneyShield.Core.Native;

namespace HoneyShield.Core.Services;

public sealed class DevicePathMapper
{
    private readonly Func<Dictionary<string, string>> _mappingProvider;
    private readonly string _windowsDir;
    private volatile KeyValuePair<string, string>[] _sortedDeviceMappings = [];

    public DevicePathMapper()
        : this(Win32ProcessNative.QueryAllDosDeviceMappings, Environment.GetFolderPath(Environment.SpecialFolder.Windows))
    {
    }

    internal DevicePathMapper(Func<Dictionary<string, string>> mappingProvider, string windowsDirectory)
    {
        _mappingProvider = mappingProvider;
        _windowsDir = windowsDirectory.TrimEnd('\\');
        Refresh();
    }

    public void Refresh()
    {
        var map = new Dictionary<string, string>(_mappingProvider(), StringComparer.OrdinalIgnoreCase);

        _sortedDeviceMappings = map
            .OrderByDescending(static x => x.Key.Length)
            .ToArray();
    }

    public string NormalizePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return string.Empty;

        string path = rawPath.Trim().Replace('/', '\\');

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            path = path[4..];
        }
        else if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        if (path.StartsWith(@"\SystemRoot", StringComparison.OrdinalIgnoreCase))
        {
            string rest = path["\\SystemRoot".Length..];
            path = _windowsDir + rest;
        }
        else if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            string? mapped = TryMapDevicePath(path);
            if (mapped is null)
            {
                Refresh();
                mapped = TryMapDevicePath(path);
            }

            if (mapped is not null)
                path = mapped;
        }

        if (path.Length >= 2 && path[1] == ':' && char.IsLetter(path[0]))
        {
            try
            {
                path = Path.GetFullPath(path);
            }
            catch
            {

            }
        }

        return path;
    }

    private string? TryMapDevicePath(string path)
    {
        var snapshot = _sortedDeviceMappings;
        foreach (var kvp in snapshot)
        {
            if (path.Equals(kvp.Key, StringComparison.OrdinalIgnoreCase))
                return kvp.Value + "\\";

            if (path.StartsWith(kvp.Key + "\\", StringComparison.OrdinalIgnoreCase))
            {
                string remainder = path[kvp.Key.Length..];
                return kvp.Value + remainder;
            }
        }

        return null;
    }

    public static bool ArePathsEqual(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
            return false;

        return string.Equals(left.TrimEnd('\\'), right.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
    }
}
