using System.Text;
using System.Text.Json;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class ActivityLogStore
{
    public const long DefaultMaxFileBytes = 5L * 1024 * 1024;
    public const int MaxArchivedFiles = 3;

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions CompactJsonOptions = new() { WriteIndented = false };

    private readonly string _logsDirectory;
    private readonly string _logFilePath;
    private readonly long _maxFileBytes;
    private readonly object _lock = new();

    public ActivityLogStore(string dataDirectory)
        : this(dataDirectory, DefaultMaxFileBytes)
    {
    }

    internal ActivityLogStore(string dataDirectory, long maxFileBytes)
    {
        _logsDirectory = Path.Combine(dataDirectory, "Logs");
        _logFilePath = Path.Combine(_logsDirectory, "events.jsonl");
        _maxFileBytes = maxFileBytes > 0 ? maxFileBytes : DefaultMaxFileBytes;

        TryEnsureDirectory();
    }

    public string LogFilePath => _logFilePath;

    public void Append(ActivityLogEntry entry)
    {
        lock (_lock)
        {
            try
            {
                if (!TryEnsureDirectory())
                    return;

                RotateIfNeeded();
                string jsonLine = JsonSerializer.Serialize(entry, CompactJsonOptions);
                File.AppendAllText(_logFilePath, jsonLine + Environment.NewLine, Utf8NoBom);
            }
            catch (UnauthorizedAccessException)
            {

            }
            catch (IOException)
            {

            }
        }
    }

    public IReadOnlyList<ActivityLogEntry> LoadRecent(int maxCount = 300)
    {
        if (maxCount <= 0)
            return [];

        lock (_lock)
        {
            var results = new List<ActivityLogEntry>(Math.Min(maxCount, 300));
            foreach (string filePath in EnumerateLogFilesNewestFirst())
            {
                if (!File.Exists(filePath))
                    continue;

                try
                {
                    var lines = ReadAllLinesShared(filePath);
                    for (int i = lines.Count - 1; i >= 0; i--)
                    {
                        string line = lines[i];
                        if (string.IsNullOrWhiteSpace(line))
                            continue;

                        try
                        {
                            var entry = JsonSerializer.Deserialize<ActivityLogEntry>(line, CompactJsonOptions);
                            if (entry is not null)
                            {
                                results.Add(entry);
                                if (results.Count >= maxCount)
                                    return results;
                            }
                        }
                        catch
                        {

                        }
                    }
                }
                catch (UnauthorizedAccessException)
                {

                }
                catch (IOException)
                {

                }
            }

            return results;
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            foreach (string filePath in EnumerateLogFilesNewestFirst())
            {
                try
                {
                    if (File.Exists(filePath))
                        File.Delete(filePath);
                }
                catch (UnauthorizedAccessException)
                {

                }
                catch (IOException)
                {

                }
            }
        }
    }

    private bool TryEnsureDirectory()
    {
        try
        {
            if (!Directory.Exists(_logsDirectory))
                Directory.CreateDirectory(_logsDirectory);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private void RotateIfNeeded()
    {
        if (!File.Exists(_logFilePath))
            return;

        var info = new FileInfo(_logFilePath);
        if (info.Length < _maxFileBytes)
            return;

        string oldestArchive = GetArchivePath(MaxArchivedFiles);
        if (File.Exists(oldestArchive))
            File.Delete(oldestArchive);

        for (int index = MaxArchivedFiles - 1; index >= 1; index--)
        {
            string source = GetArchivePath(index);
            if (File.Exists(source))
            {
                File.Move(source, GetArchivePath(index + 1), overwrite: true);
            }
        }

        File.Move(_logFilePath, GetArchivePath(1), overwrite: true);
    }

    private IEnumerable<string> EnumerateLogFilesNewestFirst()
    {
        yield return _logFilePath;
        for (int index = 1; index <= MaxArchivedFiles; index++)
        {
            yield return GetArchivePath(index);
        }
    }

    private string GetArchivePath(int index) =>
        Path.Combine(_logsDirectory, $"events.{index}.jsonl");

    private static List<string> ReadAllLinesShared(string path)
    {
        var lines = new List<string>();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Utf8NoBom, detectEncodingFromByteOrderMarks: true);
        while (reader.ReadLine() is string line)
        {
            lines.Add(line);
        }

        return lines;
    }
}
