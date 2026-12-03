using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;

namespace HoneyShield.Core.Services;

public sealed class PersistenceCleanerService
{
    private const long MaxScriptInspectionBytes = 256 * 1024;

    private static readonly HashSet<string> StartupScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bat", ".cmd", ".vbs", ".ps1", ".js", ".wsf"
    };

    private static readonly HashSet<string> InterpreterNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"
    };

    internal interface IRegistryRunStore
    {
        IReadOnlyList<RegistryRunValue> GetRunValues(bool isMachine, bool is64BitView, bool isRunOnce);
        bool DeleteRunValue(bool isMachine, bool is64BitView, bool isRunOnce, string valueName);
    }

    internal sealed record RegistryRunValue(string ValueName, string ValueData, string LocationLabel);

    internal interface IStartupFolderProvider
    {
        IEnumerable<(string FolderPath, string ScopeLabel)> GetStartupFolders();
    }

    private readonly IRegistryRunStore _registryStore;
    private readonly IStartupFolderProvider _startupFolderProvider;
    private readonly Func<string, string, (int ExitCode, string StdOut, string StdErr)> _taskCommandRunner;
    private readonly Func<string, (string TargetPath, string Arguments)?> _shortcutResolver;
    private readonly string _windowsDir;

    public PersistenceCleanerService()
        : this(
            new WindowsRegistryRunStore(),
            new WindowsStartupFolderProvider(),
            RunSchtasks,
            ResolveWindowsShortcut,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows))
    {
    }

    internal PersistenceCleanerService(
        IRegistryRunStore registryStore,
        IStartupFolderProvider startupFolderProvider,
        Func<string, string, (int ExitCode, string StdOut, string StdErr)> taskCommandRunner,
        Func<string, (string TargetPath, string Arguments)?>? shortcutResolver = null,
        string? windowsDirectory = null)
    {
        _registryStore = registryStore;
        _startupFolderProvider = startupFolderProvider;
        _taskCommandRunner = taskCommandRunner;
        _shortcutResolver = shortcutResolver ?? ResolveWindowsShortcut;
        _windowsDir = (windowsDirectory ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)).TrimEnd('\\');
    }

    public IReadOnlyList<string> CleanForExecutable(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return [];

        string normalizedTarget;
        try
        {
            normalizedTarget = Path.GetFullPath(Environment.ExpandEnvironmentVariables(executablePath.Trim().Trim('"')));
        }
        catch
        {
            return [];
        }

        if (IsInsideWindowsDirectory(normalizedTarget))
            return [];

        var cleaned = new List<string>();
        CleanRegistryRunKeys(normalizedTarget, cleaned);
        CleanStartupFolders(normalizedTarget, cleaned);
        CleanScheduledTasks(normalizedTarget, cleaned);
        return cleaned;
    }

    private void CleanRegistryRunKeys(string normalizedTarget, List<string> cleaned)
    {
        bool[] hives = [false, true];
        bool[] views = [true, false];
        bool[] runOnceFlags = [false, true];

        foreach (bool isMachine in hives)
        {
            foreach (bool is64Bit in views)
            {
                foreach (bool isRunOnce in runOnceFlags)
                {
                    IReadOnlyList<RegistryRunValue> entries;
                    try
                    {
                        entries = _registryStore.GetRunValues(isMachine, is64Bit, isRunOnce);
                    }
                    catch
                    {
                        continue;
                    }

                    foreach (var entry in entries)
                    {
                        if (!CommandMatchesTarget(entry.ValueData, normalizedTarget))
                            continue;

                        try
                        {
                            if (_registryStore.DeleteRunValue(isMachine, is64Bit, isRunOnce, entry.ValueName))
                            {
                                cleaned.Add($"Registry: {entry.LocationLabel}\\{entry.ValueName}");
                            }
                        }
                        catch
                        {

                        }
                    }
                }
            }
        }
    }

    private void CleanStartupFolders(string normalizedTarget, List<string> cleaned)
    {
        string targetFileName = Path.GetFileName(normalizedTarget);

        foreach (var (folderPath, scopeLabel) in _startupFolderProvider.GetStartupFolders())
        {
            if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
                continue;

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(folderPath).ToList();
            }
            catch
            {
                continue;
            }

            foreach (string file in files)
            {
                string ext = Path.GetExtension(file);
                try
                {
                    if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var resolved = _shortcutResolver(file);
                        if (resolved is not null)
                        {
                            bool targetMatches = PathMatchesTarget(resolved.Value.TargetPath, normalizedTarget);
                            bool interpreterMatches = IsInterpreterTarget(resolved.Value.TargetPath)
                                && CommandMatchesTarget(resolved.Value.Arguments, normalizedTarget);

                            if (targetMatches || interpreterMatches)
                            {
                                File.Delete(file);
                                cleaned.Add($"Startup Kısayolu ({scopeLabel}): {file}");
                            }
                        }
                    }
                    else if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        if (PathMatchesTarget(file, normalizedTarget)
                            || Path.GetFileName(file).Equals(targetFileName, StringComparison.OrdinalIgnoreCase))
                        {
                            File.Delete(file);
                            cleaned.Add($"Startup Çalıştırılabilir ({scopeLabel}): {file}");
                        }
                    }
                    else if (StartupScriptExtensions.Contains(ext))
                    {
                        var fi = new FileInfo(file);
                        if (fi.Length <= MaxScriptInspectionBytes)
                        {
                            string scriptBody = File.ReadAllText(file);
                            string expandedBody = Environment.ExpandEnvironmentVariables(scriptBody);
                            if (ContainsPathReference(scriptBody, normalizedTarget)
                                || ContainsPathReference(expandedBody, normalizedTarget))
                            {
                                File.Delete(file);
                                cleaned.Add($"Startup Betiği ({scopeLabel}): {file}");
                            }
                        }
                    }
                }
                catch
                {

                }
            }
        }
    }

    private void CleanScheduledTasks(string normalizedTarget, List<string> cleaned)
    {
        var (exitCode, stdOut, _) = _taskCommandRunner("schtasks.exe", "/Query /XML");
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return;

        foreach (XDocument doc in ParseTaskDocuments(stdOut))
        {
            foreach (XElement taskEl in doc.Descendants().Where(e => e.Name.LocalName.Equals("Task", StringComparison.OrdinalIgnoreCase)))
            {
                string? uri = taskEl.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName.Equals("URI", StringComparison.OrdinalIgnoreCase))
                    ?.Value?.Trim();

                if (string.IsNullOrWhiteSpace(uri))
                    continue;

                if (uri.Contains(StartupTaskService.DefaultTaskName, StringComparison.OrdinalIgnoreCase))
                    continue;

                bool matchesTarget = false;
                foreach (XElement execEl in taskEl.Descendants().Where(e => e.Name.LocalName.Equals("Exec", StringComparison.OrdinalIgnoreCase)))
                {
                    string? command = execEl.Elements().FirstOrDefault(e => e.Name.LocalName.Equals("Command", StringComparison.OrdinalIgnoreCase))?.Value;
                    string? args = execEl.Elements().FirstOrDefault(e => e.Name.LocalName.Equals("Arguments", StringComparison.OrdinalIgnoreCase))?.Value;

                    if (CommandMatchesTarget(command, normalizedTarget)
                        || (IsInterpreterTarget(command) && CommandMatchesTarget(args, normalizedTarget)))
                    {
                        matchesTarget = true;
                        break;
                    }
                }

                if (!matchesTarget)
                    continue;

                var (delExit, _, _) = _taskCommandRunner("schtasks.exe", $"/Delete /TN \"{uri}\" /F");
                if (delExit == 0)
                {
                    cleaned.Add($"Zamanlanmış Görev: {uri}");
                }
            }
        }
    }

    internal static bool CommandMatchesTarget(string? rawCommand, string normalizedTarget)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
            return false;

        string expanded = Environment.ExpandEnvironmentVariables(rawCommand.Trim());

        if (ContainsPathReference(expanded, normalizedTarget))
            return true;

        string extracted = ExtractExecutablePath(expanded);
        return !string.IsNullOrWhiteSpace(extracted) && PathMatchesTarget(extracted, normalizedTarget);
    }

    internal static bool ContainsPathReference(string text, string normalizedTarget)
    {
        if (string.IsNullOrWhiteSpace(text) || string.IsNullOrWhiteSpace(normalizedTarget))
            return false;

        if (ContainsPathWithBoundary(text, normalizedTarget))
            return true;

        foreach (string token in EnumerateCommandTokens(text))
        {
            if (PathMatchesTarget(token, normalizedTarget))
                return true;
        }

        return false;
    }

    private static bool ContainsPathWithBoundary(string text, string normalizedTarget)
    {
        int startIndex = 0;
        while (startIndex < text.Length)
        {
            int idx = text.IndexOf(normalizedTarget, startIndex, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
                return false;

            bool leadingOk = idx == 0 || IsCommandBoundaryChar(text[idx - 1]);
            int endIdx = idx + normalizedTarget.Length;
            bool trailingOk = endIdx == text.Length || IsCommandBoundaryChar(text[endIdx]);

            if (leadingOk && trailingOk)
                return true;

            startIndex = idx + 1;
        }

        return false;
    }

    private static bool IsCommandBoundaryChar(char ch) =>
        char.IsWhiteSpace(ch) || ch is '"' or '\'' or '=' or '(' or ')' or ';' or '&' or '|' or ',' or '<' or '>' or '\r' or '\n';

    private static IEnumerable<string> EnumerateCommandTokens(string text)
    {

        int i = 0;
        while (i < text.Length)
        {
            if (text[i] == '"' || text[i] == '\'')
            {
                char quote = text[i];
                int close = text.IndexOf(quote, i + 1);
                if (close > i + 1)
                {
                    yield return text[(i + 1)..close];
                    i = close + 1;
                    continue;
                }
            }
            i++;
        }

        char[] separators = [' ', '\t', '\r', '\n', '"', '\'', ';', '&', '|', ',', '=', '(', ')', '<', '>'];
        foreach (string part in text.Split(separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            yield return part;
        }
    }

    internal static string ExtractExecutablePath(string rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
            return string.Empty;

        string trimmed = Environment.ExpandEnvironmentVariables(rawCommand.Trim());
        if (trimmed.StartsWith('"'))
        {
            int closing = trimmed.IndexOf('"', 1);
            if (closing > 1)
                return trimmed[1..closing];
        }

        int searchStart = 0;
        while (searchStart < trimmed.Length)
        {
            int exeIdx = trimmed.IndexOf(".exe", searchStart, StringComparison.OrdinalIgnoreCase);
            if (exeIdx < 0)
                break;

            int endIdx = exeIdx + 4;
            if (endIdx == trimmed.Length || char.IsWhiteSpace(trimmed[endIdx]))
                return trimmed[..endIdx].Trim();

            searchStart = endIdx;
        }

        int spaceIdx = trimmed.IndexOf(' ');
        return spaceIdx > 0 ? trimmed[..spaceIdx] : trimmed;
    }

    private static bool PathMatchesTarget(string? candidatePath, string normalizedTarget)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
            return false;

        try
        {
            string expanded = Environment.ExpandEnvironmentVariables(candidatePath.Trim().Trim('"'));
            if (!Path.IsPathFullyQualified(expanded))
                return false;

            string fullCandidate = Path.GetFullPath(expanded);
            return DevicePathMapper.ArePathsEqual(fullCandidate, normalizedTarget);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsInterpreterTarget(string? pathOrCommand)
    {
        if (string.IsNullOrWhiteSpace(pathOrCommand))
            return false;

        string exe = ExtractExecutablePath(pathOrCommand);
        string name = Path.GetFileName(exe);
        return !string.IsNullOrWhiteSpace(name) && InterpreterNames.Contains(name);
    }

    private bool IsInsideWindowsDirectory(string path) =>
        !string.IsNullOrWhiteSpace(_windowsDir)
        && path.StartsWith(_windowsDir + "\\", StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<XDocument> ParseTaskDocuments(string xmlOutput)
    {
        var docs = new List<XDocument>();
        try
        {
            docs.Add(XDocument.Parse(xmlOutput));
            return docs;
        }
        catch
        {

        }

        var parts = Regex.Split(xmlOutput, @"(?=<\?xml\b)", RegexOptions.IgnoreCase);
        foreach (string part in parts)
        {
            if (string.IsNullOrWhiteSpace(part))
                continue;

            try
            {
                docs.Add(XDocument.Parse(part.Trim()));
            }
            catch
            {

            }
        }

        return docs;
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSchtasks(string fileName, string arguments) =>
        StartupTaskService.RunSchtasks(fileName, arguments);

    internal static (string TargetPath, string Arguments)? ResolveWindowsShortcut(string lnkPath)
    {
        object? comObj = null;
        try
        {
            var clsid = new Guid("00021401-0000-0000-C000-000000000046");
            Type? shellLinkType = Type.GetTypeFromCLSID(clsid);
            if (shellLinkType is null)
                return null;

            comObj = Activator.CreateInstance(shellLinkType);
            if (comObj is not IShellLinkW link || comObj is not IPersistFile persistFile)
                return null;

            persistFile.Load(lnkPath, 0);

            var targetBuf = new StringBuilder(1024);
            link.GetPath(targetBuf, targetBuf.Capacity, IntPtr.Zero, 0);

            var argsBuf = new StringBuilder(1024);
            link.GetArguments(argsBuf, argsBuf.Capacity);

            return (targetBuf.ToString(), argsBuf.ToString());
        }
        catch
        {
            return null;
        }
        finally
        {
            if (comObj is not null && Marshal.IsComObject(comObj))
                Marshal.ReleaseComObject(comObj);
        }
    }

    internal static bool TryCreateShortcut(string lnkPath, string targetPath, string arguments = "")
    {
        object? comObj = null;
        try
        {
            var clsid = new Guid("00021401-0000-0000-C000-000000000046");
            Type? shellLinkType = Type.GetTypeFromCLSID(clsid);
            if (shellLinkType is null)
                return false;

            comObj = Activator.CreateInstance(shellLinkType);
            if (comObj is not IShellLinkW link || comObj is not IPersistFile persistFile)
                return false;

            link.SetPath(targetPath);
            if (!string.IsNullOrEmpty(arguments))
                link.SetArguments(arguments);

            persistFile.Save(lnkPath, true);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (comObj is not null && Marshal.IsComObject(comObj))
                Marshal.ReleaseComObject(comObj);
        }
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig]
        int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }

    private sealed class WindowsRegistryRunStore : IRegistryRunStore
    {
        private const string RunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string RunOnceSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";

        public IReadOnlyList<RegistryRunValue> GetRunValues(bool isMachine, bool is64BitView, bool isRunOnce)
        {
            var results = new List<RegistryRunValue>();
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(
                isMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                is64BitView ? RegistryView.Registry64 : RegistryView.Registry32);

            string subKeyPath = isRunOnce ? RunOnceSubKey : RunSubKey;
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
                return results;

            string hiveLabel = isMachine ? "HKLM" : "HKCU";
            string viewLabel = is64BitView ? "64-bit" : "WOW6432Node";
            string label = $"{hiveLabel} ({viewLabel})\\{subKeyPath}";

            foreach (string name in key.GetValueNames())
            {
                string? val = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                if (!string.IsNullOrWhiteSpace(val))
                    results.Add(new RegistryRunValue(name, val, label));
            }

            return results;
        }

        public bool DeleteRunValue(bool isMachine, bool is64BitView, bool isRunOnce, string valueName)
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(
                isMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                is64BitView ? RegistryView.Registry64 : RegistryView.Registry32);

            string subKeyPath = isRunOnce ? RunOnceSubKey : RunSubKey;
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: true);
            if (key is null)
                return false;

            if (key.GetValue(valueName) is null)
                return false;

            key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
    }

    private sealed class WindowsStartupFolderProvider : IStartupFolderProvider
    {
        public IEnumerable<(string FolderPath, string ScopeLabel)> GetStartupFolders()
        {
            string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (!string.IsNullOrWhiteSpace(userStartup))
                yield return (userStartup, "Kullanıcı");

            string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (!string.IsNullOrWhiteSpace(commonStartup))
                yield return (commonStartup, "Tüm Kullanıcılar");
        }
    }
}
