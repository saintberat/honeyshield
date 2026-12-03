using System.Diagnostics;
using System.Text;
using System.Xml.Linq;
using HoneyShield.Core.Native;

namespace HoneyShield.Core.Services;

public sealed class StartupTaskService
{
    public const string DefaultTaskName = "HoneyShieldAutoStart";
    private static readonly XNamespace TaskNamespace = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    private readonly string _taskName;
    private readonly Func<string, string, (int ExitCode, string StdOut, string StdErr)> _commandRunner;
    private readonly Func<bool> _isElevated;

    public StartupTaskService()
        : this(DefaultTaskName, RunSchtasks, Win32ProcessNative.IsCurrentProcessElevated)
    {
    }

    internal StartupTaskService(
        string taskName,
        Func<string, string, (int ExitCode, string StdOut, string StdErr)> commandRunner,
        Func<bool> isElevated)
    {
        _taskName = string.IsNullOrWhiteSpace(taskName) ? DefaultTaskName : taskName;
        _commandRunner = commandRunner;
        _isElevated = isElevated;
    }

    public string TaskName => _taskName;

    public string BuildTaskXml(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            throw new ArgumentException("Çalıştırılabilir dosya yolu boş olamaz.", nameof(executablePath));

        string fullExePath = Path.GetFullPath(executablePath);
        string workingDir = Path.GetDirectoryName(fullExePath) ?? AppContext.BaseDirectory;

        var doc = new XDocument(
            new XDeclaration("1.0", "utf-16", null),
            new XElement(TaskNamespace + "Task",
                new XAttribute("version", "1.2"),
                new XElement(TaskNamespace + "RegistrationInfo",
                    new XElement(TaskNamespace + "Description",
                        "HoneyShield gerçek zamanlı fidye yazılımı ve infostealer koruması (yükseltilmiş açılış görevi).")),
                new XElement(TaskNamespace + "Triggers",
                    new XElement(TaskNamespace + "LogonTrigger",
                        new XElement(TaskNamespace + "Enabled", "true"))),
                new XElement(TaskNamespace + "Principals",
                    new XElement(TaskNamespace + "Principal",
                        new XAttribute("id", "Author"),
                        new XElement(TaskNamespace + "LogonType", "InteractiveToken"),
                        new XElement(TaskNamespace + "RunLevel", "HighestAvailable"))),
                new XElement(TaskNamespace + "Settings",
                    new XElement(TaskNamespace + "MultipleInstancesPolicy", "IgnoreNew"),
                    new XElement(TaskNamespace + "DisallowStartIfOnBatteries", "false"),
                    new XElement(TaskNamespace + "StopIfGoingOnBatteries", "false"),
                    new XElement(TaskNamespace + "AllowHardTerminate", "false"),
                    new XElement(TaskNamespace + "StartWhenAvailable", "true"),
                    new XElement(TaskNamespace + "RunOnlyIfNetworkAvailable", "false"),
                    new XElement(TaskNamespace + "AllowStartOnDemand", "true"),
                    new XElement(TaskNamespace + "Enabled", "true"),
                    new XElement(TaskNamespace + "Hidden", "false"),
                    new XElement(TaskNamespace + "RunOnlyIfIdle", "false"),
                    new XElement(TaskNamespace + "WakeToRun", "false"),
                    new XElement(TaskNamespace + "ExecutionTimeLimit", "PT0S"),
                    new XElement(TaskNamespace + "Priority", "7")),
                new XElement(TaskNamespace + "Actions",
                    new XAttribute("Context", "Author"),
                    new XElement(TaskNamespace + "Exec",
                        new XElement(TaskNamespace + "Command", fullExePath),
                        new XElement(TaskNamespace + "Arguments", "--minimized"),
                        new XElement(TaskNamespace + "WorkingDirectory", workingDir)))));

        using var writer = new StringWriter();
        doc.Save(writer);
        return writer.ToString();
    }

    public bool Enable(string executablePath, out string message)
    {
        if (!_isElevated())
        {
            message = "Windows açılışında yönetici olarak otomatik başlatma görevi oluşturmak için HoneyShield'ı Yönetici (Administrator) olarak başlatmalısınız.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            message = "Geçerli bir HoneyShield çalıştırılabilir dosya yolu bulunamadı.";
            return false;
        }

        string tempXmlPath = Path.Combine(Path.GetTempPath(), $"hs_task_{Guid.NewGuid():N}.xml");
        try
        {
            string xml = BuildTaskXml(executablePath);
            File.WriteAllText(tempXmlPath, xml, Encoding.Unicode);

            var (exitCode, stdOut, stdErr) = _commandRunner(
                "schtasks.exe",
                $"/Create /TN \"{_taskName}\" /XML \"{tempXmlPath}\" /F");

            if (exitCode == 0)
            {
                message = "Windows açılışında yönetici yetkisiyle otomatik başlatma görevi etkinleştirildi.";
                return true;
            }

            string details = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
            message = string.IsNullOrWhiteSpace(details)
                ? $"Zamanlanmış görev oluşturulamadı (Çıkış kodu {exitCode})."
                : $"Zamanlanmış görev oluşturulamadı: {details}";
            return false;
        }
        catch (Exception ex)
        {
            message = $"Zamanlanmış görev oluşturulurken hata: {ex.Message}";
            return false;
        }
        finally
        {
            try
            {
                if (File.Exists(tempXmlPath))
                    File.Delete(tempXmlPath);
            }
            catch
            {

            }
        }
    }

    public bool Disable(out string message)
    {
        if (!_isElevated())
        {
            message = "Açılış otomatik başlatma görevini kaldırmak için Yönetici (Administrator) yetkisi gereklidir.";
            return false;
        }

        var (exitCode, stdOut, stdErr) = _commandRunner("schtasks.exe", $"/Delete /TN \"{_taskName}\" /F");
        if (exitCode == 0)
        {
            message = "Windows açılışında otomatik başlatma görevi kaldırıldı.";
            return true;
        }

        if (!IsEnabled())
        {
            message = "Windows açılışında otomatik başlatma görevi zaten kapalı.";
            return true;
        }

        string details = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
        message = string.IsNullOrWhiteSpace(details)
            ? $"Zamanlanmış görev kaldırılamadı (Çıkış kodu {exitCode})."
            : $"Zamanlanmış görev kaldırılamadı: {details}";
        return false;
    }

    public bool IsEnabled()
    {
        var (exitCode, stdOut, _) = _commandRunner("schtasks.exe", $"/Query /TN \"{_taskName}\" /XML");
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return false;

        try
        {
            var doc = XDocument.Parse(stdOut);
            var enabledEl = doc.Descendants().FirstOrDefault(e =>
                e.Name.LocalName.Equals("Enabled", StringComparison.OrdinalIgnoreCase)
                && e.Parent?.Name.LocalName.Equals("Settings", StringComparison.OrdinalIgnoreCase) == true);

            if (enabledEl is not null
                && bool.TryParse(enabledEl.Value.Trim(), out bool enabledVal))
            {
                return enabledVal;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool SyncPathIfEnabled(string currentExecutablePath)
    {
        if (string.IsNullOrWhiteSpace(currentExecutablePath) || !_isElevated())
            return false;

        var (exitCode, stdOut, _) = _commandRunner("schtasks.exe", $"/Query /TN \"{_taskName}\" /XML");
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return false;

        try
        {
            var doc = XDocument.Parse(stdOut);
            var enabledEl = doc.Descendants().FirstOrDefault(e =>
                e.Name.LocalName.Equals("Enabled", StringComparison.OrdinalIgnoreCase)
                && e.Parent?.Name.LocalName.Equals("Settings", StringComparison.OrdinalIgnoreCase) == true);
            if (enabledEl is not null && string.Equals(enabledEl.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase))
                return false;

            string? existingCmd = doc.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("Command", StringComparison.OrdinalIgnoreCase))?.Value?.Trim().Trim('"');
            string? existingArgs = doc.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("Arguments", StringComparison.OrdinalIgnoreCase))?.Value?.Trim();

            string currentFullPath = Path.GetFullPath(currentExecutablePath);
            bool samePath = !string.IsNullOrWhiteSpace(existingCmd) && DevicePathMapper.ArePathsEqual(existingCmd, currentFullPath);
            bool hasMinimizedArg = existingArgs is not null && existingArgs.Contains("--minimized", StringComparison.OrdinalIgnoreCase);

            if (samePath && hasMinimizedArg)
                return false;

            return Enable(currentFullPath, out _);
        }
        catch
        {
            return false;
        }
    }

    internal static (int ExitCode, string StdOut, string StdErr) RunSchtasks(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return (-1, string.Empty, "schtasks.exe başlatılamadı.");

            var stdoutTask = Task.Run(() => proc.StandardOutput.ReadToEnd());
            var stderrTask = Task.Run(() => proc.StandardError.ReadToEnd());

            if (!proc.WaitForExit(10_000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {

                }

                return (-1, string.Empty, "schtasks.exe zaman aşımına uğradı.");
            }

            Task.WaitAll([stdoutTask, stderrTask], TimeSpan.FromSeconds(2));
            string stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
            string stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            return (proc.ExitCode, stdout, stderr);
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }
    }
}
