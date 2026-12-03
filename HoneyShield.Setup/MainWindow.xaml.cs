using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows;
using Microsoft.Win32;

namespace HoneyShield.Setup;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        InstallPathBox.Text = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "HoneyShield");
    }

    private void OnCancelClick(object sender, RoutedEventArgs e) => Application.Current.Shutdown();

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        Application.Current.Shutdown();
    }

    private async void OnInstallClick(object sender, RoutedEventArgs e)
    {
        string targetDir = InstallPathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(targetDir))
        {
            MessageBox.Show("Geçerli bir kurulum klasörü girin.", "HoneyShield Kurulum", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        InstallButton.IsEnabled = false;
        CancelButton.IsEnabled = false;
        InstallProgress.Visibility = Visibility.Visible;
        InstallProgress.IsIndeterminate = true;
        StatusText.Text = "Dosyalar çıkarılıyor...";

        try
        {
            int sizeKb = 0;
            await Task.Run(() =>
            {
                foreach (var proc in Process.GetProcessesByName("HoneyShield.App"))
                {
                    try { proc.Kill(entireProcessTree: true); proc.WaitForExit(3000); } catch { }
                }

                Directory.CreateDirectory(targetDir);
                using Stream? zipStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("HoneyShield.Setup.payload.zip");
                if (zipStream is null)
                    throw new InvalidOperationException("Kurulum paketi bulunamadı.");

                using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read);
                archive.ExtractToDirectory(targetDir, overwriteFiles: true);

                string? selfExe = Environment.ProcessPath;
                string uninstallExe = Path.Combine(targetDir, "Uninstall.exe");
                if (!string.IsNullOrWhiteSpace(selfExe) && File.Exists(selfExe))
                    File.Copy(selfExe, uninstallExe, overwrite: true);

                long totalBytes = Directory.GetFiles(targetDir, "*", SearchOption.AllDirectories)
                    .Sum(f => new FileInfo(f).Length);
                sizeKb = (int)Math.Max(1, totalBytes / 1024);
            });

            string exePath = Path.Combine(targetDir, "HoneyShield.App.exe");
            string uninstallPath = Path.Combine(targetDir, "Uninstall.exe");

            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HoneyShield", writable: true))
            {
                key.SetValue("DisplayName", "HoneyShield");
                key.SetValue("DisplayIcon", $"{exePath},0");
                key.SetValue("DisplayVersion", "1.0.0");
                key.SetValue("Publisher", "HoneyShield");
                key.SetValue("InstallLocation", targetDir);
                key.SetValue("UninstallString", $"\"{uninstallPath}\" --uninstall");
                key.SetValue("EstimatedSize", sizeKb, RegistryValueKind.DWord);
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }

            string startMenuDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                "HoneyShield");
            Directory.CreateDirectory(startMenuDir);
            KisayolOlustur(Path.Combine(startMenuDir, "HoneyShield.lnk"), exePath, targetDir);

            if (DesktopShortcutCheck.IsChecked == true)
            {
                string desktopLnk = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    "HoneyShield.lnk");
                KisayolOlustur(desktopLnk, exePath, targetDir);
            }

            InstallProgress.IsIndeterminate = false;
            InstallProgress.Value = 100;
            StatusText.Text = "Kurulum başarıyla tamamlandı.";

            if (LaunchAfterCheck.IsChecked == true && File.Exists(exePath))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exePath,
                    WorkingDirectory = targetDir,
                    UseShellExecute = true
                });
            }

            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            InstallProgress.IsIndeterminate = false;
            InstallProgress.Visibility = Visibility.Collapsed;
            StatusText.Text = $"Hata: {ex.Message}";
            InstallButton.IsEnabled = true;
            CancelButton.IsEnabled = true;
        }
    }

    private static void KisayolOlustur(string lnkPath, string targetExe, string workDir)
    {
        Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType is null)
            return;

        object? shell = Activator.CreateInstance(shellType);
        if (shell is null)
            return;

        dynamic shortcut = shellType.InvokeMember(
            "CreateShortcut",
            BindingFlags.InvokeMethod,
            null,
            shell,
            [lnkPath])!;

        shortcut.TargetPath = targetExe;
        shortcut.WorkingDirectory = workDir;
        shortcut.IconLocation = $"{targetExe},0";
        shortcut.Description = "HoneyShield Honeypot Koruması";
        shortcut.Save();
    }
}
