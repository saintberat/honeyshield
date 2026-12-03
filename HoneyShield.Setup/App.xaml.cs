using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace HoneyShield.Setup;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Any(a => string.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase)))
        {
            RunUninstall();
            Shutdown();
            return;
        }

        base.OnStartup(e);
    }

    private static void RunUninstall()
    {
        var confirm = MessageBox.Show(
            "HoneyShield bilgisayarınızdan tamamen kaldırılsın mı?",
            "HoneyShield Kaldırma",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
            return;

        try
        {
            foreach (var proc in Process.GetProcessesByName("HoneyShield.App"))
            {
                try { proc.Kill(entireProcessTree: true); proc.WaitForExit(3000); } catch { }
            }

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = "/delete /tn \"HoneyShield\" /f",
                    CreateNoWindow = true,
                    UseShellExecute = false
                })?.WaitForExit(3000);
            }
            catch { }

            string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "HoneyShield.lnk");
            if (File.Exists(desktopLnk)) File.Delete(desktopLnk);

            string startMenuDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "HoneyShield");
            if (Directory.Exists(startMenuDir)) Directory.Delete(startMenuDir, recursive: true);

            string? installDir = null;
            using (RegistryKey? key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HoneyShield"))
            {
                installDir = key?.GetValue("InstallLocation") as string;
            }
            Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HoneyShield", throwOnMissingSubKey: false);

            if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c timeout /t 2 /nobreak >nul & rmdir /s /q \"{installDir}\"",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }

            MessageBox.Show("HoneyShield başarıyla kaldırıldı.", "HoneyShield Kaldırma", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Kaldırma sırasında hata oluştu: {ex.Message}", "HoneyShield Kaldırma", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
