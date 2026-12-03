using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using HoneyShield.App.Services;
using HoneyShield.Core.Services;

namespace HoneyShield.App;

public partial class App : Application
{
    private const string InstanceMutexName = @"Local\HoneyShield_SingleInstance_Mutex";
    private const string WakeEventName = @"Local\HoneyShield_ShowWindow_Event";

    private Mutex? _instanceMutex;
    private EventWaitHandle? _wakeEvent;
    private CancellationTokenSource? _wakeCts;
    private ProtectionEngine? _engine;
    private TrayIconService? _tray;
    private MainWindow? _mainWindow;

    public void ReleaseSingleInstanceMutex()
    {
        try
        {
            _instanceMutex?.ReleaseMutex();
        }
        catch
        {

        }
        _instanceMutex?.Dispose();
        _instanceMutex = null;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        try
        {
            bool waitForOldInstance = e.Args.Contains("--elevate-wait", StringComparer.OrdinalIgnoreCase);
            bool startMinimized = e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);

            if (!TryAcquireSingleInstance(waitForOldInstance))
            {
                if (!TrySignalExistingInstance())
                {
                    MessageBox.Show(
                        "HoneyShield zaten arka planda çalışıyor (sağ alttaki sistem tepsisi kalkan ikonundan açabilirsiniz).",
                        "HoneyShield",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
                Shutdown();
                return;
            }

            _engine = new ProtectionEngine();
            _tray = new TrayIconService();
            _mainWindow = new MainWindow(_engine, _tray);

            _tray.OpenWindowRequested += () => Dispatcher.Invoke(ShowAndActivateMainWindow);
            _tray.ToggleProtectionRequested += () => Dispatcher.Invoke(() => _mainWindow.ToggleProtectionFromTray());
            _tray.ElevateRequested += () => Dispatcher.Invoke(() => _mainWindow.RestartElevated());
            _tray.ExitRequested += () => Dispatcher.Invoke(() =>
            {
                _mainWindow.AllowRealClose();
                Shutdown();
            });

            StartWakeListener();
            if (!startMinimized)
            {
                _mainWindow.Show();
            }
        }
        catch (Exception ex)
        {
            LogFatalError(ex);
            MessageBox.Show($"HoneyShield başlatılırken hata oluştu:\n{ex.Message}", "HoneyShield Hata", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogFatalError(e.Exception);
        MessageBox.Show($"Beklenmeyen bir hata oluştu:\n{e.Exception.Message}", "HoneyShield Hata", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    private static void LogFatalError(Exception ex)
    {
        string entry = $"[{DateTime.Now:O}] {ex}\n\n";
        string[] candidateDirs =
        [
            SelfDefenseService.GetDefaultDataDirectory(),
            SelfDefenseService.GetLegacyDataDirectory()
        ];

        foreach (string dir in candidateDirs)
        {
            if (string.IsNullOrWhiteSpace(dir))
                continue;

            try
            {
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "crash.log"), entry);
                return;
            }
            catch (UnauthorizedAccessException)
            {

            }
            catch (IOException)
            {

            }
            catch
            {

            }
        }
    }

    private bool TryAcquireSingleInstance(bool waitForPrevious)
    {
        int maxAttempts = waitForPrevious ? 20 : 1;
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            try
            {
                var security = new MutexSecurity();
                var authUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                security.AddAccessRule(new MutexAccessRule(authUsers, MutexRights.FullControl, AccessControlType.Allow));

                _instanceMutex = MutexAcl.Create(initiallyOwned: true, InstanceMutexName, out bool createdNew, security);
                if (createdNew)
                    return true;

                if (_instanceMutex.WaitOne(waitForPrevious ? 250 : 0))
                    return true;

                _instanceMutex.Dispose();
                _instanceMutex = null;
            }
            catch (AbandonedMutexException)
            {
                return true;
            }
            catch (UnauthorizedAccessException)
            {

                return false;
            }

            if (waitForPrevious)
                Thread.Sleep(200);
        }

        return false;
    }

    private void StartWakeListener()
    {
        try
        {
            var security = new EventWaitHandleSecurity();
            var authUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
            security.AddAccessRule(new EventWaitHandleAccessRule(
                authUsers,
                EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize,
                AccessControlType.Allow));

            _wakeEvent = EventWaitHandleAcl.Create(
                initialState: false,
                EventResetMode.AutoReset,
                WakeEventName,
                out _,
                security);

            _wakeCts = new CancellationTokenSource();
            var token = _wakeCts.Token;
            Task.Run(() =>
            {
                var handles = new[] { _wakeEvent, token.WaitHandle };
                while (!token.IsCancellationRequested)
                {
                    int idx = WaitHandle.WaitAny(handles);
                    if (idx != 0)
                        break;

                    Dispatcher.Invoke(ShowAndActivateMainWindow);
                }
            }, token);
        }
        catch
        {

        }
    }

    private static bool TrySignalExistingInstance()
    {
        try
        {
            using var ev = EventWaitHandleAcl.OpenExisting(
                WakeEventName,
                EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize);
            return ev.Set();
        }
        catch
        {
            return false;
        }
    }

    private void ShowAndActivateMainWindow()
    {
        if (_mainWindow is null)
            return;

        _mainWindow.Show();
        if (_mainWindow.WindowState == WindowState.Minimized)
            _mainWindow.WindowState = WindowState.Normal;
        _mainWindow.Activate();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _wakeCts?.Cancel();
        _wakeCts?.Dispose();
        _wakeEvent?.Dispose();
        _tray?.Dispose();
        _engine?.Dispose();
        ReleaseSingleInstanceMutex();
        base.OnExit(e);
    }
}
