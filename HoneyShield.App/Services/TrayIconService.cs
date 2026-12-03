using Drawing = System.Drawing;
using WinForms = System.Windows.Forms;

namespace HoneyShield.App.Services;

public sealed class TrayIconService : IDisposable
{
    private readonly WinForms.NotifyIcon? _notifyIcon;
    private readonly Drawing.Icon? _shieldIcon;
    private readonly WinForms.ToolStripMenuItem? _statusMenuItem;
    private readonly WinForms.ToolStripMenuItem? _toggleProtectionMenuItem;
    private readonly WinForms.ToolStripMenuItem? _elevateMenuItem;

    public event Action? OpenWindowRequested;
    public event Action? ToggleProtectionRequested;
    public event Action? ElevateRequested;
    public event Action? ExitRequested;

    internal string CurrentStatusText { get; private set; } = "HoneyShield — Honeypot Koruması";
    internal string StatusMenuText { get; private set; } = "Durum: Hazırlanıyor";
    internal string ToggleProtectionMenuText { get; private set; } = "Korumayı Başlat";
    internal bool IsElevateMenuVisible { get; private set; } = true;
    internal bool IsMonitoringActiveState { get; private set; }
    internal bool IsElevatedState { get; private set; }

    public TrayIconService()
        : this(headlessForTests: false)
    {
    }

    internal TrayIconService(bool headlessForTests)
    {
        if (headlessForTests)
            return;

        _shieldIcon = LoadAppIcon();

        var menu = new WinForms.ContextMenuStrip();
        _statusMenuItem = new WinForms.ToolStripMenuItem(StatusMenuText) { Enabled = false };
        var openItem = new WinForms.ToolStripMenuItem("HoneyShield Panelini Aç", null, (_, _) => TriggerOpenWindow());
        _toggleProtectionMenuItem = new WinForms.ToolStripMenuItem(ToggleProtectionMenuText, null, (_, _) => TriggerToggleProtection());
        _elevateMenuItem = new WinForms.ToolStripMenuItem("Yönetici Olarak Başlat (ETW)", null, (_, _) => TriggerElevate());
        var exitItem = new WinForms.ToolStripMenuItem("Çıkış", null, (_, _) => TriggerExit());

        menu.Items.Add(_statusMenuItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(openItem);
        menu.Items.Add(_toggleProtectionMenuItem);
        menu.Items.Add(_elevateMenuItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new WinForms.NotifyIcon
        {
            Icon = _shieldIcon,
            Text = CurrentStatusText,
            Visible = true,
            ContextMenuStrip = menu
        };

        _notifyIcon.DoubleClick += (_, _) => TriggerOpenWindow();
    }

    public void UpdateStatusText(bool isMonitoringActive, bool isElevated)
    {
        IsMonitoringActiveState = isMonitoringActive;
        IsElevatedState = isElevated;

        string state = isMonitoringActive
            ? "ETW Koruma Aktif"
            : (isElevated ? "ETW Durduruldu" : "Yönetici İzni Bekleniyor");

        string full = $"HoneyShield — {state}";
        CurrentStatusText = full.Length > 63 ? full[..63] : full;
        StatusMenuText = $"Durum: {state}";
        ToggleProtectionMenuText = isMonitoringActive ? "Korumayı Duraklat" : "Korumayı Başlat";
        IsElevateMenuVisible = !isElevated;

        if (_notifyIcon is not null)
            _notifyIcon.Text = CurrentStatusText;
        if (_statusMenuItem is not null)
            _statusMenuItem.Text = StatusMenuText;
        if (_toggleProtectionMenuItem is not null)
            _toggleProtectionMenuItem.Text = ToggleProtectionMenuText;
        if (_elevateMenuItem is not null)
            _elevateMenuItem.Visible = IsElevateMenuVisible;
    }

    public void ShowAlertBalloon(string title, string message, bool isThreat)
    {
        _notifyIcon?.ShowBalloonTip(
            5000,
            title,
            message,
            isThreat ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info);
    }

    internal void TriggerOpenWindow() => OpenWindowRequested?.Invoke();
    internal void TriggerToggleProtection() => ToggleProtectionRequested?.Invoke();
    internal void TriggerElevate() => ElevateRequested?.Invoke();
    internal void TriggerExit() => ExitRequested?.Invoke();

    private static Drawing.Icon LoadAppIcon()
    {
        try
        {
            var streamInfo = System.Windows.Application.GetResourceStream(
                new Uri("pack://application:,,,/Assets/honeyshield.ico", UriKind.Absolute));
            if (streamInfo?.Stream is not null)
            {
                using var stream = streamInfo.Stream;
                return new Drawing.Icon(stream, new Drawing.Size(32, 32));
            }
        }
        catch
        {

        }

        return CreateShieldIcon();
    }

    private static Drawing.Icon CreateShieldIcon()
    {
        using var bmp = new Drawing.Bitmap(32, 32);
        using (var g = Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.Clear(Drawing.Color.Transparent);

            var shieldPoints = new[]
            {
                new Drawing.Point(16, 2),
                new Drawing.Point(28, 7),
                new Drawing.Point(26, 19),
                new Drawing.Point(16, 30),
                new Drawing.Point(6, 19),
                new Drawing.Point(4, 7)
            };

            using var fillBrush = new Drawing.SolidBrush(Drawing.Color.FromArgb(16, 185, 129));
            using var borderPen = new Drawing.Pen(Drawing.Color.FromArgb(56, 189, 248), 2f);
            g.FillPolygon(fillBrush, shieldPoints);
            g.DrawPolygon(borderPen, shieldPoints);

            using var innerBrush = new Drawing.SolidBrush(Drawing.Color.FromArgb(11, 16, 27));
            g.FillEllipse(innerBrush, 11, 11, 10, 10);
        }

        IntPtr hIcon = bmp.GetHicon();
        return Drawing.Icon.FromHandle(hIcon);
    }

    public void Dispose()
    {
        if (_notifyIcon is not null)
        {
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
        }
        _shieldIcon?.Dispose();
    }
}
