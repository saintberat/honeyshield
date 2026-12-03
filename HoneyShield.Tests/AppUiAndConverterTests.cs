using System.Globalization;
using System.Windows;
using System.Windows.Media;
using HoneyShield.App.Converters;
using HoneyShield.App.Helpers;
using HoneyShield.App.Services;
using HoneyShield.Core.Models;

namespace HoneyShield.Tests;

public sealed class AppUiAndConverterTests
{
    [Fact]
    public void ZeroToVisibilityConverter_NormalAndInverted_ReturnsExpectedVisibility()
    {
        var normal = new ZeroToVisibilityConverter { Invert = false };
        var inverted = new ZeroToVisibilityConverter { Invert = true };

        Assert.Equal(Visibility.Visible, normal.Convert(0, typeof(Visibility), null!, CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Collapsed, normal.Convert(3, typeof(Visibility), null!, CultureInfo.InvariantCulture));

        Assert.Equal(Visibility.Collapsed, inverted.Convert(0, typeof(Visibility), null!, CultureInfo.InvariantCulture));
        Assert.Equal(Visibility.Visible, inverted.Convert(2, typeof(Visibility), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void ShortHashConverter_FormatsEmptyShortAndFullHashes()
    {
        var converter = new ShortHashConverter();

        Assert.Equal("-", converter.Convert("", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("-", converter.Convert(null!, typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("abcdef", converter.Convert("ABCDEF", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("0123456789ab", converter.Convert("0123456789ABCDEF0000", typeof(string), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void TemplateIdToFileNameConverter_MapsBuiltInCustomAndUnknownIds()
    {
        var converter = new TemplateIdToFileNameConverter();

        Assert.Equal("passwords.txt", converter.Convert("passwords", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("Özel Yem", converter.Convert("custom", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("Özel Yem", converter.Convert("CUSTOM", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("unknown_id", converter.Convert("unknown_id", typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("-", converter.Convert("", typeof(string), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void LogLevelBrushConverter_ReturnsFrozenBrushesForLevelsAndModes()
    {
        var bgConv = new LogLevelBrushConverter { Mode = "Bg" };
        var fgConv = new LogLevelBrushConverter { Mode = "Fg" };
        var borderConv = new LogLevelBrushConverter { Mode = "Border" };
        var rowConv = new LogLevelBrushConverter { Mode = "RowBg" };

        var alertBg = Assert.IsAssignableFrom<SolidColorBrush>(bgConv.Convert("ALERT", typeof(Brush), null!, CultureInfo.InvariantCulture));
        var warnFg = Assert.IsAssignableFrom<SolidColorBrush>(fgConv.Convert("ACTION", typeof(Brush), null!, CultureInfo.InvariantCulture));
        var infoBorder = Assert.IsAssignableFrom<SolidColorBrush>(borderConv.Convert("INFO", typeof(Brush), null!, CultureInfo.InvariantCulture));
        var infoRowBg = Assert.IsAssignableFrom<SolidColorBrush>(rowConv.Convert("INFO", typeof(Brush), null!, CultureInfo.InvariantCulture));

        Assert.True(alertBg.IsFrozen);
        Assert.True(warnFg.IsFrozen);
        Assert.True(infoBorder.IsFrozen);
        Assert.Equal(Brushes.Transparent, infoRowBg);
    }

    [Fact]
    public void AllowlistKindDisplayConverter_MapsAllAllowlistKinds()
    {
        var converter = new AllowlistKindDisplayConverter();

        Assert.Equal("Dosya Yolu", converter.Convert(AllowlistKind.ExactPath, typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("SHA-256", converter.Convert(AllowlistKind.Sha256, typeof(string), null!, CultureInfo.InvariantCulture));
        Assert.Equal("Klasör", converter.Convert(AllowlistKind.DirectoryPrefix, typeof(string), null!, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void TrayIconService_UpdateStatusText_AndMenuActions_WorkCleanly()
    {
        using var tray = new TrayIconService(headlessForTests: true);

        tray.UpdateStatusText(isMonitoringActive: false, isElevated: false);
        Assert.True(tray.CurrentStatusText.Length <= 63);
        Assert.Contains("Yönetici İzni Bekleniyor", tray.CurrentStatusText);
        Assert.Equal("Durum: Yönetici İzni Bekleniyor", tray.StatusMenuText);
        Assert.Equal("Korumayı Başlat", tray.ToggleProtectionMenuText);
        Assert.True(tray.IsElevateMenuVisible);

        tray.UpdateStatusText(isMonitoringActive: true, isElevated: true);
        Assert.True(tray.CurrentStatusText.Length <= 63);
        Assert.Contains("ETW Koruma Aktif", tray.CurrentStatusText);
        Assert.Equal("Korumayı Duraklat", tray.ToggleProtectionMenuText);
        Assert.False(tray.IsElevateMenuVisible);

        tray.UpdateStatusText(isMonitoringActive: false, isElevated: true);
        Assert.Contains("ETW Durduruldu", tray.CurrentStatusText);
        Assert.Equal("Korumayı Başlat", tray.ToggleProtectionMenuText);
        Assert.False(tray.IsElevateMenuVisible);

        int opened = 0, toggled = 0, elevated = 0, exited = 0;
        tray.OpenWindowRequested += () => opened++;
        tray.ToggleProtectionRequested += () => toggled++;
        tray.ElevateRequested += () => elevated++;
        tray.ExitRequested += () => exited++;

        tray.TriggerOpenWindow();
        tray.TriggerToggleProtection();
        tray.TriggerElevate();
        tray.TriggerExit();

        Assert.Equal(1, opened);
        Assert.Equal(1, toggled);
        Assert.Equal(1, elevated);
        Assert.Equal(1, exited);
    }

    [Fact]
    public void AppUiHelpers_FilterLogEntry_FiltersByLevelAndQuery()
    {
        var alertEntry = new ActivityLogEntry(new DateTime(2026, 11, 30, 14, 25, 10), "ALERT", "Tespit", @"C:\Temp\passwords.txt okundu");
        var infoEntry = new ActivityLogEntry(new DateTime(2026, 11, 30, 14, 26, 00), "INFO", "ETW", "Sensör başlatıldı");

        Assert.True(AppUiHelpers.FilterLogEntry(alertEntry, "Tümü", ""));
        Assert.True(AppUiHelpers.FilterLogEntry(alertEntry, "ALERT", "passwords.txt"));
        Assert.True(AppUiHelpers.FilterLogEntry(alertEntry, "ALERT", "30.11 14:25"));
        Assert.False(AppUiHelpers.FilterLogEntry(infoEntry, "ALERT", ""));
        Assert.False(AppUiHelpers.FilterLogEntry(alertEntry, "Tümü", "nonexistent"));
    }

    [Fact]
    public void AppUiHelpers_ValidateCustomHoneypotPath_RejectsTraversalAndAcceptsValidNames()
    {
        Assert.False(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", "", out _, out _));
        Assert.False(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", @"..\evil.txt", out _, out _));
        Assert.False(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", @"sub\file.txt", out _, out _));
        Assert.False(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", @"sub/file.txt", out _, out _));
        Assert.False(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", @"C:file.txt", out _, out _));

        Assert.True(AppUiHelpers.ValidateCustomHoneypotPath(@"C:\Decoys", "my_canary.txt", out string fullPath, out string err));
        Assert.Equal(@"C:\Decoys\my_canary.txt", fullPath);
        Assert.Equal(string.Empty, err);
    }

    [Fact]
    public void AppUiHelpers_TryNormalizeSha256_AndDuplicateChecks_WorkAcrossAllKinds()
    {
        Assert.False(AppUiHelpers.TryNormalizeSha256("abc123", out _, out _));
        Assert.False(AppUiHelpers.TryNormalizeSha256(new string('Z', 64), out _, out _));

        string lower64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        Assert.True(AppUiHelpers.TryNormalizeSha256("  " + lower64 + " ", out string upper, out _));
        Assert.Equal(lower64.ToUpperInvariant(), upper);

        var rules = new List<AllowlistEntry>
        {
            new() { Kind = AllowlistKind.Sha256, Value = upper },
            new() { Kind = AllowlistKind.ExactPath, Value = @"C:\Tools\app.exe" },
            new() { Kind = AllowlistKind.DirectoryPrefix, Value = @"C:\TrustedDir\" }
        };

        Assert.True(AppUiHelpers.ContainsAllowlistDuplicate(rules, AllowlistKind.Sha256, lower64));
        Assert.True(AppUiHelpers.ContainsAllowlistDuplicate(rules, AllowlistKind.ExactPath, @"c:\tools\app.exe"));
        Assert.True(AppUiHelpers.ContainsAllowlistDuplicate(rules, AllowlistKind.DirectoryPrefix, @"C:\TrustedDir"));
        Assert.False(AppUiHelpers.ContainsAllowlistDuplicate(rules, AllowlistKind.DirectoryPrefix, @"C:\OtherDir"));
    }

    [Fact]
    public void AppUiHelpers_FormatByteSize_FormatsBytesKbAndMb()
    {
        Assert.Equal("512 B", AppUiHelpers.FormatByteSize(512));
        Assert.Equal("2.0 KB", AppUiHelpers.FormatByteSize(2048));
        Assert.Equal("1.50 MB", AppUiHelpers.FormatByteSize(1572864));
    }
}
