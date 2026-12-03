using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.App.Converters;

public sealed class ZeroToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        int count = value is int c ? c : 0;
        bool isEmpty = count == 0;
        if (Invert)
            isEmpty = !isEmpty;
        return isEmpty ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class ShortHashConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string s || string.IsNullOrWhiteSpace(s))
            return "-";

        string lower = s.Trim().ToLowerInvariant();
        return lower.Length > 12 ? lower[..12] : lower;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class TemplateIdToFileNameConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string id || string.IsNullOrWhiteSpace(id))
            return "-";

        if (id.Equals("custom", StringComparison.OrdinalIgnoreCase))
            return "Özel Yem";

        var tpl = HoneypotManager.BuiltInTemplates.FirstOrDefault(t => t.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
        return tpl?.FileName ?? id;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class AllowlistKindDisplayConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is AllowlistKind kind)
        {
            return kind switch
            {
                AllowlistKind.ExactPath => "Dosya Yolu",
                AllowlistKind.Sha256 => "SHA-256",
                AllowlistKind.DirectoryPrefix => "Klasör",
                _ => kind.ToString()
            };
        }

        return value?.ToString() ?? "-";
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class LogLevelBrushConverter : IValueConverter
{
    public string Mode { get; set; } = "Bg";

    private static Brush Freeze(byte a, byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromArgb(a, r, g, b));
        brush.Freeze();
        return brush;
    }

    private static readonly Brush AlertBg = Freeze(204, 147, 0, 10);
    private static readonly Brush AlertFg = Freeze(255, 255, 218, 214);
    private static readonly Brush AlertBorder = Freeze(90, 255, 180, 171);
    private static readonly Brush AlertRowBg = Freeze(40, 147, 0, 10);

    private static readonly Brush WarnBg = Freeze(180, 120, 53, 15);
    private static readonly Brush WarnFg = Freeze(255, 253, 230, 138);
    private static readonly Brush WarnBorder = Freeze(90, 251, 191, 36);

    private static readonly Brush InfoBg = Freeze(180, 12, 74, 110);
    private static readonly Brush InfoFg = Freeze(255, 186, 230, 253);
    private static readonly Brush InfoBorder = Freeze(90, 56, 189, 248);

    private static readonly Brush TransparentBrush = Brushes.Transparent;

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        string level = (value as string ?? string.Empty).ToUpperInvariant();

        return (level, Mode) switch
        {
            ("ALERT" or "ERROR", "Bg") => AlertBg,
            ("ALERT" or "ERROR", "Fg") => AlertFg,
            ("ALERT" or "ERROR", "Border") => AlertBorder,
            ("ALERT" or "ERROR", "RowBg") => AlertRowBg,

            ("ACTION" or "WARN", "Bg") => WarnBg,
            ("ACTION" or "WARN", "Fg") => WarnFg,
            ("ACTION" or "WARN", "Border") => WarnBorder,

            (_, "Bg") => InfoBg,
            (_, "Fg") => InfoFg,
            (_, "Border") => InfoBorder,
            _ => TransparentBrush
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
