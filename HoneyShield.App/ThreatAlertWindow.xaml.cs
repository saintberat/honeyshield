using System.IO;
using System.Windows;
using System.Windows.Media;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;

namespace HoneyShield.App;

public partial class ThreatAlertWindow : Window
{
    public UserThreatAction SelectedAction { get; private set; } = UserThreatAction.IgnoreOnce;

    public ThreatAlertWindow(HoneypotAccessEvent accessEvent, bool isDataDirectoryReadOnly = false)
    {
        InitializeComponent();
        BindEvent(accessEvent, isDataDirectoryReadOnly);
    }

    private void BindEvent(HoneypotAccessEvent ev, bool isDataDirectoryReadOnly)
    {
        var proc = ev.Process;
        int suspendedCount = ev.SuspendedPids.Count;

        if (ev.IsSimulated)
        {
            StatusBadge.Background = new SolidColorBrush(Color.FromRgb(30, 58, 138));
            StatusBadgeText.Text = ev.IsProcessSuspended
                ? (suspendedCount > 1 ? $"SİMÜLASYON · {suspendedCount} SÜREÇ DONDURULDU" : "SİMÜLASYON · DONDURULDU")
                : "SİMÜLASYON ALARMI";
            SubtitleText.Text = "Güvenli test süreci yem dosyasına erişti (ETW pasif mod simülasyonu).";
        }
        else if (ev.IsProcessSuspended)
        {
            StatusBadge.Background = new SolidColorBrush(Color.FromRgb(127, 29, 29));
            StatusBadgeText.Text = suspendedCount > 1
                ? $"SÜREÇ AĞACI DONDURULDU ({suspendedCount})"
                : "SÜREÇ DONDURULDU (SUSPENDED)";
        }
        else
        {
            StatusBadge.Background = new SolidColorBrush(Color.FromRgb(120, 53, 15));
            StatusBadgeText.Text = "UYARI / BİLDİRİM";
        }

        ProcessText.Text = suspendedCount > 1
            ? $"{proc.EffectiveProcessName} (PID: {proc.EffectivePid}) — Dondurulan süreç ağacı ({suspendedCount}): {string.Join(", ", ev.SuspendedPids)}"
            : $"{proc.EffectiveProcessName} (PID: {proc.EffectivePid})";
        ImagePathText.Text = string.IsNullOrWhiteSpace(proc.EffectiveImagePath)
            ? "(Yol çözülemedi — süreç hızla kapanmış olabilir)"
            : proc.EffectiveImagePath;

        SignatureText.Text = proc.SignatureTrust switch
        {
            SignatureTrust.TrustedMicrosoft => $"Geçerli Microsoft İmzası ({proc.SignerSubject})",
            SignatureTrust.TrustedThirdParty => $"Geçerli 3. Parti İmza ({proc.SignerSubject})",
            SignatureTrust.InvalidOrTampered => "GEÇERSİZ / BOZUK İMZA!",
            SignatureTrust.Unsigned => "İMZASIZ ÇALIŞTIRILABİLİR DOSYA (Yüksek Risk)",
            _ => "Bilinmiyor"
        };
        SignatureText.Foreground = proc.SignatureTrust is SignatureTrust.Unsigned or SignatureTrust.InvalidOrTampered
            ? new SolidColorBrush(Color.FromRgb(248, 113, 113))
            : new SolidColorBrush(Color.FromRgb(52, 211, 153));

        ShaText.Text = string.IsNullOrWhiteSpace(proc.Sha256) ? "-" : proc.Sha256;
        HoneypotText.Text = ev.HoneypotPath;
        OperationText.Text = ev.Operation.ToString().ToUpperInvariant();

        if (ev.TriggeredByParentAttribution)
        {
            ParentLabel.Visibility = Visibility.Visible;
            ParentText.Visibility = Visibility.Visible;
            ParentText.Text = $"Yem dosyayı doğrudan {proc.ProcessName} (PID {proc.Pid}) açtı; tetikleyen üst süreç: {proc.AttributedProcessName} (PID {proc.AttributedPid})";
        }

        bool canContainProcess = ContainmentService.CanContain(proc, out string guardReason);
        bool hasValidFile = !string.IsNullOrWhiteSpace(proc.EffectiveImagePath)
            && File.Exists(proc.EffectiveImagePath);

        if (!canContainProcess)
        {
            GuardWarningText.Visibility = Visibility.Visible;
            GuardWarningText.Text = $"Güvenlik Koruması: {guardReason}";
            QuarantineButton.IsEnabled = false;
            TerminateOnlyButton.IsEnabled = false;
        }
        else if (!hasValidFile)
        {
            QuarantineButton.IsEnabled = false;
        }
        else if (isDataDirectoryReadOnly)
        {
            GuardWarningText.Visibility = Visibility.Visible;
            GuardWarningText.Text = "Salt Okunur Mod: Karantina veya Güvenilir Liste kaydı için Yönetici yetkisi gerekebilir.";
        }
    }

    private void OnQuarantineClick(object sender, RoutedEventArgs e)
    {
        SelectedAction = UserThreatAction.TerminateAndQuarantine;
        DialogResult = true;
    }

    private void OnAllowlistClick(object sender, RoutedEventArgs e)
    {
        SelectedAction = UserThreatAction.ResumeAndAllowlist;
        DialogResult = true;
    }

    private void OnTerminateOnlyClick(object sender, RoutedEventArgs e)
    {
        SelectedAction = UserThreatAction.TerminateOnly;
        DialogResult = true;
    }

    private void OnIgnoreClick(object sender, RoutedEventArgs e)
    {
        SelectedAction = UserThreatAction.IgnoreOnce;
        DialogResult = true;
    }
}
