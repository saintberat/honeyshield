using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using HoneyShield.App.Helpers;
using HoneyShield.App.Services;
using HoneyShield.Core.Models;
using HoneyShield.Core.Services;
using Microsoft.Win32;

namespace HoneyShield.App;

public partial class MainWindow : Window
{
    private readonly ProtectionEngine _engine;
    private readonly TrayIconService _tray;
    private readonly ObservableCollection<ActivityLogEntry> _logs = [];
    private readonly ICollectionView _logsView;
    private readonly Dictionary<string, CheckBox> _templateCheckboxes = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _alertDialogLock = new(1, 1);
    private readonly HashSet<int> _activeOrQueuedAlertPids = new();

    private int _alertCount;
    private bool _isSuppressingModeEvents;
    private bool _allowRealClose;

    public MainWindow(ProtectionEngine engine, TrayIconService tray)
    {
        InitializeComponent();
        _engine = engine;
        _tray = tray;

        _logsView = CollectionViewSource.GetDefaultView(_logs);
        _logsView.Filter = FilterLogItem;
        ActivityLogGrid.ItemsSource = _logsView;

        BuildTemplateCheckboxes();
        HookEngineEvents();
        LoadInitialState();
    }

    public void AllowRealClose()
    {
        _allowRealClose = true;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            e.Cancel = true;
            Hide();
            _tray.ShowAlertBalloon("HoneyShield", "Arka planda yem koruması çalışmaya devam ediyor.", isThreat: false);
            return;
        }

        base.OnClosing(e);
    }

    private void OnNavTabChanged(object sender, RoutedEventArgs e)
    {
        if (ViewOverview is null || ViewHoneypots is null || ViewQuarantine is null || ViewSettings is null)
            return;

        ViewOverview.Visibility = NavOverview.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewHoneypots.Visibility = NavHoneypots.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewQuarantine.Visibility = NavQuarantine.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private bool FilterLogItem(object obj)
    {
        string? selectedLevel = (LogLevelFilterComboBox?.SelectedItem as ComboBoxItem)?.Content?.ToString();
        return AppUiHelpers.FilterLogEntry(obj as ActivityLogEntry, selectedLevel, LogSearchBox?.Text);
    }

    private void OnLogSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        _logsView.Refresh();
        UpdateLogCountBadge();
    }

    private void OnLogLevelFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_logsView is null)
            return;

        _logsView.Refresh();
        UpdateLogCountBadge();
    }

    private void UpdateLogCountBadge()
    {
        int visible = _logsView.Cast<object>().Count();
        LogCountBadgeText.Text = $"{visible} olay";
    }

    private void BuildTemplateCheckboxes()
    {
        TemplatesPanel.Children.Clear();
        _templateCheckboxes.Clear();

        foreach (var template in HoneypotManager.BuiltInTemplates)
        {
            string shortTitle = template.DisplayName.Split('(')[0].Trim();

            var contentStack = new StackPanel();
            contentStack.Children.Add(new TextBlock
            {
                Text = shortTitle,
                FontSize = 13,
                Foreground = (Brush)FindResource("DarkOnSurface")
            });

            var filePill = new Border
            {
                Background = (Brush)FindResource("DarkSurfaceContainer"),
                BorderBrush = (Brush)FindResource("DarkOutlineVariant"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 4, 0, 0),
                HorizontalAlignment = HorizontalAlignment.Left,
                Child = new TextBlock
                {
                    Text = template.FileName,
                    FontFamily = (FontFamily)FindResource("MonoFont"),
                    FontSize = 11.5,
                    Foreground = (Brush)FindResource("DarkPrimary")
                }
            };
            contentStack.Children.Add(filePill);

            var cb = new CheckBox
            {
                Style = (Style)FindResource("TemplateCardCheckBox"),
                ToolTip = template.Description,
                IsChecked = _engine.Settings.SelectedTemplateIds.Contains(template.Id, StringComparer.OrdinalIgnoreCase),
                Content = contentStack
            };
            cb.Checked += (_, _) => UpdateTemplateCountLabel();
            cb.Unchecked += (_, _) => UpdateTemplateCountLabel();

            _templateCheckboxes[template.Id] = cb;
            TemplatesPanel.Children.Add(cb);
        }

        UpdateTemplateCountLabel();
    }

    private void UpdateTemplateCountLabel()
    {
        int active = _templateCheckboxes.Values.Count(c => c.IsChecked == true);
        TemplateCountText.Text = $"{active}/{_templateCheckboxes.Count} aktif";
    }

    private void HookEngineEvents()
    {
        _engine.ActivityLogged += entry => Dispatcher.InvokeAsync(() =>
        {
            _logs.Insert(0, entry);
            while (_logs.Count > 300)
                _logs.RemoveAt(_logs.Count - 1);
            UpdateLogCountBadge();
        });

        _engine.HoneypotsChanged += () => Dispatcher.InvokeAsync(RefreshHoneypotsAndMetrics);
        _engine.QuarantineChanged += () => Dispatcher.InvokeAsync(RefreshQuarantineAndMetrics);
        _engine.MonitoringStateChanged += _ => Dispatcher.InvokeAsync(RefreshProtectionStatus);
        _engine.ThreatAlertRaised += ev => _ = Dispatcher.InvokeAsync(() => HandleThreatAlertAsync(ev));
    }

    private void LoadInitialState()
    {
        _logs.Clear();
        foreach (var entry in _engine.GetRecentActivityLogs(300))
        {
            _logs.Add(entry);
        }
        _alertCount = _logs.Count(l => l.Level.Equals("ALERT", StringComparison.OrdinalIgnoreCase));
        UpdateAlertMetric();

        _engine.InitializeDefaultHoneypotsIfEmpty();

        if (_engine.Settings.AutoStartMonitoring && _engine.IsElevated)
        {
            _engine.TryStartMonitoring(out _);
        }

        _isSuppressingModeEvents = true;
        ModeAskFirstRadio.IsChecked = _engine.Settings.Mode == ProtectionMode.AskFirst;
        ModeAutoQuarantineRadio.IsChecked = _engine.Settings.Mode == ProtectionMode.AutoQuarantineUnsigned;
        ModeMonitorOnlyRadio.IsChecked = _engine.Settings.Mode == ProtectionMode.MonitorOnly;
        HideHoneypotsCheckBox.IsChecked = _engine.Settings.HideHoneypotFiles;
        IgnoreWindowsClientsCheckBox.IsChecked = _engine.Settings.IgnoreTrustedWindowsClients;
        AutoStartMonitoringCheckBox.IsChecked = _engine.Settings.AutoStartMonitoring;
        bool bootTaskEnabled = _engine.IsWindowsBootAutoStartEnabled();
        WindowsBootStartCheckBox.IsChecked = bootTaskEnabled;
        _isSuppressingModeEvents = false;

        UpdateBootTaskBadge(bootTaskEnabled);
        RefreshSelfDefenseAndSensorStatus();
        RefreshDirectoriesList();
        RefreshHoneypotsAndMetrics();
        RefreshQuarantineAndMetrics();
        RefreshAllowlistAndMetrics();
        RefreshProtectionStatus();
        UpdateLogCountBadge();
    }

    private void UpdateAlertMetric()
    {
        MetricAlertCount.Text = _alertCount.ToString();
        MetricAlertSub.Text = _alertCount == 0 ? "Alarm yok" : "İnceleme kaydedildi";
    }

    private async Task HandleThreatAlertAsync(HoneypotAccessEvent ev)
    {
        int pid = ev.Process.EffectivePid;
        if (!ev.IsResolved && pid > 0)
        {
            lock (_activeOrQueuedAlertPids)
            {
                if (!_activeOrQueuedAlertPids.Add(pid))
                {
                    _ = _engine.ResolveThreatAsync(ev.EventId, UserThreatAction.IgnoreOnce);
                    return;
                }
            }
        }

        _alertCount++;
        UpdateAlertMetric();

        _tray.ShowAlertBalloon(
            "HoneyShield Tehdit Uyarısı!",
            $"{ev.Process.EffectiveProcessName} ({ev.Operation}) -> {Path.GetFileName(ev.HoneypotPath)}",
            isThreat: true);

        if (ev.IsResolved)
        {
            RefreshQuarantineAndMetrics();
            return;
        }

        await _alertDialogLock.WaitAsync();
        try
        {
            if (_engine.IsProcessCurrentlyAllowlisted(ev.Process, ev.Operation))
            {
                await _engine.ResolveThreatAsync(ev.EventId, UserThreatAction.IgnoreOnce);
                return;
            }

            var dlg = new ThreatAlertWindow(ev, _engine.IsDataDirectoryReadOnly)
            {
                Owner = IsVisible ? this : null
            };
            dlg.ShowDialog();
            try
            {
                await _engine.ResolveThreatAsync(ev.EventId, dlg.SelectedAction);
            }
            catch (UnauthorizedAccessException)
            {
                PromptElevationForReadOnly("Karantina veya kalıcı ayar işlemi tamamlanamadı");
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Tehdit kararı uygulanırken hata oluştu: {ex.Message}", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            RefreshQuarantineAndMetrics();
            RefreshAllowlistAndMetrics();
        }
        finally
        {
            if (pid > 0)
            {
                lock (_activeOrQueuedAlertPids)
                {
                    _activeOrQueuedAlertPids.Remove(pid);
                }
            }
            _alertDialogLock.Release();
        }
    }

    private void RefreshProtectionStatus()
    {
        _tray.UpdateStatusText(_engine.IsMonitoringActive, _engine.IsElevated);
    }

    private void RefreshDirectoriesList()
    {
        var dirs = _engine.Settings.ProtectedDirectories.ToList();
        DirectoriesListBox.ItemsSource = null;
        DirectoriesListBox.ItemsSource = dirs;
        DirectoryCountText.Text = $"{dirs.Count} dizin";
        MetricHoneypotSub.Text = $"{dirs.Count} klasörde dağıtılı";

        string? previousCustomDir = CustomHoneypotDirComboBox.SelectedItem as string;
        CustomHoneypotDirComboBox.ItemsSource = dirs;
        if (!string.IsNullOrWhiteSpace(previousCustomDir)
            && dirs.Contains(previousCustomDir, StringComparer.OrdinalIgnoreCase))
        {
            CustomHoneypotDirComboBox.SelectedItem = dirs.First(d => d.Equals(previousCustomDir, StringComparison.OrdinalIgnoreCase));
        }
        else if (dirs.Count > 0)
        {
            CustomHoneypotDirComboBox.SelectedIndex = 0;
        }
        else
        {
            CustomHoneypotDirComboBox.SelectedIndex = -1;
        }
    }

    private void RefreshHoneypotsAndMetrics()
    {
        var items = _engine.Honeypots.GetAllHoneypots().ToList();
        HoneypotsGrid.ItemsSource = items;
        MetricHoneypotCount.Text = items.Count.ToString();
        HoneypotBadgeCount.Text = items.Count.ToString();
    }

    private void RefreshQuarantineAndMetrics()
    {
        Guid? selectedId = (QuarantineGrid.SelectedItem as QuarantineRecord)?.Id;
        var items = _engine.Quarantine.ListRecords().ToList();
        QuarantineGrid.ItemsSource = items;
        if (selectedId.HasValue)
        {
            QuarantineGrid.SelectedItem = items.FirstOrDefault(r => r.Id == selectedId.Value);
        }
        UpdateQuarantineDetailPanel(QuarantineGrid.SelectedItem as QuarantineRecord);

        MetricQuarantineCount.Text = items.Count.ToString();
        MetricQuarantineSub.Text = items.Count == 0 ? "Kasa temiz" : $"{items.Count} tehdit izole";
        MetricQuarantineSub.Foreground = items.Count == 0
            ? (Brush)FindResource("SuccessAccent")
            : (Brush)FindResource("ErrorAccent");
    }

    private void UpdateQuarantineDetailPanel(QuarantineRecord? record)
    {
        if (record is null)
        {
            QuarantineDetailPanel.Visibility = Visibility.Collapsed;
            return;
        }

        QuarantineDetailPanel.Visibility = Visibility.Visible;
        DetailFileNameText.Text = string.IsNullOrWhiteSpace(record.OriginalFileName)
            ? Path.GetFileName(record.OriginalPath)
            : record.OriginalFileName;
        DetailProcessPidText.Text = $"{record.ProcessName} · PID {record.Pid}";
        DetailTimestampText.Text = $"UTC {record.QuarantinedUtc:yyyy-MM-dd HH:mm:ss}";
        DetailOriginalPathText.Text = record.OriginalPath;
        DetailHoneypotPathText.Text = record.HoneypotPathTouched;
        DetailFileSizeText.Text = AppUiHelpers.FormatByteSize(record.FileSizeBytes);
        DetailSignatureText.Text = record.SignatureTrust switch
        {
            SignatureTrust.TrustedMicrosoft => $"Microsoft İmzalı ({record.SignerSubject})",
            SignatureTrust.TrustedThirdParty => $"3. Parti İmza ({record.SignerSubject})",
            SignatureTrust.InvalidOrTampered => "Geçersiz / Bozuk İmza",
            SignatureTrust.Unsigned => "İmzasız",
            _ => "Bilinmiyor"
        };
        DetailReasonText.Text = string.IsNullOrWhiteSpace(record.Reason) ? "-" : record.Reason;
        DetailSha256Text.Text = string.IsNullOrWhiteSpace(record.Sha256) ? "-" : record.Sha256;
        DetailEncryptedNameText.Text = $"Kasa Dosyası: {record.EncryptedFileName}";
        DetailCleanedArtifactsText.Text = record.CleanedPersistenceArtifacts.Count > 0
            ? string.Join(Environment.NewLine, record.CleanedPersistenceArtifacts.Select(a => $"• {a}"))
            : "Temizlenen kalıcılık kaydı yok";
    }

    private void RefreshSelfDefenseAndSensorStatus()
    {
        var sd = _engine.SelfDefense;
        SelfDefensePathText.Text = sd.DataDirectory;
        SelfDefenseSummaryText.Text = sd.Summary;

        if (sd.IsReadOnlyFallback)
        {
            SelfDefenseStatusBadge.Background = (Brush)FindResource("WarningContainer");
            SelfDefenseStatusBadge.BorderBrush = (Brush)FindResource("WarningBorder");
            SelfDefenseStatusText.Foreground = (Brush)FindResource("OnWarningContainer");
            SelfDefenseStatusText.Text = "Salt Okunur Mod";
        }
        else if (sd.IsProtectedByAcl)
        {
            SelfDefenseStatusBadge.Background = (Brush)FindResource("SuccessContainer");
            SelfDefenseStatusBadge.BorderBrush = (Brush)FindResource("SuccessBorder");
            SelfDefenseStatusText.Foreground = (Brush)FindResource("OnSuccessContainer");
            SelfDefenseStatusText.Text = "ACL Korumalı";
        }
        else
        {
            SelfDefenseStatusBadge.Background = (Brush)FindResource("DarkSurfaceHigh");
            SelfDefenseStatusBadge.BorderBrush = (Brush)FindResource("DarkOutlineStrong");
            SelfDefenseStatusText.Foreground = (Brush)FindResource("DarkOnSurfaceVariant");
            SelfDefenseStatusText.Text = "Standart İzin";
        }

        var sensor = _engine.SensorStatus;
        SensorModeText.Text = sensor.ModeDisplayName;
        SensorDetailsText.Text = sensor.Details;
        if (sensor.MinifilterInstalled)
        {
            SensorStatusBadge.Background = (Brush)FindResource("SuccessContainer");
            SensorStatusBadge.BorderBrush = (Brush)FindResource("SuccessBorder");
            SensorStatusText.Foreground = (Brush)FindResource("OnSuccessContainer");
            SensorStatusText.Text = "Minifilter Aktif";
        }
        else
        {
            SensorStatusBadge.Background = (Brush)FindResource("InfoContainer");
            SensorStatusBadge.BorderBrush = (Brush)FindResource("InfoBorder");
            SensorStatusText.Foreground = (Brush)FindResource("OnInfoContainer");
            SensorStatusText.Text = "ETW Post-Open";
        }
    }

    private void UpdateBootTaskBadge(bool isEnabled)
    {
        if (isEnabled)
        {
            WindowsBootStatusBadge.Background = (Brush)FindResource("SuccessContainer");
            WindowsBootStatusBadge.BorderBrush = (Brush)FindResource("SuccessBorder");
            WindowsBootStatusText.Foreground = (Brush)FindResource("OnSuccessContainer");
            WindowsBootStatusText.Text = "Kayıtlı (Yönetici)";
        }
        else
        {
            WindowsBootStatusBadge.Background = (Brush)FindResource("DarkSurfaceHigh");
            WindowsBootStatusBadge.BorderBrush = (Brush)FindResource("DarkOutlineStrong");
            WindowsBootStatusText.Foreground = (Brush)FindResource("DarkOnSurfaceVariant");
            WindowsBootStatusText.Text = "Kayıtlı Değil";
        }
    }

    private bool EnsureWritableOrPromptElevation(string actionDescription)
    {
        if (!_engine.IsDataDirectoryReadOnly)
            return true;

        PromptElevationForReadOnly(actionDescription);
        return false;
    }

    private void PromptElevationForReadOnly(string actionDescription)
    {
        var res = MessageBox.Show(
            $"{actionDescription}.\n\nVeri klasörü ({_engine.DataDirectory}) Yönetici ACL ile korunduğu için standart kullanıcı olarak değişiklik kaydedilemez.\n\nHoneyShield'ı şimdi Yönetici olarak yeniden başlatmak ister misiniz?",
            "Yönetici Yetkisi Gerekli",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (res == MessageBoxResult.Yes)
            RestartElevated();
    }

    private void RefreshAllowlistAndMetrics()
    {
        var items = _engine.Settings.Allowlist.ToList();
        AllowlistGrid.ItemsSource = items;
        MetricAllowlistCount.Text = items.Count.ToString();
        MetricAllowlistSub.Text = items.Count == 0 ? "Özel kural yok" : $"{items.Count} kural aktif";
    }

    public void RestartElevated()
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe))
                return;

            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--elevate-wait",
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            AllowRealClose();
            if (Application.Current is App app)
                app.ReleaseSingleInstanceMutex();
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Yönetici yetkisiyle başlatılamadı: {ex.Message}", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public void ToggleProtectionFromTray()
    {
        if (_engine.IsMonitoringActive)
        {
            _engine.StopMonitoring();
        }
        else if (!_engine.TryStartMonitoring(out string msg))
        {
            var res = MessageBox.Show(
                $"{msg}\n\nUygulamayı şimdi Yönetici olarak yeniden başlatmak ister misiniz?",
                "Yönetici Yetkisi Gerekli",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (res == MessageBoxResult.Yes)
                RestartElevated();
        }

        RefreshProtectionStatus();
    }

    private void OnClearLogClick(object sender, RoutedEventArgs e)
    {
        if (_logs.Count == 0)
            return;

        if (!EnsureWritableOrPromptElevation("Kalıcı güvenlik günlüğü temizlenemedi"))
            return;

        var confirm = MessageBox.Show(
            "Kalıcı güvenlik günlüğü (diskteki kayıtlar ve ekrandaki görünüm) tamamen temizlensin mi?",
            "Günlük Temizleme Onayı",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
            return;

        _engine.ClearActivityLogs();
        _logs.Clear();
        _alertCount = 0;
        UpdateAlertMetric();
        UpdateLogCountBadge();
    }

    private void OnAddDirectoryClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Korunan klasör eklenemedi"))
            return;

        var dialog = new OpenFolderDialog
        {
            Title = "Yem dosyalarının yerleştirileceği klasörü seçin"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            if (!_engine.TryUpdateSettings(s =>
            {
                if (!s.ProtectedDirectories.Contains(dialog.FolderName, StringComparer.OrdinalIgnoreCase))
                    s.ProtectedDirectories.Add(dialog.FolderName);
            }, out string? err))
            {
                MessageBox.Show(err ?? "Ayar kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            RefreshDirectoriesList();
        }
    }

    private void OnRemoveDirectoryClick(object sender, RoutedEventArgs e)
    {
        if (DirectoriesListBox.SelectedItem is not string selected)
            return;

        if (!EnsureWritableOrPromptElevation("Korunan klasör kaldırılamadı"))
            return;

        int removedFiles = _engine.RemoveProtectedDirectory(selected, removeDeployedHoneypots: true);
        RefreshDirectoriesList();
        RefreshHoneypotsAndMetrics();

        if (removedFiles > 0)
        {
            MessageBox.Show(
                $"'{selected}' korunan klasörlerden çıkarıldı ve {removedFiles} adet yerleşik yem dosyası temizlendi.",
                "Klasör Kaldırıldı",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
    }

    private void OnDeployHoneypotsClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Yem dosyaları dağıtılamadı"))
            return;

        var selectedTemplates = _templateCheckboxes
            .Where(kvp => kvp.Value.IsChecked == true)
            .Select(kvp => kvp.Key)
            .ToList();

        if (selectedTemplates.Count == 0)
        {
            MessageBox.Show("En az bir yem dosya şablonu seçmelisiniz.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        bool hideFiles = HideHoneypotsCheckBox.IsChecked == true;
        if (!_engine.TryUpdateSettings(s =>
        {
            s.SelectedTemplateIds = selectedTemplates;
            s.HideHoneypotFiles = hideFiles;
        }, out string? err))
        {
            MessageBox.Show(err ?? "Ayarlar kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _engine.DeployConfiguredHoneypots();
        RefreshDirectoriesList();
        RefreshHoneypotsAndMetrics();
    }

    private void OnRepairHoneypotsClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Yem dosyaları onarılamadı"))
            return;

        int repaired = _engine.Honeypots.RepairMissingOrTampered(_engine.Settings.HideHoneypotFiles);
        RefreshHoneypotsAndMetrics();
        MessageBox.Show(
            repaired == 0 ? "Tüm yem dosyaları sağlam." : $"{repaired} adet eksik/değiştirilmiş yem dosyası onarıldı.",
            "Bütünlük Kontrolü",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private void OnDeleteSelectedHoneypotClick(object sender, RoutedEventArgs e)
    {
        if (HoneypotsGrid.SelectedItem is not HoneypotEntry entry)
            return;

        if (!EnsureWritableOrPromptElevation("Seçili yem dosyası silinemedi"))
            return;

        _engine.Honeypots.RemoveHoneypot(entry.Id, deleteFileFromDisk: true);
        RefreshHoneypotsAndMetrics();
    }

    private void OnBrowseCustomHoneypotDirClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Özel yem dosyasının oluşturulacağı klasörü seçin"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            var currentItems = (CustomHoneypotDirComboBox.ItemsSource as IEnumerable<string>)?.ToList() ?? [];
            if (!currentItems.Contains(dialog.FolderName, StringComparer.OrdinalIgnoreCase))
            {
                currentItems.Add(dialog.FolderName);
                CustomHoneypotDirComboBox.ItemsSource = currentItems;
            }
            CustomHoneypotDirComboBox.SelectedItem = currentItems.First(d => d.Equals(dialog.FolderName, StringComparison.OrdinalIgnoreCase));
        }
    }

    private void OnCreateCustomHoneypotClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Özel yem dosyası oluşturulamadı"))
            return;

        string? selectedDir = CustomHoneypotDirComboBox.SelectedItem as string;
        if (!AppUiHelpers.ValidateCustomHoneypotPath(selectedDir, CustomHoneypotFileNameBox.Text, out string fullPath, out string validationError))
        {
            MessageBox.Show(validationError, "Geçersiz Özel Yem", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string? content = string.IsNullOrWhiteSpace(CustomHoneypotContentBox.Text)
            ? null
            : CustomHoneypotContentBox.Text;
        bool hideFile = CustomHoneypotHiddenCheckBox.IsChecked == true;

        try
        {
            _engine.DeployCustomHoneypot(fullPath, content, hideFile);
            RefreshHoneypotsAndMetrics();
            CustomHoneypotFileNameBox.Clear();
            CustomHoneypotContentBox.Clear();
            MessageBox.Show($"Özel yem dosyası oluşturuldu:\n{fullPath}", "Özel Yem Eklendi", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (UnauthorizedAccessException)
        {
            PromptElevationForReadOnly("Özel yem dosyası hedef klasöre yazılamadı");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Özel yem dosyası oluşturulamadı: {ex.Message}", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnCopyHoneypotShaClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string sha && !string.IsNullOrWhiteSpace(sha))
        {
            Clipboard.SetText(sha);
        }
    }

    private void OnQuarantineSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateQuarantineDetailPanel(QuarantineGrid.SelectedItem as QuarantineRecord);
    }

    private void OnCopyQuarantineShaClick(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is QuarantineRecord record && !string.IsNullOrWhiteSpace(record.Sha256))
        {
            Clipboard.SetText(record.Sha256);
        }
    }

    private async void OnRestoreAndAllowClick(object sender, RoutedEventArgs e) => await RestoreSelectedQuarantineAsync(true);
    private async void OnRestoreOnlyClick(object sender, RoutedEventArgs e) => await RestoreSelectedQuarantineAsync(false);

    private async Task RestoreSelectedQuarantineAsync(bool addToAllowlist)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord record)
            return;

        if (!EnsureWritableOrPromptElevation("Karantina dosyası geri yüklenemedi"))
            return;

        try
        {
            string msg = await _engine.RestoreFromQuarantineAsync(record.Id, addToAllowlist);
            RefreshQuarantineAndMetrics();
            RefreshAllowlistAndMetrics();
            MessageBox.Show(msg, "Karantina Geri Yükleme", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (UnauthorizedAccessException)
        {
            PromptElevationForReadOnly("Karantina kasasına erişim reddedildi");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Geri yükleme hatası: {ex.Message}", "Karantina Hatası", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnDeleteQuarantineClick(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord record)
            return;

        if (!EnsureWritableOrPromptElevation("Karantina öğesi silinemedi"))
            return;

        var confirm = MessageBox.Show(
            $"{record.OriginalFileName} karantina kasasından kalıcı olarak silinsin mi?",
            "Kalıcı Silme Onayı",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm == MessageBoxResult.Yes)
        {
            try
            {
                _engine.Quarantine.DeletePermanently(record.Id);
                RefreshQuarantineAndMetrics();
            }
            catch (UnauthorizedAccessException)
            {
                PromptElevationForReadOnly("Karantina öğesi kalıcı olarak silinemedi");
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Silme hatası: {ex.Message}", "Karantina Hatası", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private void OnOpenQuarantineFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_engine.Quarantine.VaultDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = _engine.Quarantine.VaultDirectory,
                UseShellExecute = true
            });
        }
        catch (UnauthorizedAccessException)
        {
            PromptElevationForReadOnly("Karantina kasası klasörü açılamadı (Admin ACL korumalı)");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Kasa klasörü açılamadı: {ex.Message}", "Karantina Hatası", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnProtectionModeChanged(object sender, RoutedEventArgs e)
    {
        if (_isSuppressingModeEvents)
            return;

        ProtectionMode previous = _engine.Settings.Mode;
        ProtectionMode mode = ModeAutoQuarantineRadio.IsChecked == true
            ? ProtectionMode.AutoQuarantineUnsigned
            : ModeMonitorOnlyRadio.IsChecked == true
                ? ProtectionMode.MonitorOnly
                : ProtectionMode.AskFirst;

        if (!_engine.TryUpdateSettings(s => s.Mode = mode, out string? err))
        {
            _isSuppressingModeEvents = true;
            ModeAskFirstRadio.IsChecked = previous == ProtectionMode.AskFirst;
            ModeAutoQuarantineRadio.IsChecked = previous == ProtectionMode.AutoQuarantineUnsigned;
            ModeMonitorOnlyRadio.IsChecked = previous == ProtectionMode.MonitorOnly;
            _isSuppressingModeEvents = false;

            if (_engine.IsDataDirectoryReadOnly)
                PromptElevationForReadOnly("Müdahale politikası değiştirilemedi");
            else
                MessageBox.Show(err ?? "Ayar kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnIgnoreWindowsClientsChanged(object sender, RoutedEventArgs e)
    {
        if (_isSuppressingModeEvents)
            return;

        bool previous = _engine.Settings.IgnoreTrustedWindowsClients;
        bool ignore = IgnoreWindowsClientsCheckBox.IsChecked == true;
        if (!_engine.TryUpdateSettings(s => s.IgnoreTrustedWindowsClients = ignore, out string? err))
        {
            _isSuppressingModeEvents = true;
            IgnoreWindowsClientsCheckBox.IsChecked = previous;
            _isSuppressingModeEvents = false;

            if (_engine.IsDataDirectoryReadOnly)
                PromptElevationForReadOnly("İstemci filtresi değiştirilemedi");
            else
                MessageBox.Show(err ?? "Ayar kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnAutoStartMonitoringChanged(object sender, RoutedEventArgs e)
    {
        if (_isSuppressingModeEvents)
            return;

        bool previous = _engine.Settings.AutoStartMonitoring;
        bool autoStart = AutoStartMonitoringCheckBox.IsChecked == true;
        if (!_engine.TryUpdateSettings(s => s.AutoStartMonitoring = autoStart, out string? err))
        {
            _isSuppressingModeEvents = true;
            AutoStartMonitoringCheckBox.IsChecked = previous;
            _isSuppressingModeEvents = false;

            if (_engine.IsDataDirectoryReadOnly)
                PromptElevationForReadOnly("Otomatik başlatma ayarı değiştirilemedi");
            else
                MessageBox.Show(err ?? "Ayar kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnWindowsBootStartChanged(object sender, RoutedEventArgs e)
    {
        if (_isSuppressingModeEvents)
            return;

        bool enable = WindowsBootStartCheckBox.IsChecked == true;
        string exePath = Environment.ProcessPath ?? string.Empty;
        if (!_engine.TrySetWindowsBootAutoStart(enable, exePath, out string msg))
        {
            _isSuppressingModeEvents = true;
            WindowsBootStartCheckBox.IsChecked = !enable;
            _isSuppressingModeEvents = false;

            if (!_engine.IsElevated)
            {
                var res = MessageBox.Show(
                    $"{msg}\n\nHoneyShield'ı şimdi Yönetici olarak yeniden başlatmak ister misiniz?",
                    "Yönetici Yetkisi Gerekli",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (res == MessageBoxResult.Yes)
                    RestartElevated();
            }
            else
            {
                MessageBox.Show(msg, "Başlangıç Görevi", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        UpdateBootTaskBadge(_engine.IsWindowsBootAutoStartEnabled());
    }

    private void OnAddAllowlistExeClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Güvenilir liste kuralı eklenemedi"))
            return;

        var dialog = new OpenFileDialog
        {
            Title = "Güvenilir listeye eklenecek uygulamayı seçin",
            Filter = "Çalıştırılabilir Dosyalar (*.exe)|*.exe|Tüm Dosyalar (*.*)|*.*"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FileName))
        {
            if (AppUiHelpers.ContainsAllowlistDuplicate(_engine.Settings.Allowlist, AllowlistKind.ExactPath, dialog.FileName))
            {
                MessageBox.Show("Bu uygulama yolu zaten Güvenilir Liste'de kayıtlı.", "Tekrarlanan Kural", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            if (!_engine.TryUpdateSettings(s =>
            {
                s.Allowlist.Add(new AllowlistEntry
                {
                    Kind = AllowlistKind.ExactPath,
                    Value = dialog.FileName,
                    Note = Path.GetFileName(dialog.FileName)
                });
            }, out string? err))
            {
                MessageBox.Show(err ?? "Kural kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            RefreshAllowlistAndMetrics();
        }
    }

    private void OnAddAllowlistFolderClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("Güvenilir klasör kuralı eklenemedi"))
            return;

        var dialog = new OpenFolderDialog
        {
            Title = "Güvenilir listeye eklenecek klasörü seçin"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            if (AppUiHelpers.ContainsAllowlistDuplicate(_engine.Settings.Allowlist, AllowlistKind.DirectoryPrefix, dialog.FolderName))
            {
                MessageBox.Show("Bu klasör zaten Güvenilir Liste'de kayıtlı.", "Tekrarlanan Kural", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            string folderName = Path.GetFileName(dialog.FolderName.TrimEnd('\\', '/'));
            if (string.IsNullOrWhiteSpace(folderName))
                folderName = dialog.FolderName;

            if (!_engine.TryUpdateSettings(s =>
            {
                s.Allowlist.Add(new AllowlistEntry
                {
                    Kind = AllowlistKind.DirectoryPrefix,
                    Value = dialog.FolderName,
                    Note = $"Klasör: {folderName}"
                });
            }, out string? err))
            {
                MessageBox.Show(err ?? "Kural kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            RefreshAllowlistAndMetrics();
        }
    }

    private void OnToggleAllowlistShaPanelClick(object sender, RoutedEventArgs e)
    {
        AllowlistShaInputPanel.Visibility = AllowlistShaInputPanel.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;

        if (AllowlistShaInputPanel.Visibility == Visibility.Visible)
            AllowlistShaInput.Focus();
    }

    private void OnSaveAllowlistShaClick(object sender, RoutedEventArgs e)
    {
        if (!EnsureWritableOrPromptElevation("SHA-256 kuralı eklenemedi"))
            return;

        if (!AppUiHelpers.TryNormalizeSha256(AllowlistShaInput.Text, out string normalizedSha, out string validationErr))
        {
            MessageBox.Show(validationErr, "Geçersiz SHA-256", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (AppUiHelpers.ContainsAllowlistDuplicate(_engine.Settings.Allowlist, AllowlistKind.Sha256, normalizedSha))
        {
            MessageBox.Show("Bu SHA-256 hash değeri zaten Güvenilir Liste'de kayıtlı.", "Tekrarlanan Kural", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string note = string.IsNullOrWhiteSpace(AllowlistNoteInput.Text)
            ? $"SHA-256 ({normalizedSha[..12]}...)"
            : AllowlistNoteInput.Text.Trim();

        if (!_engine.TryUpdateSettings(s =>
        {
            s.Allowlist.Add(new AllowlistEntry
            {
                Kind = AllowlistKind.Sha256,
                Value = normalizedSha,
                Note = note
            });
        }, out string? err))
        {
            MessageBox.Show(err ?? "Kural kaydedilemedi.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        AllowlistShaInput.Clear();
        AllowlistNoteInput.Clear();
        AllowlistShaInputPanel.Visibility = Visibility.Collapsed;
        RefreshAllowlistAndMetrics();
    }

    private void OnCancelAllowlistShaClick(object sender, RoutedEventArgs e)
    {
        AllowlistShaInput.Clear();
        AllowlistNoteInput.Clear();
        AllowlistShaInputPanel.Visibility = Visibility.Collapsed;
    }

    private void OnRemoveAllowlistClick(object sender, RoutedEventArgs e)
    {
        if (AllowlistGrid.SelectedItem is not AllowlistEntry entry)
            return;

        if (!EnsureWritableOrPromptElevation("Güvenilir liste kuralı kaldırılamadı"))
            return;

        if (!_engine.TryUpdateSettings(s => s.Allowlist.RemoveAll(a => a.Id == entry.Id), out string? err))
        {
            MessageBox.Show(err ?? "Kural kaldırılamadı.", "HoneyShield", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        RefreshAllowlistAndMetrics();
    }

    private void OnExitAppClick(object sender, RoutedEventArgs e)
    {
        AllowRealClose();
        Application.Current.Shutdown();
    }
}
