using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using PingTunnel.Core.Engine;
using PingTunnel.Core.Models;
using PingTunnel.Core.Network;
using PingTunnel.Core.Parsing;
using PingTunnel.Core.Storage;

namespace PingTunnel.App.ViewModels;

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Predicate<object?>? _canExecute;

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
        : this(_ => execute(), canExecute is null ? null : _ => canExecute())
    { }

    public RelayCommand(Action<object?> execute, Predicate<object?>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;
    public void Execute(object? parameter) => _execute(parameter);
    public event EventHandler? CanExecuteChanged;
    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class AsyncRelayCommand : ICommand
{
    private readonly Func<Task> _execute;
    private readonly Func<bool>? _canExecute;
    private bool _running;

    public AsyncRelayCommand(Func<Task> execute, Func<bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public bool CanExecute(object? parameter) => !_running && (_canExecute?.Invoke() ?? true);

    public async void Execute(object? parameter)
    {
        if (!CanExecute(parameter)) return;
        _running = true;
        RaiseCanExecuteChanged();
        try { await _execute(); }
        finally { _running = false; RaiseCanExecuteChanged(); }
    }

    public event EventHandler? CanExecuteChanged;
    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    private const int MaxLogLines = 300;

    private readonly ProfileStore _store;
    private readonly TunnelEngine _engine;
    private readonly Func<Task> _requestShutdown;
    private readonly AppSettings _settings;

    private readonly ConcurrentQueue<string> _pendingLogLines = new();
    private readonly Queue<string> _logHistory = new();
    private readonly DispatcherTimer? _logFlushTimer;

    private string _uriText = string.Empty;
    private TunnelProfile? _parsedProfile;
    private string _parseHint = string.Empty;
    private bool _isUriValid;
    private TunnelMode _selectedMode = TunnelMode.Vpn;
    private bool _syncingModeFromUri;

    private ConnectionStatus _status = ConnectionStatus.Disconnected;
    private string _statusMessage = "Вставьте ссылку и нажмите «Подключить»";
    private string _uptimeText = "00:00:00";
    private string _speedText = "↓ 0 B/s   ↑ 0 B/s";
    private string _rttText = "—";
    private string _probeResultText = string.Empty;
    private string _logText = string.Empty;
    private bool _isProbing;
    private bool _isLogsExpanded;

    public MainViewModel(ProfileStore store, TunnelEngine engine, Func<Task> requestShutdown)
    {
        _store = store;
        _engine = engine;
        _requestShutdown = requestShutdown;
        _settings = _store.LoadSettings();

        IsAdministrator = WindowsPrivilegeHelper.IsAdministrator();

        ConnectCommand = new AsyncRelayCommand(
            ConnectOrDisconnectAsync,
            () => (IsConnected || IsUriValid) && Status != ConnectionStatus.Disconnecting);
        PasteCommand = new RelayCommand(PasteFromClipboard, () => CanEdit);
        TestTunnelCommand = new AsyncRelayCommand(TestTunnelAsync, () => IsConnected && !IsProbing);
        CopyProxyCommand = new RelayCommand(CopyProxyAddress);
        ToggleLogsCommand = new RelayCommand(() => IsLogsExpanded = !IsLogsExpanded);
        OpenLogFileCommand = new RelayCommand(OpenLogFile);
        CopyLogsCommand = new RelayCommand(CopyAllLogs);
        ClearLogsCommand = new RelayCommand(ClearLogs);
        ExitAppCommand = new AsyncRelayCommand(() => _requestShutdown());

        var disp = System.Windows.Application.Current?.Dispatcher;
        if (disp is not null)
        {
            _logFlushTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(120), DispatcherPriority.Background, (_, _) => FlushLogsToUi(), disp);
            _logFlushTimer.Start();
        }

        _engine.StatusChanged += OnEngineStatusChanged;
        _engine.LogAdded += OnEngineLogAdded;
        _engine.StatsUpdated += OnEngineStatsUpdated;
        _engine.DiagnosticChanged += OnEngineDiagnosticChanged;

        var saved = _store.LoadProfiles().FirstOrDefault();
        UriText = saved is not null ? PingTunnelUriParser.ToUri(saved) : string.Empty;

        AddLog("app", "INFO", IsAdministrator
            ? $"Готов к работе (Администратор). Лог-файл: {_engine.LogFilePath}"
            : $"Запущено без прав Администратора. Лог-файл: {_engine.LogFilePath}");
        FlushLogsToUi();
    }

    public bool IsAdministrator { get; }

    public AsyncRelayCommand ConnectCommand { get; }
    public RelayCommand PasteCommand { get; }
    public AsyncRelayCommand TestTunnelCommand { get; }
    public RelayCommand CopyProxyCommand { get; }
    public RelayCommand ToggleLogsCommand { get; }
    public RelayCommand OpenLogFileCommand { get; }
    public RelayCommand CopyLogsCommand { get; }
    public RelayCommand ClearLogsCommand { get; }
    public AsyncRelayCommand ExitAppCommand { get; }

    public string UriText
    {
        get => _uriText;
        set
        {
            if (_uriText == value) return;
            _uriText = value;
            OnPropertyChanged();
            ParseCurrentUri();
        }
    }

    public bool IsUriValid
    {
        get => _isUriValid;
        private set
        {
            if (_isUriValid == value) return;
            _isUriValid = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ParseHintBrush));
            ConnectCommand.RaiseCanExecuteChanged();
        }
    }

    public string ParseHint
    {
        get => _parseHint;
        private set { _parseHint = value; OnPropertyChanged(); }
    }

    public System.Windows.Media.Brush ParseHintBrush => IsUriValid
        ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(148, 163, 184))
        : new SolidColorBrush(System.Windows.Media.Color.FromRgb(248, 113, 113));

    public bool IsVpnMode
    {
        get => _selectedMode == TunnelMode.Vpn;
        set
        {
            if (!value || _selectedMode == TunnelMode.Vpn) return;
            SwitchMode(TunnelMode.Vpn);
        }
    }

    public bool IsProxyMode
    {
        get => _selectedMode == TunnelMode.SystemProxy;
        set
        {
            if (!value || _selectedMode == TunnelMode.SystemProxy) return;
            SwitchMode(TunnelMode.SystemProxy);
        }
    }

    public bool CanSwitchMode => !IsBusy;

    public int LocalPort => _parsedProfile?.LocalPort ?? 1080;

    public ConnectionStatus Status
    {
        get => _status;
        private set
        {
            if (_status == value) return;
            _status = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsConnected));
            OnPropertyChanged(nameof(IsBusy));
            OnPropertyChanged(nameof(CanEdit));
            OnPropertyChanged(nameof(CanSwitchMode));
            OnPropertyChanged(nameof(ConnectButtonText));
            OnPropertyChanged(nameof(StatusAccentBrush));
            ConnectCommand.RaiseCanExecuteChanged();
            PasteCommand.RaiseCanExecuteChanged();
            TestTunnelCommand.RaiseCanExecuteChanged();
        }
    }

    public bool IsConnected => Status == ConnectionStatus.Connected;
    public bool IsBusy => Status is ConnectionStatus.Connecting or ConnectionStatus.Disconnecting;
    public bool CanEdit => Status is ConnectionStatus.Disconnected or ConnectionStatus.Error;

    public string ConnectButtonText => Status switch
    {
        ConnectionStatus.Connected => "Отключить",
        ConnectionStatus.Connecting => "Подключение...",
        ConnectionStatus.Disconnecting => "Отключение...",
        _ => "Подключить"
    };

    public System.Windows.Media.Brush StatusAccentBrush => Status switch
    {
        ConnectionStatus.Connected => new SolidColorBrush(System.Windows.Media.Color.FromRgb(16, 185, 129)),
        ConnectionStatus.Connecting or ConnectionStatus.Disconnecting => new SolidColorBrush(System.Windows.Media.Color.FromRgb(245, 158, 11)),
        ConnectionStatus.Error => new SolidColorBrush(System.Windows.Media.Color.FromRgb(239, 68, 68)),
        _ => new SolidColorBrush(System.Windows.Media.Color.FromRgb(100, 116, 139))
    };

    public string StatusMessage
    {
        get => _statusMessage;
        private set { _statusMessage = value; OnPropertyChanged(); }
    }

    public string UptimeText { get => _uptimeText; private set { _uptimeText = value; OnPropertyChanged(); } }
    public string SpeedText { get => _speedText; private set { _speedText = value; OnPropertyChanged(); } }
    public string RttText { get => _rttText; private set { _rttText = value; OnPropertyChanged(); } }

    public string ProbeResultText
    {
        get => _probeResultText;
        private set { _probeResultText = value; OnPropertyChanged(); OnPropertyChanged(nameof(HasProbeResult)); }
    }

    public bool HasProbeResult => !string.IsNullOrWhiteSpace(ProbeResultText);

    public string LogText
    {
        get => _logText;
        private set
        {
            if (_logText == value) return;
            _logText = value;
            OnPropertyChanged();
            LogsUpdated?.Invoke();
        }
    }

    public event Action? LogsUpdated;

    public bool IsProbing
    {
        get => _isProbing;
        private set
        {
            _isProbing = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(TestButtonText));
            TestTunnelCommand.RaiseCanExecuteChanged();
        }
    }

    public string TestButtonText => IsProbing ? "Проверка..." : "Проверить IP";

    public bool IsLogsExpanded
    {
        get => _isLogsExpanded;
        set
        {
            if (_isLogsExpanded == value) return;
            _isLogsExpanded = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(LogsToggleText));
            if (value) LogsUpdated?.Invoke();
        }
    }

    public string LogsToggleText => IsLogsExpanded ? "Логи ▴" : "Логи ▾";

    public async Task ConnectOrDisconnectAsync()
    {
        if (Status is ConnectionStatus.Connected or ConnectionStatus.Connecting)
        {
            await _engine.DisconnectAsync();
            ResetStats();
            return;
        }

        ParseCurrentUri(syncModeFromUri: false);
        if (_parsedProfile is null)
        {
            StatusMessage = string.IsNullOrWhiteSpace(ParseHint) ? "Некорректная ссылка pingtunnel://" : ParseHint;
            return;
        }

        var profile = BuildProfileForConnect();
        if (profile is null) return;

        _store.SaveProfiles([profile]);
        ProbeResultText = string.Empty;

        try
        {
            await _engine.ConnectAsync(profile, _settings);
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
            IsLogsExpanded = true;
        }
    }

    public TunnelProfile? BuildProfileForConnect()
    {
        ParseCurrentUri(syncModeFromUri: false);
        if (_parsedProfile is null) return null;
        var profile = _parsedProfile.Clone();
        profile.Mode = _selectedMode;
        return profile;
    }

    public async Task TestTunnelAsync()
    {
        if (!IsConnected || IsProbing) return;
        IsProbing = true;
        ProbeResultText = "Проверяю соединение через туннель...";
        try
        {
            var result = await _engine.TestTunnelAsync();
            ProbeResultText = result.Success
                ? $"IP: {result.ExternalIp}" + (string.IsNullOrWhiteSpace(result.Country) ? "" : $" ({result.Country})") + $" • {result.LatencyMs} мс"
                : result.Message;
        }
        finally
        {
            IsProbing = false;
        }
    }

    public void ImportUriFromExternal(string uri)
    {
        if (!CanEdit) return;
        UriText = uri.Trim();
    }

    public void CopyProxyAddress()
    {
        try
        {
            var ep = $"127.0.0.1:{LocalPort}";
            System.Windows.Clipboard.SetText(ep);
            ProbeResultText = $"Прокси скопирован: {ep}";
        }
        catch { }
    }

    public void EnqueueDiagnosticLog(string line)
    {
        _pendingLogLines.Enqueue(line);
    }

    public void Dispose()
    {
        _logFlushTimer?.Stop();
        _engine.StatusChanged -= OnEngineStatusChanged;
        _engine.LogAdded -= OnEngineLogAdded;
        _engine.StatsUpdated -= OnEngineStatsUpdated;
        _engine.DiagnosticChanged -= OnEngineDiagnosticChanged;
    }

    private void PasteFromClipboard()
    {
        try
        {
            if (!System.Windows.Clipboard.ContainsText())
            {
                StatusMessage = "Буфер обмена пуст";
                return;
            }
            var text = System.Windows.Clipboard.GetText().Trim();
            if (!string.IsNullOrWhiteSpace(text))
                UriText = text;
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка вставки: {ex.Message}";
        }
    }

    private void ParseCurrentUri(bool syncModeFromUri = true)
    {
        if (PingTunnelUriParser.TryParse(UriText, out var profile, out var err) && profile is not null)
        {
            _parsedProfile = profile;
            IsUriValid = true;

            if (syncModeFromUri)
            {
                _syncingModeFromUri = true;
                try
                {
                    _selectedMode = profile.Mode == TunnelMode.Vpn ? TunnelMode.Vpn : TunnelMode.SystemProxy;
                    OnPropertyChanged(nameof(IsVpnMode));
                    OnPropertyChanged(nameof(IsProxyMode));
                    OnPropertyChanged(nameof(LocalPort));
                }
                finally { _syncingModeFromUri = false; }
            }
            else
            {
                OnPropertyChanged(nameof(LocalPort));
            }

            UpdateParseHint();
        }
        else
        {
            _parsedProfile = null;
            IsUriValid = false;
            ParseHint = string.IsNullOrWhiteSpace(UriText)
                ? "Вставьте ссылку pingtunnel://..."
                : (err ?? "Неверный формат ссылки");
        }
    }

    private void UpdateParseHint()
    {
        if (_parsedProfile is null) return;
        var modeLabel = _selectedMode == TunnelMode.Vpn ? "VPN" : "Прокси";
        var auth = _parsedProfile.ProtocolVersion == ProtocolVersion.V3
            ? $"v3 ({_parsedProfile.EncryptMode ?? "chacha20"})"
            : !string.IsNullOrWhiteSpace(_parsedProfile.EncryptMode)
                ? _parsedProfile.EncryptMode
                : $"key {_parsedProfile.Key}";

        ParseHint = $"{_parsedProfile.ServerAddress}  •  {modeLabel}  •  порт {_parsedProfile.LocalPort}  •  {auth}";
    }

    private void SwitchMode(TunnelMode newMode)
    {
        _selectedMode = newMode;
        OnPropertyChanged(nameof(IsVpnMode));
        OnPropertyChanged(nameof(IsProxyMode));

        if (!_syncingModeFromUri && _parsedProfile is not null)
        {
            _parsedProfile.Mode = newMode;
            UpdateParseHint();

            // Reflect chosen mode in the displayed URI without re-triggering syncModeFromUri
            var updatedUri = PingTunnelUriParser.ToUri(_parsedProfile);
            if (_uriText != updatedUri)
            {
                _uriText = updatedUri;
                OnPropertyChanged(nameof(UriText));
            }

            // If currently connected, seamlessly reconnect in the newly chosen mode
            if (Status == ConnectionStatus.Connected)
            {
                _ = ReconnectWithNewModeAsync();
            }
        }
    }

    private async Task ReconnectWithNewModeAsync()
    {
        var profile = BuildProfileForConnect();
        if (profile is null) return;

        try
        {
            await _engine.DisconnectAsync();
            ResetStats();
            _store.SaveProfiles([profile]);
            await _engine.ConnectAsync(profile, _settings);
        }
        catch (Exception ex)
        {
            StatusMessage = ex.Message;
            IsLogsExpanded = true;
        }
    }

    private void FlushLogsToUi()
    {
        var added = false;
        while (_pendingLogLines.TryDequeue(out var line))
        {
            _logHistory.Enqueue(line);
            while (_logHistory.Count > MaxLogLines)
                _logHistory.Dequeue();
            added = true;
        }

        if (added)
        {
            LogText = string.Join(Environment.NewLine, _logHistory);
        }
    }

    private void OpenLogFile()
    {
        var path = _engine.LogFilePath;
        if (string.IsNullOrWhiteSpace(path) || !System.IO.File.Exists(path)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = path,
                UseShellExecute = true
            });
        }
        catch { }
    }

    private void ClearLogs()
    {
        while (_pendingLogLines.TryDequeue(out _)) { }
        _logHistory.Clear();
        LogText = string.Empty;
    }

    private void CopyAllLogs()
    {
        FlushLogsToUi();
        try { System.Windows.Clipboard.SetText(LogText); } catch { }
    }

    private void OnEngineStatusChanged(ConnectionStatus status, string message)
    {
        RunOnUi(() =>
        {
            Status = status;
            StatusMessage = status switch
            {
                ConnectionStatus.Connected => _selectedMode == TunnelMode.Vpn
                    ? $"VPN подключён • 127.0.0.1:{LocalPort}"
                    : $"Системный прокси • 127.0.0.1:{LocalPort}",
                ConnectionStatus.Disconnected => "Отключено",
                _ => message
            };
            if (status == ConnectionStatus.Disconnected)
                ResetStats();
        });
    }

    private void OnEngineLogAdded(LogEntry entry)
    {
        _pendingLogLines.Enqueue(entry.Formatted);
    }

    private void OnEngineStatsUpdated(TrafficStats stats)
    {
        RunOnUi(() =>
        {
            UptimeText = stats.Uptime.ToString(@"hh\:mm\:ss");
            SpeedText = $"↓ {FormatRate(stats.RxBytesPerSec)}   ↑ {FormatRate(stats.TxBytesPerSec)}";
            RttText = stats.ServerRttMs.HasValue ? $"{stats.ServerRttMs.Value:0.#} ms" : "нет pong";
        });
    }

    private void OnEngineDiagnosticChanged(string? warning)
    {
        RunOnUi(() =>
        {
            if (IsProbing) return;
            if (!string.IsNullOrWhiteSpace(warning))
            {
                ProbeResultText = $"⚠ {warning}";
            }
            else if (ProbeResultText.StartsWith("⚠ ", StringComparison.Ordinal))
            {
                ProbeResultText = string.Empty;
            }
        });
    }

    private void ResetStats()
    {
        UptimeText = "00:00:00";
        SpeedText = "↓ 0 B/s   ↑ 0 B/s";
        RttText = "—";
        ProbeResultText = string.Empty;
    }

    private void AddLog(string source, string level, string message) =>
        _pendingLogLines.Enqueue(new LogEntry(DateTimeOffset.Now, source, level, message).Formatted);

    private static void RunOnUi(Action action)
    {
        var disp = System.Windows.Application.Current?.Dispatcher;
        if (disp is null || disp.CheckAccess()) action();
        else disp.BeginInvoke(action);
    }

    private static string FormatRate(double bytesPerSec)
    {
        string[] units = ["B/s", "KB/s", "MB/s", "GB/s"];
        double val = Math.Max(0, bytesPerSec);
        var idx = 0;
        while (val >= 1024 && idx < units.Length - 1) { val /= 1024; idx++; }
        return idx == 0 ? $"{val:0} {units[idx]}" : $"{val:0.#} {units[idx]}";
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
