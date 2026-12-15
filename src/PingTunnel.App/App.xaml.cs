using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using PingTunnel.App.Services;
using PingTunnel.App.ViewModels;
using PingTunnel.App.Views;
using PingTunnel.Core.Engine;
using PingTunnel.Core.Logging;
using PingTunnel.Core.Models;
using PingTunnel.Core.Storage;

namespace PingTunnel.App;

public partial class App : System.Windows.Application
{
    private readonly string[] _startupArgs;
    private readonly CancellationTokenSource _ipcCts = new();
    private ProfileStore? _store;
    private FileLogger? _fileLogger;
    private TunnelEngine? _engine;
    private TrayIconService? _tray;
    private MainViewModel? _viewModel;
    private MainWindow? _mainWindow;
    private bool _shuttingDown;
    private int _errorDialogOpen;
    private int _unhandledErrorCount;

    public App(string[] startupArgs)
    {
        _startupArgs = startupArgs;
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Program.RotateDiagLogIfLarge();
        Program.WriteDiag("OnStartup() entered.");

        var isSelfTest = _startupArgs.Any(a => a.Equals("--self-test", StringComparison.OrdinalIgnoreCase));

        DispatcherUnhandledException += (_, ex) =>
        {
            Interlocked.Increment(ref _unhandledErrorCount);
            Program.WriteDiag("DispatcherUnhandledException: " + ex.Exception);
            ex.Handled = true;

            if (isSelfTest) return;

            // Guard against modal MessageBox storms
            if (Interlocked.CompareExchange(ref _errorDialogOpen, 1, 0) == 0)
            {
                try
                {
                    System.Windows.MessageBox.Show(
                        $"Непредвиденная ошибка:\n{ex.Exception.Message}\n\nПодробности: %APPDATA%\\PingTunnelClient\\startup.log",
                        "PingTunnel",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error);
                }
                finally
                {
                    Interlocked.Exchange(ref _errorDialogOpen, 0);
                }
            }
        };

        AppDomain.CurrentDomain.UnhandledException += (_, ex) =>
        {
            Interlocked.Increment(ref _unhandledErrorCount);
            Program.WriteDiag("AppDomain.UnhandledException: " + ex.ExceptionObject);
            EmergencyCleanupSync();
        };
        SessionEnding += (_, _) => EmergencyCleanupSync();

        try
        {
            var coreDir = ResolveCoreBinariesDirectory();
            _fileLogger = new FileLogger(isSelfTest ? Path.Combine(Path.GetTempPath(), "pt_selftest_logs") : null);
            _fileLogger.WriteSessionBanner($"PingTunnelClient Start (Admin={PingTunnel.Core.Network.WindowsPrivilegeHelper.IsAdministrator()})");
            _fileLogger.Write("app", "INFO", $"CoreDir={coreDir}, LogFile={_fileLogger.LogFilePath}");

            _store = isSelfTest
                ? new ProfileStore(Path.Combine(Path.GetTempPath(), "pt_selftest_" + Guid.NewGuid().ToString("N")))
                : new ProfileStore();
            _engine = new TunnelEngine(_store, coreDir, _fileLogger);

            await _engine.RecoverIfNeededAsync();

            _viewModel = new MainViewModel(_store, _engine, RequestShutdownAsync);
            _mainWindow = new MainWindow(_viewModel);
            MainWindow = _mainWindow;

            _mainWindow.Show();
            _mainWindow.Activate();
            Program.WriteDiag("MainWindow shown! Handle=" + new System.Windows.Interop.WindowInteropHelper(_mainWindow).Handle);

            if (isSelfTest)
            {
                _ = RunSelfTestAsync();
                return;
            }

            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                try
                {
                    _tray = new TrayIconService(
                        _viewModel,
                        onShowWindow: ShowAndActivateWindow,
                        onExit: () => _ = RequestShutdownAsync());
                }
                catch (Exception ex)
                {
                    Program.WriteDiag("Tray init warning: " + ex.Message);
                }
            });

            foreach (var arg in _startupArgs)
            {
                if (arg.StartsWith("pingtunnel://", StringComparison.OrdinalIgnoreCase))
                    _viewModel.ImportUriFromExternal(arg);
            }

            _ = RunIpcServerAsync(_ipcCts.Token);
        }
        catch (Exception ex)
        {
            Program.WriteDiag("FATAL in OnStartup(): " + ex);
            if (!isSelfTest)
            {
                System.Windows.MessageBox.Show(
                    $"Ошибка инициализации PingTunnel:\n\n{ex.Message}",
                    "PingTunnel — Ошибка",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            Shutdown(1);
        }
    }

    private async Task RunSelfTestAsync()
    {
        try
        {
            Program.WriteDiag("[SELF-TEST] Starting full live UI + engine test...");
            if (_viewModel is null || _engine is null) throw new InvalidOperationException("VM/Engine null");

            // 1. Test parsing URI with space after '?' and mode=vpn, then switching to Proxy mode!
            _viewModel.UriText = "pingtunnel://203.0.113.10? lport=18190&mode=vpn&key=123456";
            if (!_viewModel.IsUriValid || !_viewModel.IsVpnMode)
                throw new Exception("User VPN URI failed to parse as VPN mode!");

            _viewModel.IsProxyMode = true;
            if (!_viewModel.IsProxyMode || _viewModel.IsVpnMode)
                throw new Exception("Switching from VPN to Proxy mode failed!");

            var builtProfile = _viewModel.BuildProfileForConnect()
                ?? throw new Exception("BuildProfileForConnect returned null!");
            if (builtProfile.Mode != TunnelMode.SystemProxy)
                throw new Exception($"Expected SystemProxy after switch, got {builtProfile.Mode}!");
            if (!_viewModel.ParseHint.Contains("Прокси"))
                throw new Exception($"ParseHint did not update to Прокси: {_viewModel.ParseHint}");

            // Switch back to VPN and verify round-trip
            _viewModel.IsVpnMode = true;
            if (!_viewModel.IsVpnMode || _viewModel.BuildProfileForConnect()?.Mode != TunnelMode.Vpn)
                throw new Exception("Switching back to VPN mode failed!");

            // Verify mode=system_proxy URI selects Proxy mode automatically
            _viewModel.UriText = "pingtunnel://203.0.113.10?lport=18190&mode=system_proxy&key=123456";
            if (!_viewModel.IsUriValid || !_viewModel.IsProxyMode || _viewModel.IsVpnMode)
                throw new Exception("mode=system_proxy URI did not select Proxy mode!");
            if (_viewModel.BuildProfileForConnect()?.Mode != TunnelMode.SystemProxy)
                throw new Exception("mode=system_proxy URI did not build SystemProxy profile!");

            // 2. Flood 250 log lines from background threads while logs drawer is collapsed AND expanded
            _viewModel.IsLogsExpanded = false;
            await Task.Run(() =>
            {
                for (var i = 0; i < 150; i++)
                    _viewModel.EnqueueDiagnosticLog($"[stress] collapsed log line #{i}");
            });
            await Task.Delay(250);
            _viewModel.IsLogsExpanded = true;
            await Task.Run(() =>
            {
                for (var i = 0; i < 150; i++)
                    _viewModel.EnqueueDiagnosticLog($"[stress] expanded log line #{i}");
            });
            await Task.Delay(250);

            // 3. Real engine connect in local Proxy mode (without modifying Windows system proxy!)
            var profile = PingTunnel.Core.Parsing.PingTunnelUriParser.Parse("pingtunnel://203.0.113.10? lport=18190&mode=proxy&key=123456");
            profile.Mode = TunnelMode.Proxy;
            await _engine.ConnectAsync(profile, new AppSettings { AutoAddFirewallRule = false });
            if (_engine.Status != ConnectionStatus.Connected)
                throw new Exception($"Expected Connected status, got {_engine.Status}");

            await Task.Delay(1500);
            await _engine.DisconnectAsync();
            if (_engine.Status != ConnectionStatus.Disconnected)
                throw new Exception($"Expected Disconnected status, got {_engine.Status}");

            await Task.Delay(250);

            if (Volatile.Read(ref _unhandledErrorCount) != 0)
                throw new Exception($"Detected {_unhandledErrorCount} unhandled UI exceptions!");

            Program.WriteDiag("[SELF-TEST] PASSED 100%! Zero UI exceptions, real pingtunnel.exe + MixedProxyServer lifecycle verified.");
            await RequestShutdownAsync(exitCode: 0);
        }
        catch (Exception ex)
        {
            Program.WriteDiag("[SELF-TEST] FAILED: " + ex);
            await RequestShutdownAsync(exitCode: 2);
        }
    }

    private void ShowAndActivateWindow()
    {
        if (_mainWindow is null) return;
        Dispatcher.Invoke(() =>
        {
            if (!_mainWindow.IsVisible) _mainWindow.Show();
            if (_mainWindow.WindowState == WindowState.Minimized) _mainWindow.WindowState = WindowState.Normal;
            _mainWindow.Activate();
            _mainWindow.Topmost = true;
            _mainWindow.Topmost = false;
            _mainWindow.Focus();
        });
    }

    private Task RequestShutdownAsync() => RequestShutdownAsync(0);

    private async Task RequestShutdownAsync(int exitCode)
    {
        if (_shuttingDown) return;
        _shuttingDown = true;

        try { _ipcCts.Cancel(); } catch { }
        try
        {
            if (_engine is not null)
                await _engine.DisposeAsync();
        }
        catch { }

        _viewModel?.Dispose();
        _tray?.Dispose();
        _fileLogger?.WriteSessionBanner("PingTunnelClient Shutdown");
        _fileLogger?.Dispose();
        Dispatcher.Invoke(() => Shutdown(exitCode));
    }

    private void EmergencyCleanupSync()
    {
        try { _engine?.DisconnectAsync().GetAwaiter().GetResult(); } catch { }
    }

    private async Task RunIpcServerAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var pipeSecurity = new PipeSecurity();
                pipeSecurity.AddAccessRule(new PipeAccessRule(
                    new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                    PipeAccessRights.ReadWrite,
                    AccessControlType.Allow));

                await using var server = NamedPipeServerStreamAcl.Create(
                    Program.IpcPipeName,
                    PipeDirection.In,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    pipeSecurity);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server, Encoding.UTF8);
                var payload = await reader.ReadToEndAsync(ct).ConfigureAwait(false);

                if (string.Equals(payload.Trim(), "__EXIT__", StringComparison.Ordinal))
                {
                    _ = Dispatcher.InvokeAsync(async () => await RequestShutdownAsync(0));
                    break;
                }

                Dispatcher.Invoke(() =>
                {
                    ShowAndActivateWindow();
                    if (!string.IsNullOrWhiteSpace(payload) && payload != "__ACTIVATE__")
                    {
                        foreach (var line in payload.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                        {
                            var trimmed = line.Trim();
                            if (trimmed.StartsWith("pingtunnel://", StringComparison.OrdinalIgnoreCase))
                                _viewModel?.ImportUriFromExternal(trimmed);
                        }
                    }
                });
            }
            catch (OperationCanceledException) { break; }
            catch { await Task.Delay(300, ct).ConfigureAwait(false); }
        }
    }

    private static string ResolveCoreBinariesDirectory()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, "core"),
            baseDir,
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "bin"))
        };

        foreach (var dir in candidates)
        {
            if (File.Exists(Path.Combine(dir, "pingtunnel.exe")))
                return dir;
        }

        return Path.Combine(baseDir, "core");
    }
}
