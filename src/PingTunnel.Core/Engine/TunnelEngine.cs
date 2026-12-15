using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using PingTunnel.Core.Logging;
using PingTunnel.Core.Models;
using PingTunnel.Core.Network;
using PingTunnel.Core.Process;
using PingTunnel.Core.Proxy;
using PingTunnel.Core.Storage;

namespace PingTunnel.Core.Engine;

public sealed partial class TunnelEngine : IAsyncDisposable
{
    private readonly ProfileStore _store;
    private readonly string _coreBinariesDir;
    private readonly FileLogger? _fileLogger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly JobObject _jobObject;
    private readonly WindowsRoutingManager _routing;

    private ManagedProcess? _pingtunnel;
    private ManagedProcess? _tun2socks;
    private MixedProxyServer? _mixedProxy;
    private DnsTcpForwarder? _dnsForwarder;
    private CancellationTokenSource? _sessionCts;
    private Task? _statsLoop;
    private Task? _pongMonitorTask;

    private TunnelProfile? _activeProfile;
    private PhysicalRouteInfo? _lastPhysicalRoute;
    private RecoveryState _recovery = new();
    private ConnectionStatus _status = ConnectionStatus.Disconnected;
    private DateTimeOffset? _connectedAt;
    private double? _lastPongRttMs;
    private int _loggedFirstPong;
    private int _emittedNoPongWarning;
    private int _pingtunnelConnections;
    private int _showNetCounter;
    private long _lastRxSample;
    private long _lastTxSample;
    private DateTimeOffset _lastSampleTime;

    public TunnelEngine(ProfileStore store, string coreBinariesDir, FileLogger? fileLogger = null)
    {
        _store = store;
        _coreBinariesDir = coreBinariesDir;
        _fileLogger = fileLogger;
        _jobObject = new JobObject();
        _routing = new WindowsRoutingManager(msg => EmitLog("vpn", "INFO", msg));
    }

    public ConnectionStatus Status => _status;
    public TunnelProfile? ActiveProfile => _activeProfile;
    public string? LogFilePath => _fileLogger?.LogFilePath;

    public event Action<ConnectionStatus, string>? StatusChanged;
    public event Action<LogEntry>? LogAdded;
    public event Action<TrafficStats>? StatsUpdated;
    public event Action<string?>? DiagnosticChanged;

    public async Task RecoverIfNeededAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var stale = _store.LoadRecoveryState();
            if (stale is null) return;

            EmitLog("recovery", "WARN", "Обнаружены незакрытые сетевые настройки от прошлого запуска — выполняется очистка...");
            if (stale.VpnRoutesApplied) _routing.TearDownRoutes(stale);
            if (stale.SystemProxyApplied) WindowsSystemProxy.Restore(stale, msg => EmitLog("recovery", "INFO", msg));
            _store.ClearRecoveryState();
        }
        finally { _gate.Release(); }
    }

    public async Task ConnectAsync(TunnelProfile profile, AppSettings settings, CancellationToken externalCt = default)
    {
        await _gate.WaitAsync(externalCt).ConfigureAwait(false);
        try
        {
            if (_status is ConnectionStatus.Connected or ConnectionStatus.Connecting)
                await DisconnectInternalAsync().ConfigureAwait(false);

            profile.Validate();
            var clone = profile.Clone();

            EmitLog("engine", "INFO", $"=== НАЧАЛО ПОДКЛЮЧЕНИЯ: {clone.ServerAddress} | mode={clone.Mode} | lport={clone.LocalPort} | proto={clone.ProtocolVersion} | admin={WindowsPrivilegeHelper.IsAdministrator()} ===");

            var ptExe = ResolvePingtunnelExe(clone.ProtocolVersion);
            if (!File.Exists(ptExe))
                throw new FileNotFoundException($"Не найден исполняемый файл ядра: {ptExe}");

            if (clone.Mode == TunnelMode.Vpn)
            {
                if (!WindowsPrivilegeHelper.IsAdministrator())
                    throw new InvalidOperationException("Для режима VPN (Wintun) требуются права Администратора. Перезапустите приложение от имени администратора.");

                var t2sExe = Path.Combine(_coreBinariesDir, "tun2socks.exe");
                var wintunDll = Path.Combine(_coreBinariesDir, "wintun.dll");
                if (!File.Exists(t2sExe)) throw new FileNotFoundException($"Не найден tun2socks.exe: {t2sExe}");
                if (!File.Exists(wintunDll)) throw new FileNotFoundException($"Не найден драйвер wintun.dll: {wintunDll}");
            }

            SetStatus(ConnectionStatus.Connecting, $"Подключение к {clone.ServerAddress}...");
            _sessionCts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
            var ct = _sessionCts.Token;
            _recovery = new RecoveryState();
            _lastPongRttMs = null;
            _loggedFirstPong = 0;
            _emittedNoPongWarning = 0;
            _pingtunnelConnections = 0;
            _showNetCounter = 0;

            try
            {
                if (settings.AutoAddFirewallRule)
                    await WindowsPrivilegeHelper.EnsureFirewallRulesAsync(ptExe, msg => EmitLog("firewall", "INFO", msg)).ConfigureAwait(false);

                // Resolve server IP and real physical Wi-Fi/Ethernet NIC (bypassing Karing/WireGuard/Radmin TUN if active!)
                PhysicalRouteInfo? physicalRoute = null;
                var bypassedVirtualTun = false;
                string? virtualAdapterName = null;
                try
                {
                    var serverIp = await _routing.ResolveServerIpv4Async(clone.ServerHost, ct).ConfigureAwait(false);
                    physicalRoute = _routing.GetBestPhysicalRoute(serverIp, clone.TunAdapterName, out bypassedVirtualTun, out virtualAdapterName);
                    _lastPhysicalRoute = physicalRoute;
                }
                catch (Exception ex) when (clone.Mode != TunnelMode.Vpn)
                {
                    EmitLog("vpn", "WARN", $"Не удалось определить физический маршрут в Proxy-режиме: {ex.Message}");
                }

                // CRITICAL ON WINDOWS: Pin pingtunnel's raw ICMP socket directly to the real physical NIC
                // via -icmp_l <localIP> AND -icmp_if <ifIndex> (Win32 IP_UNICAST_IF).
                // On Windows Weak Host Model, even binding -icmp_l alone is NOT enough when another VPN/TUN
                // adapter (e.g. Karing TUN, WireGuard) or our own Wintun VPN has a lower-metric default route;
                // IP_UNICAST_IF guarantees outbound ICMP always leaves through the physical NIC without looping!
                if (physicalRoute is not null && !IPAddress.IsLoopback(physicalRoute.ServerIp))
                {
                    if (string.IsNullOrWhiteSpace(clone.IcmpListenAddress) &&
                        physicalRoute.LocalAddress is not null &&
                        !IPAddress.IsLoopback(physicalRoute.LocalAddress))
                    {
                        clone.IcmpListenAddress = physicalRoute.LocalAddress.ToString();
                    }

                    if (clone.ProtocolVersion == ProtocolVersion.V2 &&
                        !clone.IcmpInterfaceIndex.HasValue &&
                        physicalRoute.InterfaceIndex > 0)
                    {
                        clone.IcmpInterfaceIndex = (int)physicalRoute.InterfaceIndex;
                    }

                    EmitLog("engine", "INFO", $"Авто-привязка ICMP к физическому адаптеру IF#{physicalRoute.InterfaceIndex} ({physicalRoute.InterfaceName}, IP={clone.IcmpListenAddress ?? "0.0.0.0"})");
                }

                if (bypassedVirtualTun && clone.Mode == TunnelMode.Vpn)
                {
                    EmitLog("vpn", "WARN", $"ВНИМАНИЕ: активен сторонний VPN/TUN адаптер '{virtualAdapterName}'. Рекомендуется отключить его для стабильной работы VPN-режима.");
                }

                // Add /32 physical bypass route whenever VPN mode OR third-party TUN detected (requires admin)
                if (physicalRoute is not null &&
                    WindowsPrivilegeHelper.IsAdministrator() &&
                    (clone.Mode == TunnelMode.Vpn || bypassedVirtualTun))
                {
                    _recovery.VpnRoutesApplied = true;
                    _recovery.ServerIp = physicalRoute.ServerIp.ToString();
                    _recovery.PhysicalGateway = physicalRoute.Gateway.ToString();
                    _recovery.PhysicalInterfaceIndex = physicalRoute.InterfaceIndex;
                    _recovery.TunAdapterName = clone.Mode == TunnelMode.Vpn ? clone.TunAdapterName : null;
                    _store.SaveRecoveryState(_recovery);

                    await _routing.AddServerBypassRouteAsync(physicalRoute, ct).ConfigureAwait(false);
                }

                var backendPort = PickAvailablePort(clone.InternalBackendSocksPort, clone.LocalPort);
                var ptArgs = PingtunnelArgBuilder.BuildPingtunnelArgs(clone, backendPort);

                EmitLog("engine", "INFO", $"Запуск ядра ({clone.ProtocolVersion}): {Path.GetFileName(ptExe)} {FormatArgsSafe(ptArgs)}");
                _pingtunnel = ManagedProcess.Start(
                    ptExe, ptArgs, _coreBinariesDir, "pingtunnel", _jobObject,
                    OnChildOutput, exitCode => _ = HandleUnexpectedExitAsync("pingtunnel", exitCode));

                await WaitForTcpPortAsync(_pingtunnel, backendPort, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
                EmitLog("engine", "INFO", $"Локальный SOCKS5 бэкенд готов на 127.0.0.1:{backendPort}");

                _mixedProxy = new MixedProxyServer(clone.LocalPort, backendPort, msg => EmitLog("proxy", "INFO", msg));
                _mixedProxy.Start();

                if (clone.Mode == TunnelMode.SystemProxy)
                {
                    WindowsSystemProxy.Enable(clone.LocalPort, _recovery, msg => EmitLog("sysproxy", "INFO", msg));
                    _store.SaveRecoveryState(_recovery);
                }
                else if (clone.Mode == TunnelMode.Vpn && physicalRoute is not null)
                {
                    var effectiveDnsCsv = clone.DnsServers;
                    var upstreamDns = WindowsRoutingManager.ParseDnsServers(clone.DnsServers);
                    var dnsForwarder = new DnsTcpForwarder(backendPort, upstreamDns, log: msg => EmitLog("dns", "INFO", msg));
                    if (dnsForwarder.TryStart(out var dnsErr) && dnsForwarder.ListenAddress is not null)
                    {
                        _dnsForwarder = dnsForwarder;
                        effectiveDnsCsv = dnsForwarder.ListenAddress.ToString();
                    }
                    else
                    {
                        await dnsForwarder.DisposeAsync().ConfigureAwait(false);
                        EmitLog("dns", "WARN", $"Не удалось запустить локальный TCP-DNS ({dnsErr}); используются прямые DNS: {clone.DnsServers}");
                    }

                    var t2sExe = Path.Combine(_coreBinariesDir, "tun2socks.exe");
                    var t2sArgs = PingtunnelArgBuilder.BuildTun2SocksArgs(clone.TunAdapterName, backendPort, clone.Mtu, logLevel: "info");
                    EmitLog("engine", "INFO", $"Запуск tun2socks: {string.Join(' ', t2sArgs)}");

                    _tun2socks = ManagedProcess.Start(
                        t2sExe, t2sArgs, _coreBinariesDir, "tun2socks", _jobObject,
                        OnChildOutput, exitCode => _ = HandleUnexpectedExitAsync("tun2socks", exitCode));

                    var tunIfIndex = await _routing.WaitForTunAdapterAsync(clone.TunAdapterName, TimeSpan.FromSeconds(12), ct).ConfigureAwait(false);
                    _recovery.TunInterfaceIndex = tunIfIndex;
                    _store.SaveRecoveryState(_recovery);

                    await _routing.ConfigureTunAdapterAndRoutesAsync(
                        clone.TunAdapterName, tunIfIndex, clone.Mtu, effectiveDnsCsv, settings.BlockIpv6InVpnMode, ct).ConfigureAwait(false);
                }

                _activeProfile = clone;
                _connectedAt = DateTimeOffset.UtcNow;
                _lastRxSample = 0;
                _lastTxSample = 0;
                _lastSampleTime = DateTimeOffset.UtcNow;

                var modeDesc = clone.Mode switch
                {
                    TunnelMode.Vpn => $"VPN (Wintun {clone.TunAdapterName}) + Proxy 127.0.0.1:{clone.LocalPort}",
                    TunnelMode.SystemProxy => $"Системный прокси 127.0.0.1:{clone.LocalPort}",
                    _ => $"SOCKS5 + HTTP прокси 127.0.0.1:{clone.LocalPort}"
                };

                SetStatus(ConnectionStatus.Connected, $"Подключено • {modeDesc}");
                _statsLoop = StatsLoopAsync(ct);
                _pongMonitorTask = StartupPongMonitorAsync(clone, physicalRoute, ct);
            }
            catch (Exception ex)
            {
                EmitLog("engine", "ERROR", $"Ошибка подключения: {ex}");
                await DisconnectInternalAsync(emitDisconnected: false).ConfigureAwait(false);
                SetStatus(ConnectionStatus.Error, ex.Message);
                throw;
            }
        }
        finally { _gate.Release(); }
    }

    public async Task DisconnectAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try { await DisconnectInternalAsync().ConfigureAwait(false); }
        finally { _gate.Release(); }
    }

    public async Task<TunnelProbeResult> TestTunnelAsync(CancellationToken ct = default)
    {
        var profile = _activeProfile;
        var sessionCts = _sessionCts;
        if (_status != ConnectionStatus.Connected || profile is null)
            return new TunnelProbeResult(false, null, null, null, 0, "Сначала подключите туннель, затем нажмите «Проверить IP».");

        using var linked = sessionCts is not null
            ? CancellationTokenSource.CreateLinkedTokenSource(ct, sessionCts.Token)
            : CancellationTokenSource.CreateLinkedTokenSource(ct);

        EmitLog("probe", "INFO", $"Проверка туннеля через 127.0.0.1:{profile.LocalPort} (таймаут 5 сек, pongRtt={_lastPongRttMs?.ToString("0.#") ?? "нет"})...");
        var result = await TunnelProbe.ProbeViaSocks5Async(
            profile.LocalPort,
            linked.Token,
            hasServerPong: _lastPongRttMs.HasValue,
            serverHost: profile.ServerHost,
            timeoutSeconds: 5).ConfigureAwait(false);

        if (!result.Success && !_lastPongRttMs.HasValue && _lastPhysicalRoute is { } physRoute)
        {
            var diagHint = await RunIcmpDiagnosticSummaryAsync(physRoute, linked.Token).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(diagHint))
                result = result with { Message = diagHint };
        }

        EmitLog("probe", result.Success ? "INFO" : "WARN", result.Message);
        return result;
    }

    public async ValueTask DisposeAsync()
    {
        await DisconnectAsync().ConfigureAwait(false);
        _jobObject.Dispose();
        _gate.Dispose();
    }

    private async Task DisconnectInternalAsync(bool emitDisconnected = true)
    {
        var wasDisconnected = _status == ConnectionStatus.Disconnected
            && _pingtunnel is null
            && _tun2socks is null
            && _mixedProxy is null
            && _dnsForwarder is null;

        if (_status != ConnectionStatus.Disconnected && emitDisconnected)
            SetStatus(ConnectionStatus.Disconnecting, "Отключение...");

        try { _sessionCts?.Cancel(); } catch { }
        if (_pongMonitorTask is not null)
        {
            try { await _pongMonitorTask.ConfigureAwait(false); } catch { }
            _pongMonitorTask = null;
        }
        if (_statsLoop is not null)
        {
            try { await _statsLoop.ConfigureAwait(false); } catch { }
            _statsLoop = null;
        }

        if (_recovery.SystemProxyApplied)
            WindowsSystemProxy.Restore(_recovery, msg => EmitLog("sysproxy", "INFO", msg));

        if (_recovery.VpnRoutesApplied)
            _routing.TearDownRoutes(_recovery);

        if (_tun2socks is not null) { await _tun2socks.DisposeAsync().ConfigureAwait(false); _tun2socks = null; }
        if (_dnsForwarder is not null) { await _dnsForwarder.DisposeAsync().ConfigureAwait(false); _dnsForwarder = null; }
        if (_mixedProxy is not null) { await _mixedProxy.DisposeAsync().ConfigureAwait(false); _mixedProxy = null; }
        if (_pingtunnel is not null) { await _pingtunnel.DisposeAsync().ConfigureAwait(false); _pingtunnel = null; }

        _sessionCts?.Dispose();
        _sessionCts = null;
        _activeProfile = null;
        _lastPhysicalRoute = null;
        _connectedAt = null;
        _lastPongRttMs = null;
        _pingtunnelConnections = 0;
        _store.ClearRecoveryState();

        if (emitDisconnected && !wasDisconnected)
        {
            EmitLog("engine", "INFO", "=== ОТКЛЮЧЕНО ===");
            SetStatus(ConnectionStatus.Disconnected, "Отключено");
        }
    }

    private async Task HandleUnexpectedExitAsync(string processName, int exitCode)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_status is ConnectionStatus.Disconnected or ConnectionStatus.Disconnecting) return;
            EmitLog("engine", "ERROR", $"Процесс {processName} неожиданно завершился (код {exitCode}). Выполняется откат сетевых настроек...");
            await DisconnectInternalAsync(emitDisconnected: false).ConfigureAwait(false);
            SetStatus(ConnectionStatus.Error, $"Процесс {processName} остановился (код {exitCode}). См. client.log.");
        }
        finally { _gate.Release(); }
    }

    private async Task StatsLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(1000, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }

            var now = DateTimeOffset.UtcNow;
            var dt = Math.Max(0.2, (now - _lastSampleTime).TotalSeconds);

            long rx = _mixedProxy?.TotalRxBytes ?? 0;
            long tx = _mixedProxy?.TotalTxBytes ?? 0;
            var conns = Math.Max(_mixedProxy?.ActiveConnections ?? 0, _pingtunnelConnections);

            if (_activeProfile?.Mode == TunnelMode.Vpn)
            {
                var tunTraffic = WindowsRoutingManager.TryReadAdapterTraffic(_activeProfile.TunAdapterName);
                if (tunTraffic.HasValue)
                {
                    rx = Math.Max(rx, tunTraffic.Value.RxBytes);
                    tx = Math.Max(tx, tunTraffic.Value.TxBytes);
                }
            }

            var rxSpeed = Math.Max(0, (rx - _lastRxSample) / dt);
            var txSpeed = Math.Max(0, (tx - _lastTxSample) / dt);
            _lastRxSample = rx;
            _lastTxSample = tx;
            _lastSampleTime = now;

            var uptime = _connectedAt.HasValue ? now - _connectedAt.Value : TimeSpan.Zero;
            StatsUpdated?.Invoke(new TrafficStats(rx, tx, rxSpeed, txSpeed, conns, _lastPongRttMs, uptime));
        }
    }

    private void OnChildOutput(string source, string line)
    {
        if (source == "pingtunnel")
        {
            var pongMatch = PongRegex().Match(line);
            if (pongMatch.Success)
            {
                _lastPongRttMs = ParseGoDurationMs(pongMatch.Groups[1].Value);
                _fileLogger?.Write("pingtunnel", "INFO", line);
                if (Interlocked.CompareExchange(ref _loggedFirstPong, 1, 0) == 0)
                {
                    EmitLog("engine", "INFO", $"Сервер отвечает! Первый pong: {_lastPongRttMs?.ToString("0.#") ?? "?"} мс");
                    if (Interlocked.Exchange(ref _emittedNoPongWarning, 0) == 1)
                        DiagnosticChanged?.Invoke(null);
                }
                return;
            }

            var netMatch = ShowNetRegex().Match(line);
            if (netMatch.Success)
            {
                if (int.TryParse(netMatch.Groups[1].Value, out var active)) _pingtunnelConnections = active;
                if (Interlocked.Increment(ref _showNetCounter) % 5 == 1)
                    _fileLogger?.Write("pingtunnel", "INFO", line);
                return;
            }

            if (line.Contains("[Client).ping]") && !line.Contains("ERROR"))
            {
                if (_showNetCounter <= 3)
                    _fileLogger?.Write("pingtunnel", "DEBUG", line);
                return;
            }
        }

        var level = line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) || line.Contains("FATAL", StringComparison.OrdinalIgnoreCase)
            ? "ERROR"
            : line.Contains("WARN", StringComparison.OrdinalIgnoreCase) ? "WARN" : "INFO";

        EmitLog(source, level, line);
    }

    private static double? ParseGoDurationMs(string raw)
    {
        raw = raw.Trim();
        if (raw.EndsWith("ms", StringComparison.OrdinalIgnoreCase) && double.TryParse(raw[..^2], CultureInfo.InvariantCulture, out var ms))
            return Math.Round(ms, 1);
        if ((raw.EndsWith("µs", StringComparison.OrdinalIgnoreCase) || raw.EndsWith("us", StringComparison.OrdinalIgnoreCase)) &&
            double.TryParse(raw[..^2], CultureInfo.InvariantCulture, out var us))
            return Math.Round(us / 1000.0, 2);
        if (raw.EndsWith('s') && double.TryParse(raw[..^1], CultureInfo.InvariantCulture, out var sec))
            return Math.Round(sec * 1000.0, 1);
        return null;
    }

    private string ResolvePingtunnelExe(ProtocolVersion version) =>
        version == ProtocolVersion.V3
            ? Path.Combine(_coreBinariesDir, "pingtunnel-v3.exe")
            : Path.Combine(_coreBinariesDir, "pingtunnel.exe");

    private static int PickAvailablePort(int preferred, int avoidPort)
    {
        for (var offset = 0; offset < 50; offset++)
        {
            var candidate = preferred + offset;
            if (candidate > 65535) candidate = 20000 + offset;
            if (candidate == avoidPort) continue;
            try
            {
                using var l = new TcpListener(IPAddress.Loopback, candidate);
                l.Start();
                l.Stop();
                return candidate;
            }
            catch { }
        }
        using var fallback = new TcpListener(IPAddress.Loopback, 0);
        fallback.Start();
        var port = ((IPEndPoint)fallback.LocalEndpoint).Port;
        fallback.Stop();
        return port;
    }

    private static async Task WaitForTcpPortAsync(ManagedProcess process, int port, TimeSpan timeout, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (process.HasExited)
                throw new InvalidOperationException($"Ядро pingtunnel завершилось при запуске (код {process.ExitCode}). Проверьте логи и порт.");

            try
            {
                using var client = new TcpClient();
                using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                probeCts.CancelAfter(250);
                await client.ConnectAsync(IPAddress.Loopback, port, probeCts.Token).ConfigureAwait(false);
                return;
            }
            catch { }

            await Task.Delay(120, ct).ConfigureAwait(false);
        }

        throw new TimeoutException($"Ядро pingtunnel не открыло порт 127.0.0.1:{port} за {timeout.TotalSeconds:0} сек.");
    }

    private static string FormatArgsSafe(IReadOnlyList<string> args)
    {
        var list = new List<string>(args.Count);
        for (var i = 0; i < args.Count; i++)
        {
            list.Add(args[i]);
            if (args[i] is "-password" or "-encrypt-key" && i + 1 < args.Count) { list.Add("******"); i++; }
        }
        return string.Join(' ', list);
    }

    private async Task StartupPongMonitorAsync(TunnelProfile profile, PhysicalRouteInfo? physRoute, CancellationToken ct)
    {
        try
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(4);
            while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                if (_lastPongRttMs.HasValue)
                    return;
                await Task.Delay(200, ct).ConfigureAwait(false);
            }

            if (ct.IsCancellationRequested || _lastPongRttMs.HasValue)
                return;

            string warning;
            if (physRoute is not null)
            {
                warning = await RunIcmpDiagnosticSummaryAsync(physRoute, ct).ConfigureAwait(false)
                    ?? $"Нет ответа ICMP (0 pong) от {profile.ServerHost} за 4 сек. Проверьте key или запущен ли pingtunnel -type server.";
            }
            else
            {
                warning = $"Нет ответа ICMP (0 pong) от {profile.ServerHost} за 4 сек. Проверьте key или запущен ли pingtunnel -type server.";
            }

            if (ct.IsCancellationRequested || _lastPongRttMs.HasValue)
                return;

            Interlocked.Exchange(ref _emittedNoPongWarning, 1);
            EmitLog("diag", "WARN", warning);
            DiagnosticChanged?.Invoke(warning);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            EmitLog("diag", "WARN", $"Ошибка автодиагностики pong: {ex.Message}");
        }
    }

    private async Task<string?> RunIcmpDiagnosticSummaryAsync(PhysicalRouteInfo physRoute, CancellationToken ct)
    {
        if (physRoute.LocalAddress is not { } srcIp || IPAddress.IsLoopback(physRoute.ServerIp))
            return null;

        var srvPingTask = IcmpDiagnostics.PingFromSourceAsync(srcIp, physRoute.ServerIp, 1500, ct);
        var ctrlPingTask = IcmpDiagnostics.PingFromSourceAsync(srcIp, IPAddress.Parse("1.1.1.1"), 1500, ct);
        await Task.WhenAll(srvPingTask, ctrlPingTask).ConfigureAwait(false);
        var srvPing = srvPingTask.Result;
        var ctrlPing = ctrlPingTask.Result;

        EmitLog("diag", "INFO", $"ICMP-диагностика с IF#{physRoute.InterfaceIndex} ({srcIp}): сервер {physRoute.ServerIp} -> {srvPing.Detail}; контроль 1.1.1.1 -> {ctrlPing.Detail}");

        return (ctrlPing.Reachable, srvPing.Reachable) switch
        {
            (true, false) => $"Физический канал ({physRoute.InterfaceName}) работает (1.1.1.1: {ctrlPing.RoundTripMs} мс), но {physRoute.ServerIp} не отвечает даже на ICMP ({srvPing.Detail}). Проверьте доступность сервера с текущей сети/оператора.",
            (true, true) => $"Сервер {physRoute.ServerIp} пингуется ({srvPing.RoundTripMs} мс), но pingtunnel получил 0 pong. Проверьте: правило Windows Firewall на входящий ICMPv4 Type 0 (запуск от Администратора), key/шифрование или запущен ли pingtunnel -type server.",
            (false, false) => $"ICMP не проходит на адаптере {physRoute.InterfaceName} (1.1.1.1: {ctrlPing.Detail}). Проверьте файрвол/провайдера.",
            _ => null
        };
    }

    private void SetStatus(ConnectionStatus status, string message)
    {
        _status = status;
        _fileLogger?.Write("status", "INFO", $"{status}: {message}");
        StatusChanged?.Invoke(status, message);
    }

    private void EmitLog(string source, string level, string message)
    {
        _fileLogger?.Write(source, level, message);
        LogAdded?.Invoke(new LogEntry(DateTimeOffset.Now, source, level, message));
    }

    [GeneratedRegex(@"pong from [^\s]+ ([0-9.]+(?:ms|µs|us|s))", RegexOptions.IgnoreCase)]
    private static partial Regex PongRegex();

    [GeneratedRegex(@"(\d+)/\d+Connections", RegexOptions.IgnoreCase)]
    private static partial Regex ShowNetRegex();
}
