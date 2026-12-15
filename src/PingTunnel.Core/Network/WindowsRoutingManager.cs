using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using PingTunnel.Core.Models;

namespace PingTunnel.Core.Network;

public sealed record PhysicalRouteInfo(
    IPAddress ServerIp,
    uint InterfaceIndex,
    string InterfaceName,
    IPAddress Gateway,
    IPAddress? LocalAddress);

public sealed class WindowsRoutingManager
{
    public const string TunIpv4Address = "198.18.0.2";
    public const string TunIpv4Gateway = "198.18.0.1";
    public const string TunIpv4Mask = "255.255.255.0";
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;
    private const int MibIpProtoNetMgmt = 3;
    private const uint ErrorObjectAlreadyExists = 5010;
    private const uint ErrorNotFound = 1168;

    private readonly Action<string> _log;

    public WindowsRoutingManager(Action<string> log) => _log = log;

    public async Task<IPAddress> ResolveServerIpv4Async(string serverHost, CancellationToken ct)
    {
        var trimmed = serverHost.Trim().Trim('[', ']');
        if (IPAddress.TryParse(trimmed, out var parsed))
        {
            if (parsed.AddressFamily == AddressFamily.InterNetwork) return parsed;
            throw new InvalidOperationException($"Адрес сервера '{trimmed}' не является IPv4 (pingtunnel использует IPv4 ICMP).");
        }

        _log($"Разрешение DNS для сервера {trimmed}...");
        var addresses = await Dns.GetHostAddressesAsync(trimmed, ct).ConfigureAwait(false);
        var ipv4 = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? throw new InvalidOperationException($"Не удалось получить IPv4 адрес для '{trimmed}'.");

        _log($"Сервер {trimmed} -> {ipv4}");
        return ipv4;
    }

    public PhysicalRouteInfo GetBestPhysicalRoute(IPAddress serverIp, string? excludeAdapterName = null) =>
        GetBestPhysicalRoute(serverIp, excludeAdapterName, out _, out _);

    public PhysicalRouteInfo GetBestPhysicalRoute(IPAddress serverIp, string? excludeAdapterName, out bool bypassedVirtualTun) =>
        GetBestPhysicalRoute(serverIp, excludeAdapterName, out bypassedVirtualTun, out _);

    public PhysicalRouteInfo GetBestPhysicalRoute(
        IPAddress serverIp,
        string? excludeAdapterName,
        out bool bypassedVirtualTun,
        out string? virtualAdapterName)
    {
        bypassedVirtualTun = false;
        virtualAdapterName = null;

        var destSock = SockAddrInet.FromIpv4(serverIp);
        var err = GetBestRoute2(nint.Zero, 0, nint.Zero, ref destSock, 0, out var bestRoute, out var bestSrc);
        if (err != 0)
            throw new InvalidOperationException($"GetBestRoute2 не смог определить физический маршрут к {serverIp} (Win32 код {err}).");

        var ifIndex = bestRoute.InterfaceIndex;
        var gateway = bestRoute.NextHop.ToIpv4();
        var localAddr = bestSrc.Family == AfInet ? bestSrc.ToIpv4() : null;
        var ifaceName = FindAdapterNameByIndex(ifIndex) ?? $"IF#{ifIndex}";

        if (!string.IsNullOrWhiteSpace(excludeAdapterName) &&
            ifaceName.Equals(excludeAdapterName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Текущий маршрут к серверу {serverIp} уже указывает на TUN адаптер '{excludeAdapterName}'. Сначала отключите активный VPN.");
        }

        if (IsVirtualOrTunnelAdapter(ifaceName))
        {
            virtualAdapterName = ifaceName;
            var physical = FindPhysicalDefaultAdapter(excludeAdapterName);
            if (physical is not null)
            {
                bypassedVirtualTun = true;
                _log($"Обнаружен сторонний виртуальный адаптер '{ifaceName}'. Выбран физический интерфейс #{physical.InterfaceIndex} ({physical.InterfaceName}), IP={physical.LocalAddress}, шлюз={physical.Gateway}.");
                return physical with { ServerIp = serverIp };
            }
            _log($"Внимание: маршрут к {serverIp} идёт через виртуальный адаптер '{ifaceName}'. Физический Wi-Fi/Ethernet адаптер не найден.");
        }

        _log($"Физический маршрут к {serverIp}: шлюз={gateway}, интерфейс=#{ifIndex} ({ifaceName}), локальный IP={localAddr}");
        return new PhysicalRouteInfo(serverIp, ifIndex, ifaceName, gateway, localAddr);
    }

    private static bool IsVirtualOrTunnelAdapter(string name)
    {
        var lower = name.ToLowerInvariant();
        return lower.Contains("tun") ||
               lower.Contains("tap") ||
               lower.Contains("wintun") ||
               lower.Contains("wireguard") ||
               lower.Contains("karing") ||
               lower.Contains("radmin") ||
               lower.Contains("sing-box") ||
               lower.Contains("clash") ||
               lower.Contains("vpn");
    }

    private static PhysicalRouteInfo? FindPhysicalDefaultAdapter(string? excludeAdapterName)
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType is not (NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet))
                continue;
            if (!string.IsNullOrWhiteSpace(excludeAdapterName) && ni.Name.Equals(excludeAdapterName, StringComparison.OrdinalIgnoreCase))
                continue;
            if (IsVirtualOrTunnelAdapter(ni.Name) || IsVirtualOrTunnelAdapter(ni.Description))
                continue;

            try
            {
                var ipProps = ni.GetIPProperties();
                var v4Props = ipProps.GetIPv4Properties();
                var gw = ipProps.GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(a));
                var local = ipProps.UnicastAddresses
                    .Select(u => u.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);

                if (v4Props is not null && gw is not null)
                    return new PhysicalRouteInfo(IPAddress.Any, (uint)v4Props.Index, ni.Name, gw, local);
            }
            catch { }
        }
        return null;
    }

    public async Task<uint> WaitForTunAdapterAsync(string adapterName, TimeSpan timeout, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            var idx = FindAdapterIndexByName(adapterName);
            if (idx.HasValue)
            {
                _log($"Wintun адаптер '{adapterName}' обнаружен (InterfaceIndex={idx.Value}).");
                return idx.Value;
            }
            await Task.Delay(200, ct).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"Wintun адаптер '{adapterName}' не появился за {timeout.TotalSeconds:0} сек. Проверьте наличие wintun.dll и права администратора.");
    }

    public async Task AddServerBypassRouteAsync(PhysicalRouteInfo route, CancellationToken ct)
    {
        var status = AddIpv4Route(route.ServerIp, 32, route.Gateway, route.InterfaceIndex, metric: 1);
        if (status == 0 || status == ErrorObjectAlreadyExists)
        {
            _log($"Bypass-маршрут добавлен (IPHelper): {route.ServerIp}/32 -> {route.Gateway} (IF #{route.InterfaceIndex})");
            return;
        }

        _log($"CreateIpForwardEntry2 вернул код {status} для {route.ServerIp}/32 — пробую fallback через route.exe...");
        await RunProcessLoggedAsync(
            "route.exe",
            $"ADD {route.ServerIp} MASK 255.255.255.255 {route.Gateway} METRIC 1 IF {route.InterfaceIndex}",
            ct,
            ignoreError: false).ConfigureAwait(false);
        _log($"Bypass-маршрут добавлен (route.exe): {route.ServerIp}/32 -> {route.Gateway} (IF #{route.InterfaceIndex})");
    }

    public async Task ConfigureTunAdapterAndRoutesAsync(
        string adapterName,
        uint tunIfIndex,
        int mtu,
        string dnsCsv,
        bool blockIpv6,
        CancellationToken ct)
    {
        // Use numeric tunIfIndex in netsh so Windows locale / renamed adapter names can never break it.
        // Retry briefly in case Wintun's IPv4 subinterface is still finishing NSI registration.
        Exception? lastAddrErr = null;
        for (var attempt = 1; attempt <= 4; attempt++)
        {
            try
            {
                await RunProcessLoggedAsync(
                    "netsh.exe",
                    $"interface ipv4 set address name={tunIfIndex} source=static address={TunIpv4Address} mask={TunIpv4Mask} store=active",
                    ct,
                    ignoreError: false).ConfigureAwait(false);
                lastAddrErr = null;
                break;
            }
            catch (Exception ex) when (attempt < 4 && !ct.IsCancellationRequested)
            {
                lastAddrErr = ex;
                _log($"netsh set address попытка {attempt}/4 не удалась ({ex.Message}) — повтор через 350 мс...");
                await Task.Delay(350, ct).ConfigureAwait(false);
            }
        }
        if (lastAddrErr is not null) throw lastAddrErr;

        await RunProcessLoggedAsync(
            "netsh.exe",
            $"interface ipv4 set subinterface {tunIfIndex} mtu={mtu} store=active",
            ct,
            ignoreError: true).ConfigureAwait(false);

        await RunProcessLoggedAsync(
            "netsh.exe",
            $"interface ipv4 set interface {tunIfIndex} metric=1",
            ct,
            ignoreError: true).ConfigureAwait(false);

        var dnsList = ParseDnsServers(dnsCsv);
        if (dnsList.Count > 0)
        {
            await RunProcessLoggedAsync(
                "netsh.exe",
                $"interface ipv4 set dnsservers name={tunIfIndex} source=static address={dnsList[0]} register=none validate=no",
                ct,
                ignoreError: true).ConfigureAwait(false);

            for (var i = 1; i < dnsList.Count; i++)
            {
                await RunProcessLoggedAsync(
                    "netsh.exe",
                    $"interface ipv4 add dnsservers name={tunIfIndex} address={dnsList[i]} index={i + 1} validate=no",
                    ct,
                    ignoreError: true).ConfigureAwait(false);
            }
            _log($"DNS на адаптере #{tunIfIndex} ({adapterName}): {string.Join(", ", dnsList)}");
        }

        await Task.Delay(300, ct).ConfigureAwait(false);

        var tunGateway = IPAddress.Parse(TunIpv4Gateway);
        await AddTunSplitRouteAsync("0.0.0.0", "128.0.0.0", 1, tunGateway, tunIfIndex, ct).ConfigureAwait(false);
        await AddTunSplitRouteAsync("128.0.0.0", "128.0.0.0", 1, tunGateway, tunIfIndex, ct).ConfigureAwait(false);

        if (blockIpv6)
        {
            AddIpv6Route(IPAddress.IPv6Any, 1, IPAddress.IPv6Any, tunIfIndex, metric: 1);
            AddIpv6Route(IPAddress.Parse("8000::"), 1, IPAddress.IPv6Any, tunIfIndex, metric: 1);
            _log("Маршруты IPv6 перенаправлены в TUN.");
        }

        FlushDnsCache();
        _log($"VPN-маршрутизация активна (TUN #{tunIfIndex} '{adapterName}', IP={TunIpv4Address}/24, GW={TunIpv4Gateway}, MTU={mtu}, 0.0.0.0/1 + 128.0.0.0/1).");
    }

    private async Task AddTunSplitRouteAsync(string destStr, string maskStr, byte prefixLen, IPAddress gateway, uint tunIfIndex, CancellationToken ct)
    {
        var dest = IPAddress.Parse(destStr);
        var status = AddIpv4Route(dest, prefixLen, gateway, tunIfIndex, metric: 1);
        if (status == 0 || status == ErrorObjectAlreadyExists)
        {
            _log($"TUN-маршрут добавлен (IPHelper): {destStr}/{prefixLen} -> {gateway} IF #{tunIfIndex}");
            return;
        }

        _log($"CreateIpForwardEntry2 вернул код {status} для {destStr}/{prefixLen} — пробую fallback через route.exe...");
        await RunProcessLoggedAsync(
            "route.exe",
            $"ADD {destStr} MASK {maskStr} {gateway} METRIC 1 IF {tunIfIndex}",
            ct,
            ignoreError: false).ConfigureAwait(false);
        _log($"TUN-маршрут добавлен (route.exe): {destStr}/{prefixLen} -> {gateway} IF #{tunIfIndex}");
    }

    public void TearDownRoutes(RecoveryState recovery)
    {
        if (!recovery.VpnRoutesApplied) return;

        if (recovery.TunInterfaceIndex != 0)
        {
            var tunGw = IPAddress.Parse(TunIpv4Gateway);
            DeleteIpv4Route(IPAddress.Parse("0.0.0.0"), 1, tunGw, recovery.TunInterfaceIndex);
            DeleteIpv4Route(IPAddress.Parse("128.0.0.0"), 1, tunGw, recovery.TunInterfaceIndex);
            DeleteIpv4Route(IPAddress.Parse("0.0.0.0"), 1, IPAddress.Any, recovery.TunInterfaceIndex);
            DeleteIpv4Route(IPAddress.Parse("128.0.0.0"), 1, IPAddress.Any, recovery.TunInterfaceIndex);
            DeleteIpv6Route(IPAddress.IPv6Any, 1, IPAddress.IPv6Any, recovery.TunInterfaceIndex);
            DeleteIpv6Route(IPAddress.Parse("8000::"), 1, IPAddress.IPv6Any, recovery.TunInterfaceIndex);
        }

        if (!string.IsNullOrWhiteSpace(recovery.ServerIp) &&
            IPAddress.TryParse(recovery.ServerIp, out var serverIp) &&
            recovery.PhysicalInterfaceIndex != 0)
        {
            var gw = IPAddress.TryParse(recovery.PhysicalGateway, out var parsedGw) ? parsedGw : IPAddress.Any;
            var err = DeleteIpv4Route(serverIp, 32, gw, recovery.PhysicalInterfaceIndex);
            if (err == 0 || err == ErrorNotFound)
            {
                _log($"Bypass-маршрут {serverIp}/32 удалён.");
            }
            else
            {
                _log($"DeleteIpForwardEntry2 вернул код {err} для {serverIp}/32 — удаляю через route.exe...");
                RunProcessSyncSilent("route.exe", $"DELETE {serverIp} MASK 255.255.255.255");
            }
        }

        FlushDnsCache();
        recovery.VpnRoutesApplied = false;
        _log("VPN маршруты очищены, DNS-кэш сброшен.");
    }

    public static (long RxBytes, long TxBytes)? TryReadAdapterTraffic(string adapterName)
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.Name.Equals(adapterName, StringComparison.OrdinalIgnoreCase))
                {
                    var stats = ni.GetIPStatistics();
                    return (stats.BytesReceived, stats.BytesSent);
                }
            }
        }
        catch { }
        return null;
    }

    public static uint? FindAdapterIndexByName(string adapterName)
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.Name.Equals(adapterName, StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var props = ni.GetIPProperties().GetIPv4Properties();
                    if (props is not null) return (uint)props.Index;
                }
                catch { }
            }
        }
        return null;
    }

    public static string? FindAdapterNameByIndex(uint ifIndex)
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var props = ni.GetIPProperties().GetIPv4Properties();
                if (props is not null && (uint)props.Index == ifIndex) return ni.Name;
            }
            catch { }
        }
        return null;
    }

    public static List<string> ParseDnsServers(string? csv)
    {
        var result = new List<string>();
        if (!string.IsNullOrWhiteSpace(csv))
        {
            foreach (var part in csv.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
            {
                var p = part.Trim();
                if (IPAddress.TryParse(p, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                    result.Add(ip.ToString());
            }
        }
        if (result.Count == 0) { result.Add("1.1.1.1"); result.Add("8.8.8.8"); }
        return result;
    }

    public static void FlushDnsCache() { try { DnsFlushResolverCache(); } catch { } }

    private static uint AddIpv4Route(IPAddress dest, byte prefixLength, IPAddress nextHop, uint ifIndex, uint metric)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = ifIndex;
        if (ConvertInterfaceIndexToLuid(ifIndex, out var luid) == 0)
            row.InterfaceLuid = luid;
        row.DestinationPrefix = new IpAddressPrefix { Prefix = SockAddrInet.FromIpv4(dest), PrefixLength = prefixLength };
        row.NextHop = SockAddrInet.FromIpv4(nextHop);
        row.Metric = metric;
        row.Protocol = MibIpProtoNetMgmt;
        return CreateIpForwardEntry2(ref row);
    }

    private static uint DeleteIpv4Route(IPAddress dest, byte prefixLength, IPAddress nextHop, uint ifIndex)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = ifIndex;
        if (ConvertInterfaceIndexToLuid(ifIndex, out var luid) == 0)
            row.InterfaceLuid = luid;
        row.DestinationPrefix = new IpAddressPrefix { Prefix = SockAddrInet.FromIpv4(dest), PrefixLength = prefixLength };
        row.NextHop = SockAddrInet.FromIpv4(nextHop);
        return DeleteIpForwardEntry2(ref row);
    }

    private static uint AddIpv6Route(IPAddress dest, byte prefixLength, IPAddress nextHop, uint ifIndex, uint metric)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = ifIndex;
        if (ConvertInterfaceIndexToLuid(ifIndex, out var luid) == 0)
            row.InterfaceLuid = luid;
        row.DestinationPrefix = new IpAddressPrefix { Prefix = SockAddrInet.FromIpv6(dest), PrefixLength = prefixLength };
        row.NextHop = SockAddrInet.FromIpv6(nextHop);
        row.Metric = metric;
        row.Protocol = MibIpProtoNetMgmt;
        return CreateIpForwardEntry2(ref row);
    }

    private static uint DeleteIpv6Route(IPAddress dest, byte prefixLength, IPAddress nextHop, uint ifIndex)
    {
        InitializeIpForwardEntry(out var row);
        row.InterfaceIndex = ifIndex;
        if (ConvertInterfaceIndexToLuid(ifIndex, out var luid) == 0)
            row.InterfaceLuid = luid;
        row.DestinationPrefix = new IpAddressPrefix { Prefix = SockAddrInet.FromIpv6(dest), PrefixLength = prefixLength };
        row.NextHop = SockAddrInet.FromIpv6(nextHop);
        return DeleteIpForwardEntry2(ref row);
    }

    private async Task RunProcessLoggedAsync(string fileName, string arguments, CancellationToken ct, bool ignoreError)
    {
        _log($"[cmd] {fileName} {arguments}");
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var proc = System.Diagnostics.Process.Start(psi)
            ?? throw new InvalidOperationException($"Не удалось запустить {fileName}.");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        var stdout = (await stdoutTask.ConfigureAwait(false)).Trim();
        var stderr = (await stderrTask.ConfigureAwait(false)).Trim();

        if (!string.IsNullOrWhiteSpace(stdout)) _log($"[{fileName} out] {stdout}");
        if (!string.IsNullOrWhiteSpace(stderr)) _log($"[{fileName} err] {stderr}");

        if (proc.ExitCode != 0 && !ignoreError)
        {
            var detail = !string.IsNullOrWhiteSpace(stderr) ? stderr : stdout;
            throw new InvalidOperationException($"{fileName} {arguments} завершился с кодом {proc.ExitCode}: {detail}");
        }
    }

    private static void RunProcessSyncSilent(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = System.Diagnostics.Process.Start(psi);
            p?.WaitForExit(3000);
        }
        catch { }
    }

    public static int MibIpForwardRow2Size => Marshal.SizeOf<MibIpForwardRow2>();

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern void InitializeIpForwardEntry(out MibIpForwardRow2 row);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint CreateIpForwardEntry2(ref MibIpForwardRow2 row);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint DeleteIpForwardEntry2(ref MibIpForwardRow2 row);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetBestRoute2(
        nint interfaceLuid,
        uint interfaceIndex,
        nint sourceAddress,
        ref SockAddrInet destinationAddress,
        uint addressSortOptions,
        out MibIpForwardRow2 bestRoute,
        out SockAddrInet bestSourceAddress);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCache();

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    public struct SockAddrInet
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(2)] public ushort Port;
        [FieldOffset(4)] public uint Ipv4Addr;
        [FieldOffset(8)] public uint Ipv6Part0;
        [FieldOffset(12)] public uint Ipv6Part1;
        [FieldOffset(16)] public uint Ipv6Part2;
        [FieldOffset(20)] public uint Ipv6Part3;
        [FieldOffset(24)] public uint Ipv6ScopeId;

        public static SockAddrInet FromIpv4(IPAddress ip)
        {
            var bytes = ip.MapToIPv4().GetAddressBytes();
            return new SockAddrInet { Family = AfInet, Port = 0, Ipv4Addr = BitConverter.ToUInt32(bytes, 0) };
        }

        public static SockAddrInet FromIpv6(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            return new SockAddrInet
            {
                Family = AfInet6,
                Port = 0,
                Ipv6Part0 = BitConverter.ToUInt32(bytes, 0),
                Ipv6Part1 = BitConverter.ToUInt32(bytes, 4),
                Ipv6Part2 = BitConverter.ToUInt32(bytes, 8),
                Ipv6Part3 = BitConverter.ToUInt32(bytes, 12),
                Ipv6ScopeId = 0
            };
        }

        public readonly IPAddress ToIpv4() => new(BitConverter.GetBytes(Ipv4Addr));
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IpAddressPrefix
    {
        public SockAddrInet Prefix;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibIpForwardRow2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IpAddressPrefix DestinationPrefix;
        public SockAddrInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public int Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public int Origin;
    }
}
