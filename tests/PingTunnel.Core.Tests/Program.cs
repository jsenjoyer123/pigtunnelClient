using System.Net;
using System.Net.Sockets;
using System.Text;
using PingTunnel.Core.Engine;
using PingTunnel.Core.Models;
using PingTunnel.Core.Network;
using PingTunnel.Core.Parsing;
using PingTunnel.Core.Process;
using PingTunnel.Core.Proxy;
using PingTunnel.Core.Storage;

var passed = 0;
var failed = 0;

async Task RunTest(string name, Func<Task> body)
{
    try
    {
        await body();
        Console.WriteLine($"[PASS] {name}");
        passed++;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[FAIL] {name}: {ex.Message}");
        failed++;
    }
}

void AssertEqual<T>(T expected, T actual, string? msg = null)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new Exception($"{msg ?? "Assertion failed"}: expected '{expected}', got '{actual}'");
}

void AssertTrue(bool cond, string msg)
{
    if (!cond) throw new Exception(msg);
}

// 1. URI with space after '?'
await RunTest("Parse URI with space after '?'", () =>
{
    var p = PingTunnelUriParser.Parse("pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456");
    AssertEqual("203.0.113.10", p.ServerHost, "ServerHost");
    AssertEqual(1080, p.LocalPort, "LocalPort");
    AssertEqual(TunnelMode.Vpn, p.Mode, "Mode");
    AssertEqual(ProtocolVersion.V2, p.ProtocolVersion, "ProtocolVersion");
    AssertEqual(123456, p.Key, "Key");
    AssertEqual<string?>(null, p.EncryptMode, "EncryptMode");
    return Task.CompletedTask;
});

// 2. Encrypted v2 URI + fragment + round-trip
await RunTest("Parse encrypted v2 URI and ToUri round-trip", () =>
{
    var p = PingTunnelUriParser.Parse("pingtunnel://vpn.example.com?encrypt=aes256&encrypt_key=my-secret-key&mode=proxy&lport=2080&dns=9.9.9.9#My%20Node");
    AssertEqual("vpn.example.com", p.ServerHost);
    AssertEqual("My Node", p.Name);
    AssertEqual(2080, p.LocalPort);
    AssertEqual(TunnelMode.Proxy, p.Mode);
    AssertEqual("aes256", p.EncryptMode);
    AssertEqual("my-secret-key", p.EncryptKey);
    AssertEqual("9.9.9.9", p.DnsServers);

    var serialized = PingTunnelUriParser.ToUri(p);
    var reparsed = PingTunnelUriParser.Parse(serialized);
    AssertEqual(p.ServerHost, reparsed.ServerHost);
    AssertEqual(p.LocalPort, reparsed.LocalPort);
    AssertEqual(p.EncryptMode, reparsed.EncryptMode);
    AssertEqual(p.EncryptKey, reparsed.EncryptKey);
    AssertEqual(p.Name, reparsed.Name);
    return Task.CompletedTask;
});

// 3. v3 password URI
await RunTest("Parse v3 password URI", () =>
{
    var p = PingTunnelUriParser.Parse("pingtunnel://1.2.3.4?password=SuperSecretPass123&encrypt=chacha20&mode=system_proxy&lport=1081");
    AssertEqual(ProtocolVersion.V3, p.ProtocolVersion);
    AssertEqual(TunnelMode.SystemProxy, p.Mode);
    AssertEqual("SuperSecretPass123", p.EncryptKey);
    AssertEqual("chacha20", p.EncryptMode);
    return Task.CompletedTask;
});

// 4. Reject invalid URIs cleanly
await RunTest("Reject invalid URI schemes and missing keys", () =>
{
    AssertTrue(!PingTunnelUriParser.TryParse("http://1.2.3.4", out _, out _), "Should reject http://");
    AssertTrue(!PingTunnelUriParser.TryParse("pingtunnel://1.2.3.4?mode=vpn", out _, out _), "Should reject missing key");
    AssertTrue(!PingTunnelUriParser.TryParse("pingtunnel://1.2.3.4?key=notanumber", out _, out _), "Should reject non-numeric v2 key");
    return Task.CompletedTask;
});

// 5. CLI arg builder v2 & v3 & tun2socks
await RunTest("PingtunnelArgBuilder v2, v3, and tun2socks args", () =>
{
    var p2 = PingTunnelUriParser.Parse("pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456");
    p2.IcmpListenAddress = "192.0.2.50";
    p2.IcmpInterfaceIndex = 23;
    var args2 = PingtunnelArgBuilder.BuildPingtunnelArgs(p2, 1081);
    var joined2 = string.Join(' ', args2);
    AssertTrue(joined2.Contains("-type client"), "v2 missing -type client");
    AssertTrue(joined2.Contains("-l 127.0.0.1:1081"), "v2 missing -l");
    AssertTrue(joined2.Contains("-s 203.0.113.10"), "v2 missing -s");
    AssertTrue(joined2.Contains("-sock5 1"), "v2 missing -sock5 1");
    AssertTrue(joined2.Contains("-key 123456"), "v2 missing -key");
    AssertTrue(joined2.Contains("-icmp_l 192.0.2.50"), "v2 missing -icmp_l");
    AssertTrue(joined2.Contains("-icmp_if 23"), "v2 missing -icmp_if");
    AssertTrue(joined2.Contains("-nolog 1"), "v2 missing -nolog 1");

    var p3 = PingTunnelUriParser.Parse("pingtunnel://1.2.3.4?password=StrongPass99&encrypt=aes256");
    var args3 = PingtunnelArgBuilder.BuildPingtunnelArgs(p3, 1081);
    var joined3 = string.Join(' ', args3);
    AssertTrue(joined3.Contains("-socks5"), "v3 missing -socks5");
    AssertTrue(joined3.Contains("-password StrongPass99"), "v3 missing -password");
    AssertTrue(joined3.Contains("-encrypt aes256"), "v3 missing -encrypt");

    var t2s = string.Join(' ', PingtunnelArgBuilder.BuildTun2SocksArgs("PingTunnelVPN", 1081, 1380));
    AssertTrue(t2s.Contains("-device tun://PingTunnelVPN"), "tun2socks device");
    AssertTrue(t2s.Contains("-proxy socks5://127.0.0.1:1081"), "tun2socks proxy");
    AssertTrue(t2s.Contains("-mtu 1380"), "tun2socks mtu");
    return Task.CompletedTask;
});

// 6. ProfileStore atomic persistence & recovery state
await RunTest("ProfileStore atomic save/load and recovery state", () =>
{
    var tmpDir = Path.Combine(Path.GetTempPath(), "pt_test_" + Guid.NewGuid().ToString("N"));
    try
    {
        var store = new ProfileStore(tmpDir);
        var p = PingTunnelUriParser.Parse("pingtunnel://203.0.113.10?lport=1080&mode=vpn&key=123456");
        store.SaveProfiles([p]);
        var loaded = store.LoadProfiles();
        AssertEqual(1, loaded.Count);
        AssertEqual("203.0.113.10", loaded[0].ServerHost);
        AssertEqual(123456, loaded[0].Key);

        store.SaveRecoveryState(new RecoveryState { VpnRoutesApplied = true, ServerIp = "203.0.113.10", PhysicalInterfaceIndex = 26 });
        var rec = store.LoadRecoveryState();
        AssertTrue(rec is not null && rec.VpnRoutesApplied && rec.ServerIp == "203.0.113.10", "Recovery state load");
        store.ClearRecoveryState();
        AssertTrue(store.LoadRecoveryState() is null, "Recovery state clear");
    }
    finally
    {
        if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
    }
    return Task.CompletedTask;
});

// 7. Win32 IP Helper struct layout & live GetBestPhysicalRoute (including Cyrillic adapter names!)
await RunTest("WindowsRoutingManager MIB_IPFORWARD_ROW2 layout (104 bytes) & live GetBestRoute2", () =>
{
    AssertEqual(104, WindowsRoutingManager.MibIpForwardRow2Size, "MIB_IPFORWARD_ROW2 x64 struct size");
    var mgr = new WindowsRoutingManager(_ => { });
    var route = mgr.GetBestPhysicalRoute(IPAddress.Parse("1.1.1.1"));
    AssertTrue(route.InterfaceIndex > 0, $"Expected InterfaceIndex > 0, got {route.InterfaceIndex}");
    AssertTrue(!string.IsNullOrWhiteSpace(route.InterfaceName), "InterfaceName empty");
    Console.WriteLine($"       -> Live route to 1.1.1.1: IF#{route.InterfaceIndex} ({route.InterfaceName}), GW={route.Gateway}, Local={route.LocalAddress}");
    return Task.CompletedTask;
});

// 8. JobObject creation & disposal
await RunTest("Windows JobObject creation and disposal", () =>
{
    using var job = new JobObject();
    return Task.CompletedTask;
});

// 9. MixedProxyServer end-to-end HTTP CONNECT + SOCKS5 passthrough test
await RunTest("MixedProxyServer HTTP CONNECT & SOCKS5 passthrough over mock SOCKS5 backend", async () =>
{
    // Spin up a local echo target + mock SOCKS5 server
    var echoListener = new TcpListener(IPAddress.Loopback, 0);
    echoListener.Start();
    var echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;

    var mockSocks = new TcpListener(IPAddress.Loopback, 0);
    mockSocks.Start();
    var mockSocksPort = ((IPEndPoint)mockSocks.LocalEndpoint).Port;

    // Pick free port for MixedProxyServer
    var probeListener = new TcpListener(IPAddress.Loopback, 0);
    probeListener.Start();
    var mixedPort = ((IPEndPoint)probeListener.LocalEndpoint).Port;
    probeListener.Stop();

    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

    // Echo server
    _ = Task.Run(async () =>
    {
        while (!cts.IsCancellationRequested)
        {
            var c = await echoListener.AcceptTcpClientAsync(cts.Token);
            _ = Task.Run(async () =>
            {
                using var _c = c;
                await using var s = c.GetStream();
                var buf = new byte[1024];
                var n = await s.ReadAsync(buf, cts.Token);
                if (n > 0) await s.WriteAsync(buf.AsMemory(0, n), cts.Token);
            }, cts.Token);
        }
    });

    // Mock SOCKS5 backend connecting to echoPort
    _ = Task.Run(async () =>
    {
        while (!cts.IsCancellationRequested)
        {
            var c = await mockSocks.AcceptTcpClientAsync(cts.Token);
            _ = Task.Run(async () =>
            {
                using var _c = c;
                await using var s = c.GetStream();
                var greet = new byte[3];
                await s.ReadExactlyAsync(greet, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

                var head = new byte[4];
                await s.ReadExactlyAsync(head, cts.Token);
                int addrLen = head[3] switch { 1 => 4, 3 => s.ReadByte(), 4 => 16, _ => 0 };
                var rest = new byte[addrLen + 2];
                await s.ReadExactlyAsync(rest, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

                using var target = new TcpClient();
                await target.ConnectAsync(IPAddress.Loopback, echoPort, cts.Token);
                await using var ts = target.GetStream();
                var t1 = s.CopyToAsync(ts, cts.Token);
                var t2 = ts.CopyToAsync(s, cts.Token);
                await Task.WhenAny(t1, t2);
            }, cts.Token);
        }
    });

    await using var mixed = new MixedProxyServer(mixedPort, mockSocksPort);
    mixed.Start();

    // Test A: HTTP CONNECT through MixedProxyServer
    using (var httpClient = new TcpClient())
    {
        await httpClient.ConnectAsync(IPAddress.Loopback, mixedPort, cts.Token);
        await using var stream = httpClient.GetStream();
        var req = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{echoPort} HTTP/1.1\r\nHost: 127.0.0.1:{echoPort}\r\n\r\n");
        await stream.WriteAsync(req, cts.Token);

        var respBuf = new byte[256];
        var rn = await stream.ReadAsync(respBuf, cts.Token);
        var respStr = Encoding.ASCII.GetString(respBuf, 0, rn);
        AssertTrue(respStr.StartsWith("HTTP/1.1 200"), $"Expected 200 Connection Established, got: {respStr}");

        var payload = Encoding.UTF8.GetBytes("PINGTUNNEL_OK");
        await stream.WriteAsync(payload, cts.Token);
        var echoBuf = new byte[64];
        var en = await stream.ReadAsync(echoBuf, cts.Token);
        AssertEqual("PINGTUNNEL_OK", Encoding.UTF8.GetString(echoBuf, 0, en), "HTTP CONNECT echo");
    }

    // Test B: Raw SOCKS5 through MixedProxyServer
    using (var socksClient = new TcpClient())
    {
        await socksClient.ConnectAsync(IPAddress.Loopback, mixedPort, cts.Token);
        await using var stream = socksClient.GetStream();
        var ok = await MixedProxyServer.PerformSocks5ConnectAsync(stream, "127.0.0.1", echoPort, cts.Token);
        AssertTrue(ok, "SOCKS5 passthrough handshake failed");

        var payload = Encoding.UTF8.GetBytes("SOCKS5_OK");
        await stream.WriteAsync(payload, cts.Token);
        var echoBuf = new byte[64];
        var en = await stream.ReadAsync(echoBuf, cts.Token);
        AssertEqual("SOCKS5_OK", Encoding.UTF8.GetString(echoBuf, 0, en), "SOCKS5 passthrough echo");
    }

    AssertTrue(mixed.TotalRxBytes > 0 && mixed.TotalTxBytes > 0, "Traffic counters should be > 0");

    echoListener.Stop();
    mockSocks.Stop();
});

// 10. TunnelProbe returns immediately without waiting for TCP EOF (keep-alive HTTP response)
await RunTest("TunnelProbe parses JSON response immediately without waiting for EOF", async () =>
{
    var mockSocks = new TcpListener(IPAddress.Loopback, 0);
    mockSocks.Start();
    var port = ((IPEndPoint)mockSocks.LocalEndpoint).Port;
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

    _ = Task.Run(async () =>
    {
        while (!cts.IsCancellationRequested)
        {
            var c = await mockSocks.AcceptTcpClientAsync(cts.Token);
            _ = Task.Run(async () =>
            {
                using var _c = c;
                await using var s = c.GetStream();
                var greet = new byte[3];
                await s.ReadExactlyAsync(greet, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);
                var head = new byte[4];
                await s.ReadExactlyAsync(head, cts.Token);
                int addrLen = head[3] switch { 1 => 4, 3 => s.ReadByte(), 4 => 16, _ => 0 };
                var rest = new byte[addrLen + 2];
                await s.ReadExactlyAsync(rest, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

                var reqBuf = new byte[512];
                _ = await s.ReadAsync(reqBuf, cts.Token);
                var body = "{\"status\":\"success\",\"country\":\"Germany\",\"isp\":\"TestISP\",\"query\":\"203.0.113.10\"}";
                var resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n{body}";
                await s.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                // Intentionally keep socket open (simulate pingtunnel not sending FIN)
                await Task.Delay(10000, cts.Token);
            }, cts.Token);
        }
    });

    var sw = System.Diagnostics.Stopwatch.StartNew();
    var res = await TunnelProbe.ProbeViaSocks5Async(port, CancellationToken.None, hasServerPong: true, serverHost: "203.0.113.10", timeoutSeconds: 4);
    sw.Stop();
    mockSocks.Stop();

    AssertTrue(res.Success, $"Expected success, got: {res.Message}");
    AssertEqual("203.0.113.10", res.ExternalIp);
    AssertEqual("Germany", res.Country);
    AssertTrue(sw.ElapsedMilliseconds < 2000, $"Expected fast return without EOF hang, took {sw.ElapsedMilliseconds}ms");
});

// 11. TunnelProbe strictly enforces hard timeout on blackhole socket (never hangs)
await RunTest("TunnelProbe hard timeout aborts blackhole socket cleanly", async () =>
{
    var blackhole = new TcpListener(IPAddress.Loopback, 0);
    blackhole.Start();
    var port = ((IPEndPoint)blackhole.LocalEndpoint).Port;
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

    _ = Task.Run(async () =>
    {
        while (!cts.IsCancellationRequested)
        {
            var c = await blackhole.AcceptTcpClientAsync(cts.Token);
            _ = Task.Delay(10000, cts.Token).ContinueWith(_ => c.Dispose());
        }
    });

    var sw = System.Diagnostics.Stopwatch.StartNew();
    var res = await TunnelProbe.ProbeViaSocks5Async(port, CancellationToken.None, hasServerPong: false, serverHost: "203.0.113.10", timeoutSeconds: 2);
    sw.Stop();
    blackhole.Stop();

    AssertTrue(!res.Success, "Blackhole probe should fail");
    AssertTrue(res.Message.Contains("0 pong"), $"Expected clear 0 pong diagnosis, got: {res.Message}");
    AssertTrue(sw.ElapsedMilliseconds < 3500, $"Hard timeout took too long: {sw.ElapsedMilliseconds}ms");
});

// 12. Direct physical-source ICMP diagnostics (IcmpSendEcho2Ex bypassing virtual TUN)
await RunTest("IcmpDiagnostics direct physical source ping to 1.1.1.1", async () =>
{
    var mgr = new WindowsRoutingManager(_ => { });
    var route = mgr.GetBestPhysicalRoute(IPAddress.Parse("1.1.1.1"));
    AssertTrue(route.LocalAddress is not null, "Physical route LocalAddress null");
    var res = await IcmpDiagnostics.PingFromSourceAsync(route.LocalAddress!, IPAddress.Parse("1.1.1.1"), timeoutMs: 2500);
    Console.WriteLine($"       -> IcmpDiagnostics {route.LocalAddress} -> 1.1.1.1: reachable={res.Reachable}, detail={res.Detail}");
    AssertTrue(res.Reachable, $"Expected 1.1.1.1 reachable from physical NIC {route.LocalAddress}, got: {res.Detail}");
});

// 13. DnsTcpForwarder tunnels UDP + TCP DNS queries over SOCKS5 TCP (RFC 1035 framing)
await RunTest("DnsTcpForwarder UDP and TCP DNS over mock SOCKS5 TCP backend", async () =>
{
    var mockSocks = new TcpListener(IPAddress.Loopback, 0);
    mockSocks.Start();
    var socksPort = ((IPEndPoint)mockSocks.LocalEndpoint).Port;
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

    // Mock SOCKS5 server that speaks RFC 1035 TCP DNS (2-byte length prefix + echoed txid with QR=1)
    _ = Task.Run(async () =>
    {
        while (!cts.IsCancellationRequested)
        {
            var c = await mockSocks.AcceptTcpClientAsync(cts.Token);
            _ = Task.Run(async () =>
            {
                using var _c = c;
                await using var s = c.GetStream();
                var greet = new byte[3];
                await s.ReadExactlyAsync(greet, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);
                var head = new byte[4];
                await s.ReadExactlyAsync(head, cts.Token);
                int addrLen = head[3] switch { 1 => 4, 3 => s.ReadByte(), 4 => 16, _ => 0 };
                var rest = new byte[addrLen + 2];
                await s.ReadExactlyAsync(rest, cts.Token);
                await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, cts.Token);

                var lenBuf = new byte[2];
                await s.ReadExactlyAsync(lenBuf, cts.Token);
                var qLen = (lenBuf[0] << 8) | lenBuf[1];
                var qBuf = new byte[qLen];
                await s.ReadExactlyAsync(qBuf, cts.Token);

                // Build minimal 16-byte DNS reply preserving Transaction ID & setting QR=1 (0x81 0x80)
                var reply = new byte[16];
                reply[0] = qBuf[0];
                reply[1] = qBuf[1];
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[12] = 203; reply[13] = 0; reply[14] = 113; reply[15] = 42;

                var framed = new byte[2 + reply.Length];
                framed[0] = 0;
                framed[1] = (byte)reply.Length;
                Buffer.BlockCopy(reply, 0, framed, 2, reply.Length);
                await s.WriteAsync(framed, cts.Token);
            }, cts.Token);
        }
    });

    await using var fwd = new DnsTcpForwarder(socksPort, ["1.1.1.1"], IPAddress.Loopback, listenPort: 0);
    AssertTrue(fwd.TryStart(out var err), $"DnsTcpForwarder failed to start: {err}");
    AssertTrue(fwd.ListenPort > 0, "Expected non-zero bound DNS port");

    // 13a. UDP DNS query -> RFC 1035 TCP over SOCKS5 -> UDP DNS response
    using (var udp = new UdpClient())
    {
        var query = new byte[16];
        query[0] = 0xAB; query[1] = 0xCD; query[2] = 0x01; query[3] = 0x00; query[5] = 0x01;
        await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, fwd.ListenPort), cts.Token);
        var recv = await udp.ReceiveAsync(cts.Token);
        AssertEqual(16, recv.Buffer.Length, "UDP DNS reply length");
        AssertEqual((byte)0xAB, recv.Buffer[0], "UDP DNS txid[0]");
        AssertEqual((byte)0xCD, recv.Buffer[1], "UDP DNS txid[1]");
        AssertEqual((byte)0x81, recv.Buffer[2], "UDP DNS QR flag");
        AssertEqual((byte)42, recv.Buffer[15], "UDP DNS payload marker");
    }

    // 13b. TCP DNS query -> SOCKS5 TCP passthrough
    using (var tcp = new TcpClient())
    {
        await tcp.ConnectAsync(IPAddress.Loopback, fwd.ListenPort, cts.Token);
        await using var stream = tcp.GetStream();
        var framedQ = new byte[18];
        framedQ[1] = 16; framedQ[2] = 0x12; framedQ[3] = 0x34;
        await stream.WriteAsync(framedQ, cts.Token);
        var respLen = new byte[2];
        await stream.ReadExactlyAsync(respLen, cts.Token);
        AssertEqual(16, (respLen[0] << 8) | respLen[1], "TCP DNS reply length");
        var respBody = new byte[16];
        await stream.ReadExactlyAsync(respBody, cts.Token);
        AssertEqual((byte)0x12, respBody[0], "TCP DNS txid[0]");
        AssertEqual((byte)0x34, respBody[1], "TCP DNS txid[1]");
    }

    AssertTrue(fwd.QueriesForwarded >= 2, $"Expected >=2 forwarded DNS queries, got {fwd.QueriesForwarded}");
    mockSocks.Stop();
});

Console.WriteLine($"\nSummary: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
