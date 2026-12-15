using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace PingTunnel.Core.Proxy;

/// <summary>
/// Local DNS forwarder (UDP + TCP) that tunnels all DNS queries over SOCKS5 TCP (RFC 1035)
/// through the local pingtunnel backend. Eliminates Windows VPN DNS failures caused by
/// dropped or unsupported SOCKS5 UDP ASSOCIATE packets over ICMP.
/// </summary>
public sealed class DnsTcpForwarder : IAsyncDisposable
{
    private const int SioUdpConnReset = -1744830452; // 0x9800000C
    private const int MaxConcurrentQueries = 64;
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(5);

    private readonly int _backendSocksPort;
    private readonly IReadOnlyList<(string Host, int Port)> _upstreams;
    private readonly IPAddress? _preferredListenAddress;
    private readonly int _preferredListenPort;
    private readonly Action<string>? _log;
    private readonly SemaphoreSlim _concurrency = new(MaxConcurrentQueries, MaxConcurrentQueries);

    private UdpClient? _udp;
    private TcpListener? _tcp;
    private CancellationTokenSource? _cts;
    private Task? _udpLoop;
    private Task? _tcpLoop;

    private long _queriesForwarded;
    private long _queriesFailed;
    private int _loggedFirstSuccess;

    public DnsTcpForwarder(
        int backendSocksPort,
        IEnumerable<string> upstreamDnsServers,
        IPAddress? listenAddress = null,
        int listenPort = 53,
        Action<string>? log = null)
    {
        _backendSocksPort = backendSocksPort;
        _upstreams = ParseUpstreams(upstreamDnsServers);
        _preferredListenAddress = listenAddress;
        _preferredListenPort = listenPort;
        _log = log;
    }

    public IPAddress? ListenAddress { get; private set; }
    public int ListenPort { get; private set; }
    public long QueriesForwarded => Interlocked.Read(ref _queriesForwarded);
    public long QueriesFailed => Interlocked.Read(ref _queriesFailed);

    public bool TryStart(out string? error)
    {
        if (_udp is not null)
        {
            error = null;
            return true;
        }

        var candidates = _preferredListenAddress is not null
            ? new[] { _preferredListenAddress }
            : new[]
            {
                IPAddress.Parse("127.0.18.53"),
                IPAddress.Parse("127.0.18.54"),
                IPAddress.Loopback
            };

        Exception? lastEx = null;
        foreach (var addr in candidates)
        {
            UdpClient? udp = null;
            TcpListener? tcp = null;
            try
            {
                udp = new UdpClient(new IPEndPoint(addr, _preferredListenPort));
                DisableUdpConnReset(udp);
                var boundEp = (IPEndPoint)udp.Client.LocalEndPoint!;

                try
                {
                    tcp = new TcpListener(addr, boundEp.Port);
                    tcp.Start(32);
                }
                catch
                {
                    // TCP listener on port 53 is a bonus for >512B truncated responses; keep UDP alive even if TCP port is busy
                    try { tcp?.Stop(); } catch { }
                    tcp = null;
                }

                _udp = udp;
                _tcp = tcp;
                ListenAddress = boundEp.Address;
                ListenPort = boundEp.Port;
                _cts = new CancellationTokenSource();
                _udpLoop = UdpLoopAsync(_cts.Token);
                if (_tcp is not null)
                    _tcpLoop = TcpLoopAsync(_cts.Token);

                var upstreamsText = string.Join(", ", _upstreams.Select(u => u.Port == 53 ? u.Host : $"{u.Host}:{u.Port}"));
                _log?.Invoke($"TCP-DNS ретранслятор запущен на {ListenAddress}:{ListenPort} (UDP" +
                             (_tcp is not null ? "+TCP" : "") + $") -> SOCKS5 TCP -> {upstreamsText}");
                error = null;
                return true;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                try { tcp?.Stop(); } catch { }
                try { udp?.Dispose(); } catch { }
            }
        }

        error = lastEx?.Message ?? "Не удалось занять локальный порт DNS.";
        return false;
    }

    public async Task StopAsync()
    {
        if (_cts is null) return;
        try { _cts.Cancel(); } catch { }
        try { _udp?.Close(); } catch { }
        try { _tcp?.Stop(); } catch { }

        if (_udpLoop is not null)
        {
            try { await _udpLoop.ConfigureAwait(false); } catch { }
            _udpLoop = null;
        }
        if (_tcpLoop is not null)
        {
            try { await _tcpLoop.ConfigureAwait(false); } catch { }
            _tcpLoop = null;
        }

        _udp?.Dispose();
        _udp = null;
        _tcp = null;
        _cts.Dispose();
        _cts = null;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _concurrency.Dispose();
    }

    private async Task UdpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _udp is not null)
        {
            try
            {
                var result = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                if (result.Buffer.Length < 12) continue; // Minimum DNS header is 12 bytes
                _ = HandleUdpQueryAsync(result.Buffer, result.RemoteEndPoint, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) when (ct.IsCancellationRequested) { break; }
            catch (SocketException) { /* Transient ICMP reset; keep listening */ }
            catch (Exception ex) { _log?.Invoke($"[dns] UDP loop error: {ex.Message}"); }
        }
    }

    private async Task HandleUdpQueryAsync(byte[] query, IPEndPoint clientEp, CancellationToken ct)
    {
        if (!await _concurrency.WaitAsync(0, ct).ConfigureAwait(false))
            return;

        try
        {
            var response = await ForwardDnsOverSocks5TcpAsync(query, ct).ConfigureAwait(false);
            if (response is not null && _udp is not null && !ct.IsCancellationRequested)
            {
                await _udp.SendAsync(response, clientEp, ct).ConfigureAwait(false);
                Interlocked.Increment(ref _queriesForwarded);
                if (Interlocked.CompareExchange(ref _loggedFirstSuccess, 1, 0) == 0)
                    _log?.Invoke($"TCP-DNS работает: первый DNS-ответ ({response.Length} байт) успешно получен через туннель.");
            }
            else
            {
                Interlocked.Increment(ref _queriesFailed);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch
        {
            Interlocked.Increment(ref _queriesFailed);
        }
        finally
        {
            _concurrency.Release();
        }
    }

    private async Task<byte[]?> ForwardDnsOverSocks5TcpAsync(byte[] query, CancellationToken ct)
    {
        if (query.Length > ushort.MaxValue) return null;

        var framed = new byte[2 + query.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)query.Length);
        Buffer.BlockCopy(query, 0, framed, 2, query.Length);

        foreach (var (host, port) in _upstreams)
        {
            using var qCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            qCts.CancelAfter(QueryTimeout);
            using var tcp = new TcpClient { NoDelay = true };
            using var cancelReg = qCts.Token.Register(() =>
            {
                try { tcp.Dispose(); } catch { }
            });

            try
            {
                await tcp.ConnectAsync(IPAddress.Loopback, _backendSocksPort, qCts.Token).ConfigureAwait(false);
                await using var stream = tcp.GetStream();

                if (!await MixedProxyServer.PerformSocks5ConnectAsync(stream, host, port, qCts.Token).ConfigureAwait(false))
                    continue;

                await stream.WriteAsync(framed, qCts.Token).ConfigureAwait(false);

                var lenBuf = new byte[2];
                if (!await ReadExactAsync(stream, lenBuf, qCts.Token).ConfigureAwait(false))
                    continue;

                var respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (respLen < 12) continue;

                var respBuf = new byte[respLen];
                if (!await ReadExactAsync(stream, respBuf, qCts.Token).ConfigureAwait(false))
                    continue;

                return respBuf;
            }
            catch
            {
                if (ct.IsCancellationRequested) return null;
            }
        }

        return null;
    }

    private async Task TcpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _tcp is not null)
        {
            TcpClient? client = null;
            try
            {
                client = await _tcp.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;
                _ = HandleTcpClientAsync(client, ct);
            }
            catch (OperationCanceledException) { client?.Dispose(); break; }
            catch (ObjectDisposedException) { client?.Dispose(); break; }
            catch (SocketException) when (ct.IsCancellationRequested) { client?.Dispose(); break; }
            catch { client?.Dispose(); }
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        if (!await _concurrency.WaitAsync(0, ct).ConfigureAwait(false))
        {
            client.Dispose();
            return;
        }

        try
        {
            using (client)
            await using (var clientStream = client.GetStream())
            {
                using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                sessionCts.CancelAfter(TimeSpan.FromSeconds(8));

                foreach (var (host, port) in _upstreams)
                {
                    using var backend = new TcpClient { NoDelay = true };
                    using var reg = sessionCts.Token.Register(() => { try { backend.Dispose(); } catch { } });
                    try
                    {
                        await backend.ConnectAsync(IPAddress.Loopback, _backendSocksPort, sessionCts.Token).ConfigureAwait(false);
                        await using var backendStream = backend.GetStream();
                        if (!await MixedProxyServer.PerformSocks5ConnectAsync(backendStream, host, port, sessionCts.Token).ConfigureAwait(false))
                            continue;

                        var t1 = clientStream.CopyToAsync(backendStream, sessionCts.Token);
                        var t2 = backendStream.CopyToAsync(clientStream, sessionCts.Token);
                        await Task.WhenAny(t1, t2).ConfigureAwait(false);
                        Interlocked.Increment(ref _queriesForwarded);
                        return;
                    }
                    catch
                    {
                        if (ct.IsCancellationRequested) return;
                    }
                }
            }
        }
        catch { }
        finally
        {
            _concurrency.Release();
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n <= 0) return false;
            offset += n;
        }
        return true;
    }

    private static void DisableUdpConnReset(UdpClient udp)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                udp.Client.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0 }, null);
        }
        catch { }
    }

    private static List<(string Host, int Port)> ParseUpstreams(IEnumerable<string> servers)
    {
        var list = new List<(string Host, int Port)>();
        foreach (var raw in servers)
        {
            var trimmed = raw.Trim();
            if (string.IsNullOrWhiteSpace(trimmed)) continue;

            var host = trimmed;
            var port = 53;
            var colon = trimmed.LastIndexOf(':');
            if (colon > 0 && trimmed.IndexOf(':') == colon &&
                int.TryParse(trimmed[(colon + 1)..], out var parsedPort) &&
                parsedPort is >= 1 and <= 65535)
            {
                host = trimmed[..colon];
                port = parsedPort;
            }

            if (IPAddress.TryParse(host, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                list.Add((ip.ToString(), port));
        }

        if (list.Count == 0)
        {
            list.Add(("1.1.1.1", 53));
            list.Add(("8.8.8.8", 53));
        }

        return list;
    }
}
