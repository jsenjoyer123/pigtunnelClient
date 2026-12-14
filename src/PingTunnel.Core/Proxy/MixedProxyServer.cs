using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PingTunnel.Core.Proxy;

public sealed class MixedProxyServer : IAsyncDisposable
{
    private readonly int _listenPort;
    private readonly int _backendSocksPort;
    private readonly Action<string>? _log;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    private long _totalRxBytes;
    private long _totalTxBytes;
    private int _activeConnections;

    public MixedProxyServer(int listenPort, int backendSocksPort, Action<string>? log = null)
    {
        _listenPort = listenPort;
        _backendSocksPort = backendSocksPort;
        _log = log;
    }

    public long TotalRxBytes => Interlocked.Read(ref _totalRxBytes);
    public long TotalTxBytes => Interlocked.Read(ref _totalTxBytes);
    public int ActiveConnections => Volatile.Read(ref _activeConnections);
    public int ListenPort => _listenPort;

    public void Start()
    {
        if (_listener is not null) return;

        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, _listenPort);
        _listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        try
        {
            _listener.Start(128);
        }
        catch (SocketException ex)
        {
            _cts.Dispose();
            _cts = null;
            _listener = null;
            throw new InvalidOperationException(
                $"Не удалось открыть локальный порт 127.0.0.1:{_listenPort} — возможно, порт уже занят другой программой ({ex.Message}).",
                ex);
        }
        _acceptLoop = AcceptLoopAsync(_cts.Token);
        _log?.Invoke($"Смешанный прокси (SOCKS5 + HTTP) запущен на 127.0.0.1:{_listenPort}");
    }

    public async Task StopAsync()
    {
        if (_cts is null) return;
        try { _cts.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
        _cts = null;
        _listener = null;
        _acceptLoop = null;
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            TcpClient? client = null;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;
                _ = HandleClientAsync(client, ct);
            }
            catch (OperationCanceledException) { client?.Dispose(); break; }
            catch (ObjectDisposedException) { client?.Dispose(); break; }
            catch (SocketException) when (ct.IsCancellationRequested) { client?.Dispose(); break; }
            catch (Exception ex) { client?.Dispose(); _log?.Invoke($"[proxy] Accept error: {ex.Message}"); }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        try
        {
            using (client)
            await using (var clientStream = client.GetStream())
            {
                var firstByte = new byte[1];
                var read = await clientStream.ReadAsync(firstByte, ct).ConfigureAwait(false);
                if (read == 0) return;

                if (firstByte[0] == 0x05)
                    await HandleSocks5PassthroughAsync(clientStream, firstByte[0], ct).ConfigureAwait(false);
                else
                    await HandleHttpProxyAsync(clientStream, firstByte[0], ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (SocketException) { }
        catch (Exception ex) { _log?.Invoke($"[proxy] Session error: {ex.Message}"); }
        finally { Interlocked.Decrement(ref _activeConnections); }
    }

    private async Task HandleSocks5PassthroughAsync(NetworkStream clientStream, byte firstByte, CancellationToken ct)
    {
        using var backend = new TcpClient { NoDelay = true };
        await backend.ConnectAsync(IPAddress.Loopback, _backendSocksPort, ct).ConfigureAwait(false);
        await using var backendStream = backend.GetStream();

        await backendStream.WriteAsync(new[] { firstByte }, ct).ConfigureAwait(false);
        Interlocked.Increment(ref _totalTxBytes);
        await RelayBidirectionalAsync(clientStream, backendStream, ct).ConfigureAwait(false);
    }

    private async Task HandleHttpProxyAsync(NetworkStream clientStream, byte firstByte, CancellationToken ct)
    {
        var headerBytes = await ReadHttpHeaderAsync(clientStream, firstByte, ct).ConfigureAwait(false);
        if (headerBytes.Length == 0) return;

        var headerText = Encoding.ASCII.GetString(headerBytes);
        var lineEnd = headerText.IndexOf("\r\n", StringComparison.Ordinal);
        if (lineEnd <= 0) { await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false); return; }

        var parts = headerText[..lineEnd].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) { await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false); return; }

        var method = parts[0];
        var target = parts[1];
        var version = parts[2];

        string targetHost;
        int targetPort;
        byte[]? rewrittenRequest = null;

        if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryParseHostPort(target, 443, out targetHost, out targetPort))
            {
                await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false);
                return;
            }
        }
        else
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri))
            {
                await SendHttpErrorAsync(clientStream, "400 Bad Request", ct).ConfigureAwait(false);
                return;
            }

            targetHost = uri.Host;
            targetPort = uri.Port > 0 ? uri.Port : (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ? 443 : 80);

            var sb = new StringBuilder();
            sb.Append(method).Append(' ').Append(uri.PathAndQuery).Append(' ').Append(version).Append("\r\n");

            var remainingHeaders = headerText[(lineEnd + 2)..];
            var hasHost = false;
            foreach (var h in remainingHeaders.Split("\r\n", StringSplitOptions.None))
            {
                if (string.IsNullOrEmpty(h)) continue;
                if (h.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                    h.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (h.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)) hasHost = true;
                sb.Append(h).Append("\r\n");
            }
            if (!hasHost)
                sb.Append("Host: ").Append(uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}").Append("\r\n");
            sb.Append("\r\n");
            rewrittenRequest = Encoding.ASCII.GetBytes(sb.ToString());
        }

        using var backend = new TcpClient { NoDelay = true };
        try { await backend.ConnectAsync(IPAddress.Loopback, _backendSocksPort, ct).ConfigureAwait(false); }
        catch { await SendHttpErrorAsync(clientStream, "502 Bad Gateway", ct).ConfigureAwait(false); return; }

        await using var backendStream = backend.GetStream();
        if (!await PerformSocks5ConnectAsync(backendStream, targetHost, targetPort, ct).ConfigureAwait(false))
        {
            await SendHttpErrorAsync(clientStream, "502 Bad Gateway", ct).ConfigureAwait(false);
            return;
        }

        if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct).ConfigureAwait(false);
        }
        else if (rewrittenRequest is not null)
        {
            await backendStream.WriteAsync(rewrittenRequest, ct).ConfigureAwait(false);
            Interlocked.Add(ref _totalTxBytes, rewrittenRequest.Length);
        }

        await RelayBidirectionalAsync(clientStream, backendStream, ct).ConfigureAwait(false);
    }

    public static async Task<bool> PerformSocks5ConnectAsync(Stream stream, string host, int port, CancellationToken ct)
    {
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct).ConfigureAwait(false);

        var methodReply = new byte[2];
        if (!await ReadExactAsync(stream, methodReply, ct).ConfigureAwait(false)) return false;
        if (methodReply[0] != 0x05 || methodReply[1] != 0x00) return false;

        var req = new List<byte>(64) { 0x05, 0x01, 0x00 };
        if (IPAddress.TryParse(host, out var ip))
        {
            var addrBytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork) { req.Add(0x01); req.AddRange(addrBytes); }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6) { req.Add(0x04); req.AddRange(addrBytes); }
            else return false;
        }
        else
        {
            var hostBytes = Encoding.ASCII.GetBytes(host);
            if (hostBytes.Length is 0 or > 255) return false;
            req.Add(0x03);
            req.Add((byte)hostBytes.Length);
            req.AddRange(hostBytes);
        }

        req.Add((byte)((port >> 8) & 0xFF));
        req.Add((byte)(port & 0xFF));
        await stream.WriteAsync(req.ToArray(), ct).ConfigureAwait(false);

        var respHead = new byte[4];
        if (!await ReadExactAsync(stream, respHead, ct).ConfigureAwait(false)) return false;
        if (respHead[0] != 0x05 || respHead[1] != 0x00) return false;

        int tailLen = respHead[3] switch
        {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => await ReadSingleByteAsync(stream, ct).ConfigureAwait(false) + 2,
            _ => -1
        };
        if (tailLen < 2) return false;

        var tail = new byte[tailLen];
        return await ReadExactAsync(stream, tail, ct).ConfigureAwait(false);
    }

    private async Task RelayBidirectionalAsync(NetworkStream client, NetworkStream backend, CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var c2b = CopyWithCountAsync(client, backend, isTx: true, linkedCts);
        var b2c = CopyWithCountAsync(backend, client, isTx: false, linkedCts);
        await Task.WhenAny(c2b, b2c).ConfigureAwait(false);
        try { linkedCts.Cancel(); } catch { }
        try { await Task.WhenAll(c2b, b2c).ConfigureAwait(false); } catch { }
    }

    private async Task CopyWithCountAsync(Stream src, Stream dst, bool isTx, CancellationTokenSource cts)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(16384);
        try
        {
            while (!cts.IsCancellationRequested)
            {
                var n = await src.ReadAsync(buffer.AsMemory(0, buffer.Length), cts.Token).ConfigureAwait(false);
                if (n <= 0) break;
                await dst.WriteAsync(buffer.AsMemory(0, n), cts.Token).ConfigureAwait(false);
                if (isTx) Interlocked.Add(ref _totalTxBytes, n);
                else Interlocked.Add(ref _totalRxBytes, n);
            }
        }
        catch { }
        finally { ArrayPool<byte>.Shared.Return(buffer); }
    }

    private static async Task<byte[]> ReadHttpHeaderAsync(Stream stream, byte firstByte, CancellationToken ct)
    {
        const int maxHeader = 65536;
        using var ms = new MemoryStream(1024);
        ms.WriteByte(firstByte);
        var buf = new byte[1];
        int matchState = firstByte == '\r' ? 1 : 0;

        while (ms.Length < maxHeader)
        {
            var n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n == 0) break;
            var b = buf[0];
            ms.WriteByte(b);
            matchState = matchState switch
            {
                0 => b == '\r' ? 1 : 0,
                1 => b == '\n' ? 2 : (b == '\r' ? 1 : 0),
                2 => b == '\r' ? 3 : 0,
                3 => b == '\n' ? 4 : (b == '\r' ? 1 : 0),
                _ => 0
            };
            if (matchState == 4) return ms.ToArray();
        }
        return Array.Empty<byte>();
    }

    private static bool TryParseHostPort(string target, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(target)) return false;

        if (target.StartsWith('['))
        {
            var end = target.IndexOf(']');
            if (end < 0) return false;
            host = target[1..end];
            var rest = target[(end + 1)..];
            if (rest.StartsWith(':')) return int.TryParse(rest[1..], out port) && port is >= 1 and <= 65535;
            return true;
        }

        var colon = target.LastIndexOf(':');
        if (colon > 0)
        {
            host = target[..colon];
            return int.TryParse(target[(colon + 1)..], out port) && port is >= 1 and <= 65535;
        }

        host = target;
        return host.Length > 0;
    }

    private static async Task SendHttpErrorAsync(Stream stream, string status, CancellationToken ct)
    {
        var resp = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        try { await stream.WriteAsync(resp, ct).ConfigureAwait(false); } catch { }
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

    private static async Task<int> ReadSingleByteAsync(Stream stream, CancellationToken ct)
    {
        var b = new byte[1];
        return await ReadExactAsync(stream, b, ct).ConfigureAwait(false) ? b[0] : -1;
    }
}
