using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using PingTunnel.Core.Models;
using PingTunnel.Core.Proxy;

namespace PingTunnel.Core.Network;

public static class TunnelProbe
{
    private static readonly (string Host, int Port, string Path, bool IsJsonIpApi)[] Endpoints =
    [
        ("ip-api.com", 80, "/json/?fields=status,country,isp,query", true),
        ("api.ipify.org", 80, "/?format=text", false),
        ("ifconfig.me", 80, "/ip", false)
    ];

    /// <summary>
    /// Races all IP-check endpoints in parallel through the local SOCKS5 listener with a hard timeout
    /// and immediate socket disposal on cancellation so the UI can never hang waiting for EOF.
    /// </summary>
    public static async Task<TunnelProbeResult> ProbeViaSocks5Async(
        int socksPort,
        CancellationToken ct,
        bool? hasServerPong = null,
        string? serverHost = null,
        int timeoutSeconds = 5)
    {
        var sw = Stopwatch.StartNew();
        using var hardCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        hardCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        var winnerCts = CancellationTokenSource.CreateLinkedTokenSource(hardCts.Token);
        var tasks = Endpoints
            .Select(ep => ProbeSingleEndpointAsync(socksPort, ep.Host, ep.Port, ep.Path, ep.IsJsonIpApi, sw, winnerCts.Token))
            .ToList();

        string? lastError = null;
        try
        {
            while (tasks.Count > 0)
            {
                var finished = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(finished);

                var res = await finished.ConfigureAwait(false);
                if (res.Success)
                {
                    winnerCts.Cancel();
                    return res;
                }
                if (!string.IsNullOrWhiteSpace(res.Message))
                    lastError = res.Message;
            }
        }
        finally
        {
            winnerCts.Cancel();
            winnerCts.Dispose();
        }

        sw.Stop();
        if (ct.IsCancellationRequested)
        {
            return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, "Проверка отменена.");
        }

        if (hasServerPong == false)
        {
            var hostInfo = string.IsNullOrWhiteSpace(serverHost) ? "сервер" : serverHost;
            return new TunnelProbeResult(
                false, null, null, null, sw.ElapsedMilliseconds,
                $"Нет ответа ICMP (0 pong) от {hostInfo}. Проверьте: отключён ли другой VPN (Karing/WireGuard), запущен ли сервер и верен ли key.");
        }

        return new TunnelProbeResult(
            false, null, null, null, sw.ElapsedMilliseconds,
            lastError ?? $"Таймаут ({timeoutSeconds} сек) — нет ответа через туннель.");
    }

    private static async Task<TunnelProbeResult> ProbeSingleEndpointAsync(
        int socksPort,
        string host,
        int port,
        string path,
        bool isJsonIpApi,
        Stopwatch sw,
        CancellationToken ct)
    {
        using var tcp = new TcpClient { NoDelay = true };
        // Guarantee instant unblock of any pending connect/read if timeout fires
        using var cancelReg = ct.Register(() =>
        {
            try { tcp.Dispose(); } catch { }
        });

        try
        {
            await tcp.ConnectAsync(IPAddress.Loopback, socksPort, ct).ConfigureAwait(false);
            await using var stream = tcp.GetStream();

            if (!await MixedProxyServer.PerformSocks5ConnectAsync(stream, host, port, ct).ConfigureAwait(false))
                return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, $"SOCKS5 handshake отклонён ({host}).");

            var req = $"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: PingTunnelClient/1.0\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(req), ct).ConfigureAwait(false);

            // Read incrementally and parse immediately as soon as the body is complete (no waiting for EOF!)
            using var ms = new MemoryStream(1024);
            var buf = new byte[2048];
            while (ms.Length < 16384)
            {
                var n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
                if (n <= 0) break;
                ms.Write(buf, 0, n);

                var parsed = TryParseHttpResponse(ms.ToArray(), isJsonIpApi, sw.ElapsedMilliseconds, isEof: false);
                if (parsed is not null)
                    return parsed;
            }

            var finalParsed = TryParseHttpResponse(ms.ToArray(), isJsonIpApi, sw.ElapsedMilliseconds, isEof: true);
            if (finalParsed is not null)
                return finalParsed;

            return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, $"Пустой ответ от {host}.");
        }
        catch (OperationCanceledException)
        {
            return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, $"Таймаут ({host}).");
        }
        catch (ObjectDisposedException)
        {
            return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, $"Таймаут ({host}).");
        }
        catch (Exception ex)
        {
            return new TunnelProbeResult(false, null, null, null, sw.ElapsedMilliseconds, $"{host}: {ex.Message}");
        }
    }

    private static TunnelProbeResult? TryParseHttpResponse(byte[] rawBytes, bool isJsonIpApi, long elapsedMs, bool isEof)
    {
        if (rawBytes.Length == 0) return null;

        var text = Encoding.UTF8.GetString(rawBytes);
        var sepIdx = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (sepIdx < 0) return null;

        var headers = text[..sepIdx];
        var bodyRaw = text[(sepIdx + 4)..];

        // Handle chunked transfer encoding if present
        var body = headers.Contains("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase)
            ? DecodeChunkedBestEffort(bodyRaw)
            : bodyRaw;

        var trimmed = body.Trim();
        if (string.IsNullOrEmpty(trimmed)) return null;

        if (isJsonIpApi)
        {
            var startBrace = trimmed.IndexOf('{');
            var endBrace = trimmed.LastIndexOf('}');
            if (startBrace < 0 || endBrace <= startBrace) return null;

            try
            {
                using var doc = JsonDocument.Parse(trimmed[startBrace..(endBrace + 1)]);
                var root = doc.RootElement;
                var ip = root.TryGetProperty("query", out var q) ? q.GetString() : null;
                var country = root.TryGetProperty("country", out var c) ? c.GetString() : null;
                var isp = root.TryGetProperty("isp", out var i) ? i.GetString() : null;
                if (!string.IsNullOrWhiteSpace(ip))
                {
                    return new TunnelProbeResult(true, ip, country, isp, elapsedMs,
                        $"Туннель работает! IP: {ip}" +
                        (string.IsNullOrWhiteSpace(country) ? "" : $" ({country})") +
                        $" • {elapsedMs} мс");
                }
            }
            catch
            {
                return null;
            }
        }
        else
        {
            // Check Content-Length so we don't parse a truncated IP before all bytes arrive
            var expectedLen = TryGetContentLength(headers);
            if (!isEof && expectedLen.HasValue && Encoding.UTF8.GetByteCount(bodyRaw) < expectedLen.Value)
                return null;

            var candidate = trimmed.Split(['\r', '\n', ' '], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(candidate) && IPAddress.TryParse(candidate, out _))
            {
                // If no Content-Length and not EOF yet, wait only if it looks incomplete (e.g. ends with digit without newline & no CL)
                if (!isEof && !expectedLen.HasValue && !bodyRaw.Contains('\n'))
                    return null;

                return new TunnelProbeResult(true, candidate, null, null, elapsedMs,
                    $"Туннель работает! IP: {candidate} • {elapsedMs} мс");
            }
        }

        return null;
    }

    private static int? TryGetContentLength(string headers)
    {
        foreach (var line in headers.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(line["Content-Length:".Length..].Trim(), out var len))
                return len;
        }
        return null;
    }

    private static string DecodeChunkedBestEffort(string raw)
    {
        var sb = new StringBuilder();
        var lines = raw.Split("\r\n");
        for (var i = 0; i < lines.Length; i++)
        {
            if (int.TryParse(lines[i].Trim(), System.Globalization.NumberStyles.HexNumber, null, out var size))
            {
                if (size == 0) break;
                if (i + 1 < lines.Length) { sb.Append(lines[i + 1]); i++; }
            }
            else
            {
                sb.Append(lines[i]);
            }
        }
        return sb.ToString();
    }
}
