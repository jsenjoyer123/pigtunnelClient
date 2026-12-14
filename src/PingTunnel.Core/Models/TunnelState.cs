namespace PingTunnel.Core.Models;

public enum ConnectionStatus
{
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error
}

public sealed record TrafficStats(
    long TotalRxBytes,
    long TotalTxBytes,
    double RxBytesPerSec,
    double TxBytesPerSec,
    int ActiveConnections,
    double? ServerRttMs,
    TimeSpan Uptime);

public sealed record TunnelProbeResult(
    bool Success,
    string? ExternalIp,
    string? Country,
    string? Isp,
    long LatencyMs,
    string Message);

public sealed record LogEntry(
    DateTimeOffset Timestamp,
    string Source,
    string Level,
    string Message)
{
    public string Formatted => $"[{Timestamp:HH:mm:ss}] [{Source}] {Message}";
}
