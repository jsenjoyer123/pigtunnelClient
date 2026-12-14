using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace PingTunnel.Core.Network;

public sealed record IcmpProbeResult(
    bool Reachable,
    uint StatusCode,
    long RoundTripMs,
    string Detail);

/// <summary>
/// Direct Win32 IcmpSendEcho2Ex probe bound to a specific physical IPv4 source address,
/// bypassing third-party VPN/TUN adapters (such as Karing/WireGuard) to diagnose whether
/// ICMP actually reaches the remote server vs. being dropped by the network/server/key.
/// </summary>
public static partial class IcmpDiagnostics
{
    private static readonly IntPtr InvalidHandle = new(-1);

    public static Task<IcmpProbeResult> PingFromSourceAsync(
        IPAddress sourceIpv4,
        IPAddress destinationIpv4,
        int timeoutMs = 1500,
        CancellationToken ct = default)
    {
        return Task.Run(() => PingFromSourceSync(sourceIpv4, destinationIpv4, timeoutMs), ct);
    }

    public static IcmpProbeResult PingFromSourceSync(
        IPAddress sourceIpv4,
        IPAddress destinationIpv4,
        int timeoutMs = 1500)
    {
        if (sourceIpv4.AddressFamily != AddressFamily.InterNetwork ||
            destinationIpv4.AddressFamily != AddressFamily.InterNetwork)
        {
            return new IcmpProbeResult(false, 0, 0, "Поддерживается только IPv4.");
        }

        var handle = IcmpCreateFile();
        if (handle == IntPtr.Zero || handle == InvalidHandle)
        {
            var err = Marshal.GetLastWin32Error();
            return new IcmpProbeResult(false, (uint)err, 0, $"IcmpCreateFile error={err}");
        }

        try
        {
            var src = BitConverter.ToUInt32(sourceIpv4.GetAddressBytes(), 0);
            var dst = BitConverter.ToUInt32(destinationIpv4.GetAddressBytes(), 0);
            var payload = "pingtunnel-diag-probe"u8.ToArray();
            var replyBuf = new byte[128 + payload.Length];

            var count = IcmpSendEcho2Ex(
                handle,
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                src,
                dst,
                payload,
                (ushort)payload.Length,
                IntPtr.Zero,
                replyBuf,
                (uint)replyBuf.Length,
                (uint)Math.Clamp(timeoutMs, 200, 5000));

            if (count > 0)
            {
                var status = BitConverter.ToUInt32(replyBuf, 4);
                var rtt = BitConverter.ToUInt32(replyBuf, 8);
                if (status == 0)
                    return new IcmpProbeResult(true, 0, rtt, $"OK ({rtt} мс)");
                return new IcmpProbeResult(false, status, rtt, $"ICMP status={status}");
            }

            var winErr = (uint)Marshal.GetLastWin32Error();
            var text = winErr switch
            {
                11010 => "таймаут (11010 IP_REQ_TIMED_OUT)",
                11002 => "сеть недоступна (11002)",
                11003 => "хост недоступен (11003)",
                _ => $"нет ответа (Win32={winErr})"
            };
            return new IcmpProbeResult(false, winErr, 0, text);
        }
        finally
        {
            IcmpCloseHandle(handle);
        }
    }

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial IntPtr IcmpCreateFile();

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IcmpCloseHandle(IntPtr icmpHandle);

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint IcmpSendEcho2Ex(
        IntPtr icmpHandle,
        IntPtr eventHandle,
        IntPtr apcRoutine,
        IntPtr apcContext,
        uint sourceAddress,
        uint destinationAddress,
        byte[] requestData,
        ushort requestSize,
        IntPtr requestOptions,
        byte[] replyBuffer,
        uint replySize,
        uint timeout);
}
