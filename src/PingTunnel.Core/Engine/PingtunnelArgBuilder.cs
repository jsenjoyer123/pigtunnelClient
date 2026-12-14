using PingTunnel.Core.Models;

namespace PingTunnel.Core.Engine;

public static class PingtunnelArgBuilder
{
    public static List<string> BuildPingtunnelArgs(TunnelProfile profile, int listenPort)
    {
        profile.Validate();
        var listenAddr = $"127.0.0.1:{listenPort}";
        var args = new List<string>();

        if (profile.ProtocolVersion == ProtocolVersion.V3)
        {
            args.AddRange(["-type", "client", "-l", listenAddr, "-s", profile.ServerAddress, "-socks5"]);
            var password = !string.IsNullOrWhiteSpace(profile.EncryptKey)
                ? profile.EncryptKey!
                : profile.Key?.ToString() ?? string.Empty;
            args.AddRange(["-password", password]);

            var enc = TunnelProfile.NormalizeEncryptMode(profile.EncryptMode);
            if (enc is not null) args.AddRange(["-encrypt", enc]);

            if (!string.IsNullOrWhiteSpace(profile.IcmpListenAddress))
                args.AddRange(["-icmp_l", profile.IcmpListenAddress.Trim()]);

            args.Add("-nolog");
        }
        else
        {
            args.AddRange(["-type", "client", "-l", listenAddr, "-s", profile.ServerAddress, "-sock5", "1", "-nolog", "1"]);

            var enc = TunnelProfile.NormalizeEncryptMode(profile.EncryptMode);
            if (enc is not null && !string.IsNullOrWhiteSpace(profile.EncryptKey))
                args.AddRange(["-encrypt", enc, "-encrypt-key", profile.EncryptKey!]);
            else if (profile.Key.HasValue)
                args.AddRange(["-key", profile.Key.Value.ToString()]);

            if (!string.IsNullOrWhiteSpace(profile.IcmpListenAddress))
                args.AddRange(["-icmp_l", profile.IcmpListenAddress.Trim()]);

            if (profile.IcmpInterfaceIndex is > 0)
                args.AddRange(["-icmp_if", profile.IcmpInterfaceIndex.Value.ToString()]);

            if (profile.TcpCompressBytes > 0)
                args.AddRange(["-tcp_gz", profile.TcpCompressBytes.ToString()]);
        }

        if (!string.IsNullOrWhiteSpace(profile.ExtraArgs))
            args.AddRange(SplitArgs(profile.ExtraArgs));

        return args;
    }

    public static List<string> BuildTun2SocksArgs(string adapterName, int socksPort, int mtu, string logLevel = "warning") =>
    [
        "-device", $"tun://{adapterName}",
        "-proxy", $"socks5://127.0.0.1:{socksPort}",
        "-mtu", mtu.ToString(),
        "-loglevel", logLevel
    ];

    private static IEnumerable<string> SplitArgs(string raw)
    {
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        foreach (var ch in raw)
        {
            if (ch == '"') { inQuotes = !inQuotes; continue; }
            if (char.IsWhiteSpace(ch) && !inQuotes)
            {
                if (current.Length > 0) { yield return current.ToString(); current.Clear(); }
            }
            else current.Append(ch);
        }
        if (current.Length > 0) yield return current.ToString();
    }
}
