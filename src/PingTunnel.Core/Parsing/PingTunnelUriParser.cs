using System.Text;
using PingTunnel.Core.Models;

namespace PingTunnel.Core.Parsing;

public static class PingTunnelUriParser
{
    public static TunnelProfile Parse(string rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
            throw new FormatException("Строка URI пуста.");

        var cleaned = rawInput.Trim().Trim('"', '\'', '`', '<', '>');
        const string prefix = "pingtunnel://";
        if (!cleaned.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new FormatException("URI должен начинаться с pingtunnel://");

        var remainder = cleaned[prefix.Length..].Trim();
        if (string.IsNullOrWhiteSpace(remainder))
            throw new FormatException("Не указан адрес сервера.");

        string? fragment = null;
        var hashIdx = remainder.IndexOf('#');
        if (hashIdx >= 0)
        {
            fragment = Uri.UnescapeDataString(remainder[(hashIdx + 1)..].Trim());
            remainder = remainder[..hashIdx];
        }

        string hostPart;
        string queryPart = string.Empty;
        var qIdx = remainder.IndexOf('?');
        if (qIdx >= 0)
        {
            hostPart = remainder[..qIdx].Trim().TrimEnd('/');
            queryPart = remainder[(qIdx + 1)..].Trim();
        }
        else
        {
            hostPart = remainder.Trim().TrimEnd('/');
        }

        if (string.IsNullOrWhiteSpace(hostPart))
            throw new FormatException("Не указан адрес сервера.");

        string serverHost;
        int? hostPort = null;
        if (hostPart.StartsWith('['))
        {
            var closeBracket = hostPart.IndexOf(']');
            if (closeBracket < 0)
                throw new FormatException("Некорректный IPv6 адрес сервера.");
            serverHost = hostPart[1..closeBracket];
            var after = hostPart[(closeBracket + 1)..];
            if (after.StartsWith(':'))
            {
                if (!int.TryParse(after[1..], out var p) || p is < 1 or > 65535)
                    throw new FormatException("Некорректный порт сервера.");
                hostPort = p;
            }
        }
        else
        {
            var colonIdx = hostPart.LastIndexOf(':');
            if (colonIdx > 0 && hostPart.IndexOf(':') == colonIdx)
            {
                serverHost = hostPart[..colonIdx].Trim();
                var portStr = hostPart[(colonIdx + 1)..].Trim();
                if (!int.TryParse(portStr, out var p) || p is < 1 or > 65535)
                    throw new FormatException("Некорректный порт сервера.");
                hostPort = p;
            }
            else
            {
                serverHost = hostPart;
            }
        }

        if (string.IsNullOrWhiteSpace(serverHost))
            throw new FormatException("Не указан хост сервера.");

        var query = ParseQueryParams(queryPart);

        var localPort = 1080;
        var lportText = GetFirst(query, "lport", "local_port", "localport");
        if (!string.IsNullOrWhiteSpace(lportText))
        {
            if (!int.TryParse(lportText, out localPort) || localPort is < 1 or > 65535)
                throw new FormatException($"Некорректный локальный порт: {lportText}");
        }

        int? serverPort = hostPort;
        var portText = GetFirst(query, "port", "server_port", "serverport");
        if (!string.IsNullOrWhiteSpace(portText))
        {
            if (!int.TryParse(portText, out var parsedPort) || parsedPort is < 1 or > 65535)
                throw new FormatException($"Некорректный порт сервера: {portText}");
            serverPort = parsedPort;
        }

        var modeRaw = (GetFirst(query, "mode", "vpn") ?? "proxy").Trim().ToLowerInvariant();
        var mode = modeRaw switch
        {
            "vpn" or "1" or "tun" or "true" => TunnelMode.Vpn,
            "system_proxy" or "system-proxy" or "sysproxy" => TunnelMode.SystemProxy,
            _ => TunnelMode.Proxy
        };

        var verRaw = (GetFirst(query, "ver", "version", "proto", "protocol") ?? "").Trim().ToLowerInvariant();
        var passwordRaw = GetFirst(query, "password", "pass", "pwd");
        var keyText = GetFirst(query, "key");
        var encryptRaw = GetFirst(query, "encrypt", "encrypt_mode", "encryptmode", "enc");
        var encryptMode = TunnelProfile.NormalizeEncryptMode(encryptRaw);
        var encryptKey = GetFirst(query, "encrypt_key", "encrypt-key", "encryptkey");

        var protocolVersion = verRaw is "3" or "v3" || !string.IsNullOrWhiteSpace(passwordRaw)
            ? ProtocolVersion.V3
            : ProtocolVersion.V2;

        int? numericKey = null;
        if (!string.IsNullOrWhiteSpace(keyText))
        {
            if (int.TryParse(keyText, out var parsedKey))
            {
                if (parsedKey < 0)
                    throw new FormatException("Key должен быть неотрицательным числом.");
                numericKey = parsedKey;
            }
            else if (protocolVersion == ProtocolVersion.V3)
            {
                passwordRaw ??= keyText;
            }
            else
            {
                throw new FormatException($"Параметр key должен быть целым числом (получено: '{keyText}'). Для v3 используйте password=...");
            }
        }

        if (protocolVersion == ProtocolVersion.V3)
        {
            encryptKey = !string.IsNullOrWhiteSpace(passwordRaw) ? passwordRaw : (encryptKey ?? keyText);
            encryptMode ??= "chacha20";
            if (string.IsNullOrWhiteSpace(encryptKey))
                throw new FormatException("Для протокола v3 требуется параметр password.");
        }
        else
        {
            if (encryptMode is null && !numericKey.HasValue)
                throw new FormatException("Отсутствует обязательный параметр key (или encrypt + encrypt_key).");
            if (encryptMode is not null && string.IsNullOrWhiteSpace(encryptKey))
                throw new FormatException($"Для режима шифрования {encryptMode} требуется параметр encrypt_key.");
        }

        var dns = GetFirst(query, "dns");
        var tunDevice = GetFirst(query, "tun", "tun_device", "tundevice");
        var icmpListen = GetFirst(query, "icmp_l", "icmplisten");
        var mtuText = GetFirst(query, "mtu");
        var mtu = 1380;
        if (!string.IsNullOrWhiteSpace(mtuText) && int.TryParse(mtuText, out var parsedMtu) && parsedMtu is >= 576 and <= 1500)
            mtu = parsedMtu;

        var name = GetFirst(query, "name", "remark");
        if (string.IsNullOrWhiteSpace(name)) name = fragment;
        if (string.IsNullOrWhiteSpace(name)) name = serverPort.HasValue ? $"{serverHost}:{serverPort}" : serverHost;

        return new TunnelProfile
        {
            Id = Guid.NewGuid(),
            Name = name.Trim(),
            ServerHost = serverHost,
            ServerPort = serverPort,
            LocalPort = localPort,
            Mode = mode,
            ProtocolVersion = protocolVersion,
            Key = numericKey,
            EncryptMode = encryptMode,
            EncryptKey = encryptKey,
            DnsServers = string.IsNullOrWhiteSpace(dns) ? "1.1.1.1, 8.8.8.8" : dns.Trim(),
            Mtu = mtu,
            TunAdapterName = string.IsNullOrWhiteSpace(tunDevice) ? "PingTunnelVPN" : SanitizeAdapterName(tunDevice),
            IcmpListenAddress = string.IsNullOrWhiteSpace(icmpListen) ? null : icmpListen.Trim()
        };
    }

    public static bool TryParse(string rawInput, out TunnelProfile? profile, out string? error)
    {
        try
        {
            profile = Parse(rawInput);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            profile = null;
            error = ex.Message;
            return false;
        }
    }

    public static List<TunnelProfile> ParseMany(string text, out List<string> errors)
    {
        var profiles = new List<TunnelProfile>();
        errors = [];

        foreach (var rawLine in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            if (TryParse(line, out var profile, out var err) && profile is not null)
                profiles.Add(profile);
            else
                errors.Add($"{line}: {err}");
        }

        return profiles;
    }

    public static string ToUri(TunnelProfile profile)
    {
        var sb = new StringBuilder();
        sb.Append("pingtunnel://");
        if (profile.ServerHost.Contains(':') && !profile.ServerHost.StartsWith('['))
            sb.Append('[').Append(profile.ServerHost).Append(']');
        else
            sb.Append(profile.ServerHost);

        var parts = new List<string>();
        if (profile.ServerPort.HasValue) parts.Add($"port={profile.ServerPort.Value}");
        parts.Add($"lport={profile.LocalPort}");

        var modeStr = profile.Mode switch
        {
            TunnelMode.Vpn => "vpn",
            TunnelMode.SystemProxy => "system_proxy",
            _ => "proxy"
        };
        parts.Add($"mode={modeStr}");

        if (profile.ProtocolVersion == ProtocolVersion.V3)
        {
            parts.Add("ver=v3");
            var enc = TunnelProfile.NormalizeEncryptMode(profile.EncryptMode) ?? "chacha20";
            parts.Add($"encrypt={enc}");
            if (!string.IsNullOrWhiteSpace(profile.EncryptKey))
                parts.Add($"password={Uri.EscapeDataString(profile.EncryptKey)}");
        }
        else
        {
            var enc = TunnelProfile.NormalizeEncryptMode(profile.EncryptMode);
            if (enc is not null && !string.IsNullOrWhiteSpace(profile.EncryptKey))
            {
                parts.Add($"encrypt={enc}");
                parts.Add($"encrypt_key={Uri.EscapeDataString(profile.EncryptKey)}");
            }
            else if (profile.Key.HasValue)
            {
                parts.Add($"key={profile.Key.Value}");
            }
        }

        if (!string.IsNullOrWhiteSpace(profile.DnsServers) && profile.DnsServers.Trim() != "1.1.1.1, 8.8.8.8")
            parts.Add($"dns={Uri.EscapeDataString(profile.DnsServers.Trim())}");
        if (profile.Mtu != 1380)
            parts.Add($"mtu={profile.Mtu}");

        sb.Append('?').Append(string.Join('&', parts));
        if (!string.IsNullOrWhiteSpace(profile.Name) && profile.Name != profile.ServerAddress)
            sb.Append('#').Append(Uri.EscapeDataString(profile.Name));

        return sb.ToString();
    }

    private static Dictionary<string, string> ParseQueryParams(string queryPart)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(queryPart)) return dict;

        foreach (var pair in queryPart.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmedPair = pair.Trim();
            if (trimmedPair.Length == 0) continue;

            var eqIdx = trimmedPair.IndexOf('=');
            if (eqIdx < 0)
            {
                var k = UnescapeClean(trimmedPair);
                if (k.Length > 0) dict[k] = string.Empty;
                continue;
            }

            var key = UnescapeClean(trimmedPair[..eqIdx]);
            var val = UnescapeClean(trimmedPair[(eqIdx + 1)..]);
            if (key.Length > 0) dict[key] = val;
        }

        return dict;
    }

    private static string UnescapeClean(string input)
    {
        var s = input.Trim();
        try { return Uri.UnescapeDataString(s.Replace('+', ' ')).Trim(); }
        catch { return s; }
    }

    private static string? GetFirst(Dictionary<string, string> dict, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (dict.TryGetValue(k, out var val) && !string.IsNullOrWhiteSpace(val))
                return val.Trim();
        }
        return null;
    }

    private static string SanitizeAdapterName(string raw)
    {
        var sb = new StringBuilder();
        foreach (var ch in raw.Trim())
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_') sb.Append(ch);
        }
        return sb.Length > 0 ? sb.ToString() : "PingTunnelVPN";
    }
}
