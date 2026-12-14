using System.Text.Json.Serialization;

namespace PingTunnel.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TunnelMode
{
    Vpn,
    Proxy,
    SystemProxy
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProtocolVersion
{
    V2,
    V3
}

public sealed class TunnelProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string ServerHost { get; set; } = string.Empty;
    public int? ServerPort { get; set; }
    public int LocalPort { get; set; } = 1080;
    public TunnelMode Mode { get; set; } = TunnelMode.Vpn;
    public ProtocolVersion ProtocolVersion { get; set; } = ProtocolVersion.V2;
    public int? Key { get; set; }
    public string? EncryptMode { get; set; }
    public string? EncryptKey { get; set; }
    public string DnsServers { get; set; } = "1.1.1.1, 8.8.8.8";
    public int Mtu { get; set; } = 1380;
    public string TunAdapterName { get; set; } = "PingTunnelVPN";
    public string? IcmpListenAddress { get; set; }
    [JsonIgnore]
    public int? IcmpInterfaceIndex { get; set; }
    public int TcpCompressBytes { get; set; } = 0;
    public string? ExtraArgs { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastConnectedAt { get; set; }

    public string DisplayName => string.IsNullOrWhiteSpace(Name) ? ServerAddress : Name;
    public string ServerAddress => ServerPort.HasValue ? $"{ServerHost}:{ServerPort.Value}" : ServerHost;

    public int InternalBackendSocksPort
    {
        get
        {
            if (LocalPort < 1 || LocalPort > 65535) return 1081;
            return LocalPort == 65535 ? 65534 : LocalPort + 1;
        }
    }

    public TunnelProfile Clone() => new()
    {
        Id = Id,
        Name = Name,
        ServerHost = ServerHost,
        ServerPort = ServerPort,
        LocalPort = LocalPort,
        Mode = Mode,
        ProtocolVersion = ProtocolVersion,
        Key = Key,
        EncryptMode = EncryptMode,
        EncryptKey = EncryptKey,
        DnsServers = DnsServers,
        Mtu = Mtu,
        TunAdapterName = TunAdapterName,
        IcmpListenAddress = IcmpListenAddress,
        IcmpInterfaceIndex = IcmpInterfaceIndex,
        TcpCompressBytes = TcpCompressBytes,
        ExtraArgs = ExtraArgs,
        CreatedAt = CreatedAt,
        LastConnectedAt = LastConnectedAt
    };

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ServerHost))
            throw new InvalidOperationException("Не указан адрес сервера (Server Host).");
        if (LocalPort is < 1 or > 65535)
            throw new InvalidOperationException("Локальный порт должен быть в диапазоне 1–65535.");
        if (ServerPort is < 1 or > 65535)
            throw new InvalidOperationException("Порт сервера должен быть в диапазоне 1–65535.");
        if (Mtu is < 576 or > 1500)
            throw new InvalidOperationException("MTU должен быть в диапазоне 576–1500.");

        var normalizedEnc = NormalizeEncryptMode(EncryptMode);
        if (ProtocolVersion == ProtocolVersion.V3)
        {
            if (string.IsNullOrWhiteSpace(EncryptKey) && !Key.HasValue)
                throw new InvalidOperationException("Для протокола v3 необходимо указать пароль (Password / Key).");
        }
        else
        {
            if (normalizedEnc is not null)
            {
                if (string.IsNullOrWhiteSpace(EncryptKey))
                    throw new InvalidOperationException($"Для режима шифрования {normalizedEnc} необходимо указать Encrypt Key.");
            }
            else if (!Key.HasValue)
            {
                throw new InvalidOperationException("Необходимо указать числовой Key (или включить шифрование с Encrypt Key).");
            }
            else if (Key.Value < 0)
            {
                throw new InvalidOperationException("Key должен быть неотрицательным целым числом (0–2147483647).");
            }
        }
    }

    public static string? NormalizeEncryptMode(string? mode)
    {
        if (string.IsNullOrWhiteSpace(mode)) return null;
        var m = mode.Trim().ToLowerInvariant();
        return m is "aes128" or "aes256" or "chacha20" ? m : null;
    }
}
