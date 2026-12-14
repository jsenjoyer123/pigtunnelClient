namespace PingTunnel.Core.Models;

public sealed class RecoveryState
{
    public bool VpnRoutesApplied { get; set; }
    public string? ServerIp { get; set; }
    public string? PhysicalGateway { get; set; }
    public uint PhysicalInterfaceIndex { get; set; }
    public string? TunAdapterName { get; set; }
    public uint TunInterfaceIndex { get; set; }

    public bool SystemProxyApplied { get; set; }
    public bool PreviousProxyEnable { get; set; }
    public string? PreviousProxyServer { get; set; }
    public string? PreviousProxyOverride { get; set; }
}

public sealed class AppSettings
{
    public Guid? SelectedProfileId { get; set; }
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool AutoConnectOnLaunch { get; set; } = false;
    public bool AutoAddFirewallRule { get; set; } = true;
    public bool BlockIpv6InVpnMode { get; set; } = false;
}
