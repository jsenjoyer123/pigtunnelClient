using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;

namespace PingTunnel.Core.Network;

public static class WindowsPrivilegeHelper
{
    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    public static void RegisterUriScheme(string exePath)
    {
        using var root = Registry.CurrentUser.CreateSubKey(@"Software\Classes\pingtunnel");
        root.SetValue(string.Empty, "URL:PingTunnel Connection Profile");
        root.SetValue("URL Protocol", string.Empty);
        using var iconKey = root.CreateSubKey("DefaultIcon");
        iconKey.SetValue(string.Empty, $"\"{exePath}\",0");
        using var cmdKey = root.CreateSubKey(@"shell\open\command");
        cmdKey.SetValue(string.Empty, $"\"{exePath}\" \"%1\"");
    }

    public static bool IsUriSchemeRegistered(string exePath)
    {
        try
        {
            using var cmdKey = Registry.CurrentUser.OpenSubKey(@"Software\Classes\pingtunnel\shell\open\command");
            var val = cmdKey?.GetValue(string.Empty) as string;
            return !string.IsNullOrWhiteSpace(val) && val.Contains(exePath, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public static async Task EnsureFirewallRulesAsync(string pingtunnelExePath, Action<string>? log = null)
    {
        if (!IsAdministrator() || !File.Exists(pingtunnelExePath)) return;
        const string inRuleName = "PingTunnel Client ICMP In";
        const string outRuleName = "PingTunnel Client ICMP Out";
        const string icmpReplyRuleName = "PingTunnel Client ICMPv4 Echo Reply In";

        await RunNetshSilentAsync($"advfirewall firewall delete rule name=\"{inRuleName}\"").ConfigureAwait(false);
        await RunNetshSilentAsync($"advfirewall firewall delete rule name=\"{outRuleName}\"").ConfigureAwait(false);
        await RunNetshSilentAsync($"advfirewall firewall delete rule name=\"{icmpReplyRuleName}\"").ConfigureAwait(false);

        // CRITICAL ON WINDOWS: WFP stateful ICMP inspection only passes 1 Echo Reply per Echo Request
        // and cannot match unsolicited/duplicate raw ICMP Type 0 replies against a program-only rule.
        // Without a protocol-level icmpv4:0,any inbound allow rule, Windows Defender Firewall silently
        // drops pingtunnel pongs (especially if the remote server has icmp_echo_ignore_all=0) and
        // multi-packet download bursts.
        var rReply = await RunNetshSilentAsync(
            $"advfirewall firewall add rule name=\"{icmpReplyRuleName}\" dir=in action=allow protocol=icmpv4:0,any enable=yes profile=any").ConfigureAwait(false);
        var r1 = await RunNetshSilentAsync(
            $"advfirewall firewall add rule name=\"{inRuleName}\" dir=in action=allow program=\"{pingtunnelExePath}\" enable=yes profile=any").ConfigureAwait(false);
        var r2 = await RunNetshSilentAsync(
            $"advfirewall firewall add rule name=\"{outRuleName}\" dir=out action=allow program=\"{pingtunnelExePath}\" enable=yes profile=any").ConfigureAwait(false);

        if (rReply == 0 && r1 == 0 && r2 == 0)
            log?.Invoke("Правила Windows Firewall настроены (включая входящий ICMPv4 Echo Reply Type 0).");
        else
            log?.Invoke($"Предупреждение Windows Firewall: icmpReply={rReply}, appIn={r1}, appOut={r2}.");
    }

    private static async Task<int> RunNetshSilentAsync(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) return -1;
            await proc.WaitForExitAsync().ConfigureAwait(false);
            return proc.ExitCode;
        }
        catch { return -1; }
    }
}
