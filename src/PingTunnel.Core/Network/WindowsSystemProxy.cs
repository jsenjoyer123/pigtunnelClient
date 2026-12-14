using System.Runtime.InteropServices;
using Microsoft.Win32;
using PingTunnel.Core.Models;

namespace PingTunnel.Core.Network;

public static class WindowsSystemProxy
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;
    private const string DefaultBypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    public static void Enable(int localPort, RecoveryState recovery, Action<string>? log = null)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("Не удалось открыть ключ реестра Internet Settings.");

        if (!recovery.SystemProxyApplied)
        {
            var prevEnableObj = key.GetValue("ProxyEnable");
            recovery.PreviousProxyEnable = prevEnableObj is int i && i != 0;
            recovery.PreviousProxyServer = key.GetValue("ProxyServer") as string;
            recovery.PreviousProxyOverride = key.GetValue("ProxyOverride") as string;
            recovery.SystemProxyApplied = true;
        }

        var proxyEndpoint = $"127.0.0.1:{localPort}";
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", proxyEndpoint, RegistryValueKind.String);
        key.SetValue("ProxyOverride", DefaultBypass, RegistryValueKind.String);

        NotifyWindows();
        log?.Invoke($"Системный прокси Windows включён: {proxyEndpoint}");
    }

    public static void Restore(RecoveryState recovery, Action<string>? log = null)
    {
        if (!recovery.SystemProxyApplied) return;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true);
            if (key is not null)
            {
                key.SetValue("ProxyEnable", recovery.PreviousProxyEnable ? 1 : 0, RegistryValueKind.DWord);
                if (recovery.PreviousProxyServer is not null) key.SetValue("ProxyServer", recovery.PreviousProxyServer, RegistryValueKind.String);
                else key.DeleteValue("ProxyServer", throwOnMissingValue: false);

                if (recovery.PreviousProxyOverride is not null) key.SetValue("ProxyOverride", recovery.PreviousProxyOverride, RegistryValueKind.String);
                else key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            }
            NotifyWindows();
            recovery.SystemProxyApplied = false;
            log?.Invoke("Предыдущие настройки системного прокси Windows восстановлены.");
        }
        catch (Exception ex)
        {
            log?.Invoke($"Ошибка при восстановлении системного прокси: {ex.Message}");
        }
    }

    private static void NotifyWindows()
    {
        InternetSetOption(nint.Zero, InternetOptionSettingsChanged, nint.Zero, 0);
        InternetSetOption(nint.Zero, InternetOptionRefresh, nint.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(nint hInternet, int dwOption, nint lpBuffer, int dwBufferLength);
}
