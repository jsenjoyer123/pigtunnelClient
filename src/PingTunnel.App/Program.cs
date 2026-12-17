using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using PingTunnel.Core.Engine;
using PingTunnel.Core.Logging;
using PingTunnel.Core.Models;
using PingTunnel.Core.Network;
using PingTunnel.Core.Parsing;
using PingTunnel.Core.Storage;

namespace PingTunnel.App;

public static class Program
{
    internal const string SingleInstanceMutexName = @"Local\PingTunnelClientWindows_SingleInstance_v1";
    internal const string IpcPipeName = "PingTunnelClientWindows_IpcPipe_v1";

    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            WriteDiag("Main() started. Args=" + string.Join(" ", args));

            var probeIdx = Array.FindIndex(args, a => a.Equals("--probe-uri", StringComparison.OrdinalIgnoreCase));
            if (probeIdx >= 0 && probeIdx + 1 < args.Length)
            {
                var uri = args[probeIdx + 1];
                var outFile = GetOptionValue(args, "--out");
                return RunHeadlessProbeAsync(uri, outFile).GetAwaiter().GetResult();
            }

            var isSelfTest = args.Any(a => a.Equals("--self-test", StringComparison.OrdinalIgnoreCase));
            var isReplace = args.Any(a => a.Equals("--replace", StringComparison.OrdinalIgnoreCase));
            Mutex? mutex = null;
            try
            {
                if (!isSelfTest)
                {
                    mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var isFirstInstance);
                    if (!isFirstInstance)
                    {
                        if (isReplace && SendExitToRunningInstance())
                        {
                            mutex.Dispose();
                            Thread.Sleep(900);
                            mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out isFirstInstance);
                        }

                        if (!isFirstInstance)
                        {
                            WriteDiag("Second instance detected -> activating running window.");
                            if (!ForwardArgsToRunningInstance(args))
                                ActivateExistingWindowFallback();
                            return 0;
                        }
                    }
                }

                var app = new App(args);
                app.InitializeComponent();
                return app.Run();
            }
            finally
            {
                mutex?.Dispose();
            }
        }
        catch (Exception ex)
        {
            WriteDiag("FATAL in Main(): " + ex);
            try
            {
                System.Windows.MessageBox.Show(
                    $"Ошибка запуска PingTunnel:\n\n{ex.Message}\n\nЛог: %APPDATA%\\PingTunnelClient\\startup.log",
                    "PingTunnel — Ошибка запуска",
                    System.Windows.MessageBoxButton.OK,
                    System.Windows.MessageBoxImage.Error);
            }
            catch { }
            return 1;
        }
    }

    private static string? GetOptionValue(string[] args, string flag)
    {
        var idx = Array.FindIndex(args, a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));
        return idx >= 0 && idx + 1 < args.Length ? args[idx + 1] : null;
    }

    /// <summary>
    /// Headless non-disruptive CLI probe: opens no UI window, never modifies Windows System Proxy
    /// or default VPN routes (leaving any active third-party VPN completely untouched), applies
    /// Windows Firewall ICMPv4 rules if elevated, tests live pong + external IP over SOCKS5, and exits.
    /// </summary>
    private static async Task<int> RunHeadlessProbeAsync(string rawUri, string? outFile)
    {
        var sb = new StringBuilder();
        void LogLine(string line)
        {
            var tsLine = $"[{DateTime.Now:HH:mm:ss.fff}] {line}";
            sb.AppendLine(tsLine);
        }

        var tmpStoreDir = Path.Combine(Path.GetTempPath(), "pt_headless_" + Guid.NewGuid().ToString("N"));
        try
        {
            LogLine($"HeadlessProbe start | Admin={WindowsPrivilegeHelper.IsAdministrator()}");
            var profile = PingTunnelUriParser.Parse(rawUri);

            // Force isolated local Proxy mode on a free ephemeral port so active VPN & system proxy are NEVER touched
            profile.Mode = TunnelMode.Proxy;
            profile.LocalPort = PickFreeLoopbackPort();

            var coreDir = ResolveCoreDirectory();
            LogLine($"CoreDir={coreDir} | EphemeralProxyPort={profile.LocalPort} | Server={profile.ServerAddress}");

            using var logger = new FileLogger(tmpStoreDir);
            var store = new ProfileStore(tmpStoreDir);
            await using var engine = new TunnelEngine(store, coreDir, logger);

            double? firstPongMs = null;
            engine.LogAdded += e =>
            {
                LogLine($"[{e.Source}/{e.Level}] {e.Message}");
                if (!firstPongMs.HasValue && e.Message.Contains("Первый pong:", StringComparison.Ordinal))
                    firstPongMs = 1;
            };
            engine.StatsUpdated += s =>
            {
                if (s.ServerRttMs.HasValue && !firstPongMs.HasValue)
                {
                    firstPongMs = s.ServerRttMs.Value;
                    LogLine($"[STATS] FIRST PONG RTT = {firstPongMs.Value:0.#} ms");
                }
            };
            engine.DiagnosticChanged += d =>
            {
                if (!string.IsNullOrWhiteSpace(d))
                    LogLine($"[DIAG] {d}");
            };

            await engine.ConnectAsync(profile, new AppSettings { AutoAddFirewallRule = true });

            var waitDeadline = DateTime.UtcNow + TimeSpan.FromSeconds(5.5);
            while (DateTime.UtcNow < waitDeadline && !firstPongMs.HasValue)
                await Task.Delay(200);

            var probe = await engine.TestTunnelAsync();
            LogLine($"[PROBE] Success={probe.Success} | ExternalIp={probe.ExternalIp ?? "-"} | Country={probe.Country ?? "-"} | LatencyMs={probe.LatencyMs} | Message={probe.Message}");

            await engine.DisconnectAsync();
            return probe.Success ? 0 : 2;
        }
        catch (Exception ex)
        {
            LogLine($"[ERROR] {ex}");
            return 1;
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(outFile))
            {
                try
                {
                    var dir = Path.GetDirectoryName(outFile);
                    if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
                    File.WriteAllText(outFile, sb.ToString(), Encoding.UTF8);
                }
                catch { }
            }

            try { if (Directory.Exists(tmpStoreDir)) Directory.Delete(tmpStoreDir, true); } catch { }
        }
    }

    private static string ResolveCoreDirectory()
    {
        var baseDir = AppContext.BaseDirectory;
        string[] candidates =
        [
            Path.Combine(baseDir, "core"),
            baseDir,
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "bin"))
        ];
        foreach (var dir in candidates)
        {
            if (File.Exists(Path.Combine(dir, "pingtunnel.exe")))
                return dir;
        }
        return Path.Combine(baseDir, "core");
    }

    private static int PickFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    internal static void RotateDiagLogIfLarge()
    {
        try
        {
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "PingTunnelClient",
                "startup.log");
            if (File.Exists(path) && new FileInfo(path).Length > 262144)
                File.Delete(path);
        }
        catch { }
    }

    internal static void WriteDiag(string message)
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "PingTunnelClient");
            Directory.CreateDirectory(dir);
            var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] {message}{Environment.NewLine}";
            File.AppendAllText(Path.Combine(dir, "startup.log"), line);
        }
        catch { }
    }

    private static bool SendExitToRunningInstance()
    {
        try
        {
            using var client = new NamedPipeClientStream(".", IpcPipeName, PipeDirection.Out);
            client.Connect(1200);
            var bytes = Encoding.UTF8.GetBytes("__EXIT__");
            client.Write(bytes, 0, bytes.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool ForwardArgsToRunningInstance(string[] args)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", IpcPipeName, PipeDirection.Out);
            client.Connect(1500);
            var payload = args.Length > 0 ? string.Join('\n', args) : "__ACTIVATE__";
            var bytes = Encoding.UTF8.GetBytes(payload);
            client.Write(bytes, 0, bytes.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void ActivateExistingWindowFallback()
    {
        try
        {
            var hWnd = FindWindowW(null, "PingTunnel");
            if (hWnd != nint.Zero)
            {
                ShowWindow(hWnd, 9); // SW_RESTORE
                SetForegroundWindow(hWnd);
            }
        }
        catch { }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindowW(string? lpClassName, string lpWindowName);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);
}
