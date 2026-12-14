using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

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
            var isSelfTest = args.Any(a => a.Equals("--self-test", StringComparison.OrdinalIgnoreCase));
            Mutex? mutex = null;
            try
            {
                if (!isSelfTest)
                {
                    mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var isFirstInstance);
                    if (!isFirstInstance)
                    {
                        WriteDiag("Second instance detected -> activating running window.");
                        if (!ForwardArgsToRunningInstance(args))
                            ActivateExistingWindowFallback();
                        return 0;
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
