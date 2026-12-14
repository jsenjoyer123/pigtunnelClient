using System.Text;

namespace PingTunnel.Core.Logging;

/// <summary>
/// Thread-safe, auto-flushing file logger that records every engine, routing, proxy,
/// pingtunnel, tun2socks, probe, and UI event to a single readable log file.
/// </summary>
public sealed class FileLogger : IDisposable
{
    private const long MaxLogBytes = 2 * 1024 * 1024;
    private readonly object _lock = new();
    private StreamWriter? _writer;

    public FileLogger(string? preferredLogDirectory = null)
    {
        var logDir = ResolveWritableLogDir(preferredLogDirectory);
        LogFilePath = Path.Combine(logDir, "client.log");
        OpenWriter();
    }

    public string LogFilePath { get; }

    public void Write(string source, string level, string message)
    {
        var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] [{level,-5}] [{source}] {message}";
        lock (_lock)
        {
            try
            {
                if (_writer is null) OpenWriter();
                _writer?.WriteLine(line);
            }
            catch
            {
                // never break app on log I/O failure
            }
        }
    }

    public void WriteSessionBanner(string title)
    {
        Write("app", "INFO", $"==================== {title} ====================");
    }

    private void OpenWriter()
    {
        try
        {
            var dir = Path.GetDirectoryName(LogFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

            if (File.Exists(LogFilePath) && new FileInfo(LogFilePath).Length > MaxLogBytes)
            {
                var prev = Path.Combine(dir ?? ".", "client.prev.log");
                File.Move(LogFilePath, prev, overwrite: true);
            }

            var fs = new FileStream(LogFilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            _writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true
            };
        }
        catch { }
    }

    private static string ResolveWritableLogDir(string? preferredDir)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(preferredDir))
            candidates.Add(preferredDir);

        var baseDir = AppContext.BaseDirectory;
        var parent = Directory.GetParent(baseDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (parent is not null && string.Equals(Path.GetFileName(baseDir.TrimEnd('\\', '/')), "dist", StringComparison.OrdinalIgnoreCase))
            candidates.Add(Path.Combine(parent.FullName, "logs"));

        candidates.Add(Path.Combine(baseDir, "logs"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PingTunnelClient", "logs"));

        foreach (var dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                var probe = Path.Combine(dir, ".write_test");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
                return dir;
            }
            catch { }
        }

        return Path.Combine(Path.GetTempPath(), "PingTunnelClientLogs");
    }

    public void Dispose()
    {
        lock (_lock)
        {
            try { _writer?.Dispose(); } catch { }
            _writer = null;
        }
    }
}
