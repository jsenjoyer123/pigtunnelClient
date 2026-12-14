using System.Diagnostics;
using System.Text;

namespace PingTunnel.Core.Process;

public sealed class ManagedProcess : IAsyncDisposable
{
    private readonly System.Diagnostics.Process _process;
    private readonly string _label;
    private readonly Action<string, string> _onOutput;
    private readonly Action<int>? _onExited;
    private int _stopping;

    private ManagedProcess(
        System.Diagnostics.Process process,
        string label,
        Action<string, string> onOutput,
        Action<int>? onExited)
    {
        _process = process;
        _label = label;
        _onOutput = onOutput;
        _onExited = onExited;
    }

    public int Pid => _process.Id;
    public bool HasExited => _process.HasExited;
    public int? ExitCode => _process.HasExited ? _process.ExitCode : null;

    public static ManagedProcess Start(
        string fileName,
        IEnumerable<string> arguments,
        string? workingDirectory,
        string label,
        JobObject? jobObject,
        Action<string, string> onOutput,
        Action<int>? onExited = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory ?? Path.GetDirectoryName(fileName) ?? Environment.CurrentDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (var arg in arguments)
            psi.ArgumentList.Add(arg);

        var proc = new System.Diagnostics.Process
        {
            StartInfo = psi,
            EnableRaisingEvents = true
        };

        var managed = new ManagedProcess(proc, label, onOutput, onExited);

        proc.OutputDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) onOutput(label, e.Data); };
        proc.ErrorDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) onOutput(label, e.Data); };
        proc.Exited += (_, _) =>
        {
            if (Volatile.Read(ref managed._stopping) == 0)
            {
                try { onExited?.Invoke(proc.ExitCode); } catch { }
            }
        };

        if (!proc.Start())
            throw new InvalidOperationException($"Не удалось запустить процесс {label} ({fileName}).");

        jobObject?.AddProcess(proc);
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        return managed;
    }

    public async Task StopAsync(int timeoutMs = 2500)
    {
        Interlocked.Exchange(ref _stopping, 1);
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                using var cts = new CancellationTokenSource(timeoutMs);
                try { await _process.WaitForExitAsync(cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _process.Dispose();
    }
}
