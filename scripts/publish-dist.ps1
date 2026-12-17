<#
.SYNOPSIS
    Gracefully asks any running PingTunnelClient instance to exit via IPC pipe
    and publishes a fresh win-x64 Release build into dist\.
#>
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $repoRoot "dist"
$projFile = Join-Path $repoRoot "src\PingTunnel.App\PingTunnel.App.csproj"

$existing = Get-Process -Name PingTunnelClient -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Requesting graceful exit from running PingTunnelClient via IPC..."
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "PingTunnelClientWindows_IpcPipe_v1", [System.IO.Pipes.PipeDirection]::Out)
        $pipe.Connect(1000)
        $writer = New-Object System.IO.StreamWriter($pipe, [Text.UTF8Encoding]::new($false))
        $writer.Write("__EXIT__")
        $writer.Flush()
        $writer.Dispose()
        $pipe.Dispose()
        Start-Sleep -Milliseconds 1200
    }
    catch {
        Write-Warning "IPC exit signal was not accepted (older build?): $($_.Exception.Message)"
    }
}

$stillRunning = Get-Process -Name PingTunnelClient -ErrorAction SilentlyContinue
if ($stillRunning) {
    Write-Error "PingTunnelClient (PID $($stillRunning.Id -join ', ')) is still running and locks dist\. Please close it from the system tray (Exit) and re-run."
    exit 1
}

dotnet publish $projFile -c Release -r win-x64 --no-self-contained -o $distDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Published fresh build to $distDir"
