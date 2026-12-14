<#
.SYNOPSIS
    Builds the Windows pingtunnel.exe (v2) binary from itismoej/pingtunnel
    with our Win32 IP_UNICAST_IF (-icmp_if) patch applied.
#>
param(
    [string]$OutPath = (Join-Path $PSScriptRoot "..\bin\pingtunnel.exe")
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$patchFile = Join-Path $repoRoot "patches\pingtunnel-windows-ip-unicast-if.patch"
if (-not (Test-Path $patchFile)) {
    throw "Patch file not found: $patchFile"
}

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("pingtunnel-build-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
try {
    Write-Host "Cloning https://github.com/itismoej/pingtunnel.git ..."
    git clone --depth 1 https://github.com/itismoej/pingtunnel.git $tmpDir
    if ($LASTEXITCODE -ne 0) { throw "git clone failed" }

    Write-Host "Applying Windows IP_UNICAST_IF patch..."
    git -C $tmpDir apply $patchFile
    if ($LASTEXITCODE -ne 0) { throw "git apply failed" }

    $outDir = Split-Path -Parent $OutPath
    if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }

    Write-Host "Building Windows amd64 pingtunnel.exe..."
    Push-Location $tmpDir
    try {
        $env:CGO_ENABLED = "0"
        $env:GOOS = "windows"
        $env:GOARCH = "amd64"
        go build -ldflags "-s -w" -o $OutPath ./cmd
        if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    }
    finally {
        Pop-Location
    }

    Write-Host "Done: $OutPath ($((Get-Item $OutPath).Length) bytes)"
}
finally {
    if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue }
}
