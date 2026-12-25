<#
.SYNOPSIS
    Launches the interactive DConn 3-node offline mesh console on Windows 11 via WSL 2 Swift
    (pass -Demo to run the automated guided walkthrough non-interactively).
#>
param(
    [switch]$Demo
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$wslDistros = @(wsl -l -q 2>$null | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ -ne "" })
if (-not ($wslDistros -contains "Ubuntu")) {
    Write-Host "[BLOCKED] WSL 2 Ubuntu distro is required on Windows 11 when Smart App Control blocks SwiftDriver.dll." -ForegroundColor Red
    Write-Host "Install once with: wsl --install -d Ubuntu"
    exit 1
}

$drive = $RepoRoot.Substring(0, 1).ToLower()
$sub = $RepoRoot.Substring(2).Replace("\", "/")
$wslPath = "/mnt/$drive$sub"
$modeFlag = if ($Demo) { "--demo" } else { "--interactive" }

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$wslCmd = @"
[ -f "`$HOME/.local/share/swiftly/env.sh" ] && . "`$HOME/.local/share/swiftly/env.sh"
for d in "`$HOME"/.local/share/swift-toolchains/*/usr/bin; do
    [ -d "`$d" ] && export PATH="`$d:`$PATH"
done
cd '$wslPath'
exec swift run --scratch-path "`$HOME/.cache/dconn-wsl-build" DConnApp $modeFlag
"@ -replace "`r`n", "`n"
$b64 = [Convert]::ToBase64String($utf8NoBom.GetBytes($wslCmd))

wsl -d Ubuntu -- bash -c "echo $b64 | base64 -d > /tmp/dconn_cli.sh && exec bash /tmp/dconn_cli.sh"
exit $LASTEXITCODE
