<#
.SYNOPSIS
    Runs DConnCore build, Swift tests, headless CLI check, and Python vector verification
    using either native Windows Swift (when Smart App Control & Windows SDK allow) or WSL 2 Ubuntu.
#>

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "=== DConn Cross-Platform Core Runner ===" -ForegroundColor Cyan

# Option 1: Check if WSL 2 has Ubuntu with Swift installed (preserves Windows Smart App Control)
$wslDistros = @(wsl -l -q 2>$null | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ -ne "" })
if ($wslDistros -contains "Ubuntu") {
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $wslSwiftProbe = @'
[ -f "$HOME/.local/share/swiftly/env.sh" ] && . "$HOME/.local/share/swiftly/env.sh"
for d in "$HOME"/.local/share/swift-toolchains/*/usr/bin; do
    [ -d "$d" ] && export PATH="$d:$PATH"
done
command -v swift >/dev/null 2>&1 && echo YES || echo NO
'@ -replace "`r`n", "`n"
    $probeB64 = [Convert]::ToBase64String($utf8NoBom.GetBytes($wslSwiftProbe))
    $hasWslSwift = (wsl -d Ubuntu -- bash -c "echo $probeB64 | base64 -d | bash" 2>$null | Select-Object -Last 1)
    if ($hasWslSwift -and $hasWslSwift.Trim() -eq "YES") {
        $drive = $RepoRoot.Substring(0, 1).ToLower()
        $sub = $RepoRoot.Substring(2).Replace("\", "/")
        $wslPath = "/mnt/$drive$sub"
        Write-Host "Detected Swift inside WSL 2 (Ubuntu). Running DConnCore inside WSL ($wslPath)..." -ForegroundColor Green
        $wslRunScript = @"
set -e
[ -f "`$HOME/.local/share/swiftly/env.sh" ] && . "`$HOME/.local/share/swiftly/env.sh"
for d in "`$HOME"/.local/share/swift-toolchains/*/usr/bin; do
    [ -d "`$d" ] && export PATH="`$d:`$PATH"
done
cd '$wslPath'
SCRATCH="`$HOME/.cache/dconn-wsl-build"
swift --version
swift build --scratch-path "`$SCRATCH" --product DConnCore
swift build --scratch-path "`$SCRATCH"
swift test --scratch-path "`$SCRATCH" --filter DConnIdentityTests
swift run --scratch-path "`$SCRATCH" DConnApp
"@ -replace "`r`n", "`n"
        $runB64 = [Convert]::ToBase64String($utf8NoBom.GetBytes($wslRunScript))
        wsl -d Ubuntu -- bash -c "echo $runB64 | base64 -d | bash"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        python scripts/verify_vectors.py
        exit $LASTEXITCODE
    }
}

# Option 2: Native Windows checks (requires Smart App Control not blocking unsigned SwiftDriver.dll + Windows SDK)
$ciPolicy = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -ErrorAction SilentlyContinue
if ($ciPolicy -and $ciPolicy.VerifiedAndReputablePolicyState -eq 1) {
    Write-Host ""
    Write-Host "[BLOCKED] Windows 11 Smart App Control is ON (VerifiedAndReputablePolicyState = 1)." -ForegroundColor Red
    Write-Host "Windows blocks unsigned Swift toolchain DLLs (SwiftDriver.dll, Error 0xc0e90002)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Recommended (keeps Smart App Control ON): Run in Administrator PowerShell:" -ForegroundColor Cyan
    Write-Host "  wsl --install -d Ubuntu"
    Write-Host "Then install Swift 6 inside Ubuntu and re-run this script, OR push to GitHub to run .github/workflows/windows.yml & macos.yml."
    Write-Host ""
    Write-Host "Still running independent Python cryptographic & boundary verification..." -ForegroundColor Green
    python scripts/verify_vectors.py
    exit 1
}

$winSdkInclude = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\Include" -ErrorAction SilentlyContinue
if (-not $winSdkInclude) {
    Write-Host "[BLOCKED] Windows 10/11 SDK headers (Windows Kits\10\Include) are not installed." -ForegroundColor Red
    Write-Host "Run in Administrator PowerShell: winget install --id Microsoft.WindowsSDK.10.0.26100 -e --source winget"
    exit 1
}

$swiftCmd = Get-Command swift -ErrorAction SilentlyContinue
if (-not $swiftCmd) {
    Write-Host "[BLOCKED] Swift toolchain not found on PATH." -ForegroundColor Red
    exit 1
}

# Initialize VS Build Tools x64 environment if cl.exe is not already on PATH
if (-not (Get-Command cl -ErrorAction SilentlyContinue)) {
    $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vsWhere) {
        $vsPath = & $vsWhere -latest -products * -property installationPath
        $devCmd = Join-Path $vsPath "Common7\Tools\VsDevCmd.bat"
        if (Test-Path $devCmd) {
            cmd /c "`"$devCmd`" -arch=x64 -no_logo && set" | ForEach-Object {
                if ($_ -match "^([^=]+)=(.*)$") {
                    [Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
                }
            }
        }
    }
}

swift --version
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
swift build --product DConnCore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
swift test --filter DConnIdentityTests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
swift run DConnApp
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python scripts/verify_vectors.py
exit $LASTEXITCODE
