<#
.SYNOPSIS
    Builds the Windows WinRT BLE host (when .NET 8 SDK is present) and launches
    the native Kotlin Compose Desktop DConn application (`:windowsApp:run`).
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$WinBleProj = Join-Path $RepoRoot "kmp\windows-ble-host\windows-ble-host.csproj"
$KmpDir = Join-Path $RepoRoot "kmp"

$dotnet = @("C:\Program Files\dotnet\dotnet.exe", "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe") |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1

if ($dotnet -and (Test-Path $WinBleProj)) {
    Write-Host "Building windows-ble-host (Release)..." -ForegroundColor Cyan
    & $dotnet build $WinBleProj -c Release --nologo -v minimal
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "windows-ble-host build returned exit code $LASTEXITCODE; continuing with capability fail-closed guard."
    }
}

Write-Host "Launching DConn Compose Desktop (:windowsApp:run)..." -ForegroundColor Cyan
Set-Location $KmpDir
& .\gradlew.bat :windowsApp:run --no-daemon
exit $LASTEXITCODE
