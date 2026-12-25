<#
.SYNOPSIS
    Launches the DConn Windows 11 Desktop GUI backed by the Swift 6 DConnCore engine in WSL 2.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    python "$PSScriptRoot\dconn_gui.py" @args
} finally {
    Pop-Location
}
