[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$run = Join-Path $PSScriptRoot "Run-Qemu.ps1"
if (-not (Test-Path -LiteralPath $run -PathType Leaf)) { throw "Run-Qemu.ps1 is missing." }
Write-Host "Starting the Fusion OS one-go browser bundle with mandatory TLS and networking." -ForegroundColor Cyan
& $run
if (-not $?) { exit 1 }
exit 0
