[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot

Remove-Item (Join-Path $root "artifacts") `
    -Recurse -Force -ErrorAction SilentlyContinue

Get-ChildItem (Join-Path $root "src") `
    -Directory -Recurse |
    Where-Object { $_.Name -in @("bin", "obj") } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Get-ChildItem (Join-Path $root "tools") `
    -Directory -Recurse |
    Where-Object { $_.Name -in @("bin", "obj") } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "Fusion OS build outputs removed."
