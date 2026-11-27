[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$vswhere = Join-Path ${env:ProgramFiles(x86)} `
    "Microsoft Visual Studio\Installer\vswhere.exe"

if (-not (Test-Path $vswhere))
{
    throw "Visual Studio Installer vswhere.exe was not found."
}

$installation = & $vswhere `
    -latest `
    -prerelease `
    -products * `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath

if ([string]::IsNullOrWhiteSpace($installation))
{
    throw "Visual Studio C++ x64 build tools were not found."
}

$installation = $installation.TrimEnd("\") + "\"
$env:VSINSTALLDIR = $installation

$module = Join-Path $installation `
    "Common7\Tools\Microsoft.VisualStudio.DevShell.dll"

if (-not (Test-Path $module))
{
    throw "Visual Studio developer-shell module was not found: $module"
}

Import-Module $module -Force

Enter-VsDevShell `
    -VsInstallPath $installation.TrimEnd("\") `
    -SkipAutomaticLocation `
    -DevCmdArguments "-arch=x64 -host_arch=x64"

# NativeAOT's .NET 7 tooling is sensitive to this trailing slash.
$env:VSINSTALLDIR = $installation

if ($null -eq (Get-Command link.exe -ErrorAction SilentlyContinue))
{
    throw "Microsoft x64 link.exe was not placed on PATH."
}

if ($null -eq (Get-Command lib.exe -ErrorAction SilentlyContinue))
{
    throw "Microsoft x64 lib.exe was not placed on PATH."
}

if ([string]::IsNullOrWhiteSpace($env:LIB))
{
    throw "Visual Studio developer environment did not initialize LIB."
}

if ([string]::IsNullOrWhiteSpace($env:INCLUDE))
{
    throw "Visual Studio developer environment did not initialize INCLUDE."
}

Write-Host "Visual Studio x64 developer environment loaded."
Write-Host "  VSINSTALLDIR: $env:VSINSTALLDIR"
Write-Host "  link.exe    : $((Get-Command link.exe).Source)"
Write-Host "  lib.exe     : $((Get-Command lib.exe).Source)"
