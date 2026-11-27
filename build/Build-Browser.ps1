[CmdletBinding()]
param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",

    [switch]$RecreateVhdx,
    [switch]$UpdateInstalledVhdx,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$TrustKeyPath,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$UniversalRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$DefenderBasicDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$AvRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$FirmwareDirectory,

    [string]$ChromeHeadlessShellArchive,

    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$ChromeHeadlessShellSha256 = '',

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeHeadlessShellDirectory,

    [string]$ChromeHeadlessShellVersion = '151.0.7922.47',

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeLinuxSysroot,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeFontDirectory,

    [switch]$DownloadChromeHeadlessShell,
    [switch]$EnableClassicRecoveryShell,
    [switch]$NoRunQemu
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$build = Join-Path $PSScriptRoot "Build-FirstBoot.ps1"
if (-not (Test-Path -LiteralPath $build -PathType Leaf)) {
    throw "Build-FirstBoot.ps1 is missing."
}

$archiveSpecified = -not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellArchive)
$archiveAvailable = $archiveSpecified -and (Test-Path -LiteralPath $ChromeHeadlessShellArchive -PathType Leaf)
$useDownload = [bool]$DownloadChromeHeadlessShell

if ($archiveSpecified -and -not $archiveAvailable) {
    throw "The explicitly supplied Chrome Headless Shell archive was not found: $ChromeHeadlessShellArchive"
}

$buildParameters = @{
    Configuration = $Configuration
    BuildVhdx = $true
    EnableClassicRecoveryShell = $EnableClassicRecoveryShell
    ChromeHeadlessShellVersion = $ChromeHeadlessShellVersion
}
if ($RecreateVhdx) { $buildParameters.RecreateVhdx = $true }
if ($UpdateInstalledVhdx) { $buildParameters.UpdateInstalledVhdx = $true }
if (-not [string]::IsNullOrWhiteSpace($TrustKeyPath)) { $buildParameters.TrustKeyPath = $TrustKeyPath }
if (-not [string]::IsNullOrWhiteSpace($UniversalRuntimeDirectory)) { $buildParameters.UniversalRuntimeDirectory = $UniversalRuntimeDirectory }
if (-not [string]::IsNullOrWhiteSpace($DefenderBasicDirectory)) { $buildParameters.DefenderBasicDirectory = $DefenderBasicDirectory }
if (-not [string]::IsNullOrWhiteSpace($AvRuntimeDirectory)) { $buildParameters.AvRuntimeDirectory = $AvRuntimeDirectory }
if (-not [string]::IsNullOrWhiteSpace($FirmwareDirectory)) { $buildParameters.FirmwareDirectory = $FirmwareDirectory }
if ($archiveAvailable) {
    $buildParameters.ChromeHeadlessShellArchive = [IO.Path]::GetFullPath($ChromeHeadlessShellArchive)
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellSha256)) {
    $buildParameters.ChromeHeadlessShellSha256 = $ChromeHeadlessShellSha256
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellDirectory)) {
    $buildParameters.ChromeHeadlessShellDirectory = $ChromeHeadlessShellDirectory
}
if (-not [string]::IsNullOrWhiteSpace($ChromeLinuxSysroot)) {
    $buildParameters.ChromeLinuxSysroot = $ChromeLinuxSysroot
}
if (-not [string]::IsNullOrWhiteSpace($ChromeFontDirectory)) {
    $buildParameters.ChromeFontDirectory = $ChromeFontDirectory
}
if ($useDownload) { $buildParameters.DownloadChromeHeadlessShell = $true }

Write-Host "Building Fusion OS with the authenticated Windows host browser broker, isolated QEMU forwarding, downloads, and TLS 1.2/1.3." -ForegroundColor Cyan
& $build @buildParameters

if (-not $NoRunQemu) {
    $root = Split-Path -Parent $PSScriptRoot
    $disk = Join-Path $root 'artifacts\DefenderOS-FirstBoot.vhdx'
    if (-not (Test-Path -LiteralPath $disk -PathType Leaf)) {
        throw "The browser build completed, but the installed Fusion OS VHDX was not produced: $disk"
    }

    $runQemu = Join-Path $PSScriptRoot 'Run-Qemu.ps1'
    if (-not (Test-Path -LiteralPath $runQemu -PathType Leaf)) {
        throw "The browser build completed, but Run-Qemu.ps1 is missing: $runQemu"
    }

    Write-Host ''
    Write-Host 'Build and installed-system refresh completed successfully.' -ForegroundColor Green
    Write-Host 'Starting QEMU with the completed VHDX...' -ForegroundColor Cyan
    & $runQemu -SkipBuild
}
else {
    Write-Host 'Build completed. QEMU launch was skipped because -NoRunQemu was specified.' -ForegroundColor Yellow
}
