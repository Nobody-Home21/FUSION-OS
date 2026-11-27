[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateRange(256, 4096)]
    [int]$SizeMiB = 512,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$TrustKeyPath,

    [switch]$ForceDiskPart,

    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$efi = Join-Path $root 'artifacts\esp\EFI\BOOT\BOOTX64.EFI'
$kernel = Join-Path $root 'artifacts\esp\EFI\DEFENDER\DefenderKernel.dki'
$splash = Join-Path $root 'artifacts\esp\EFI\DEFENDER\FusionSplash.dfs'
$disk = Join-Path $root 'artifacts\DefenderOS-FirstBoot.vhdx'

if (-not (Test-Path -LiteralPath $efi -PathType Leaf) -or
    -not (Test-Path -LiteralPath $kernel -PathType Leaf) -or
    -not (Test-Path -LiteralPath $splash -PathType Leaf)) {
    throw 'Build artifacts are missing. Run .\build\Build-FirstBoot.ps1 before formatting the Fusion OS disk.'
}

$approved = $Force -or $PSCmdlet.ShouldProcess(
    $disk,
    'Recreate the VHDX, initialize GPT, format FAT32, install boot files, and create the Fusion OS folder structure')
if (-not $approved) { return }

& (Join-Path $PSScriptRoot 'Create-Vhdx.ps1') `
    -EfiPath $efi `
    -KernelPath $kernel `
    -SplashImagePath $splash `
    -SizeMiB $SizeMiB `
    -TrustKeyPath $TrustKeyPath `
    -ForceDiskPart:$ForceDiskPart `
    -ForceRecreate

Write-Host ''
Write-Host 'Fusion OS FAT32 disk initialized and ready for automatic boot-time mounting:'
Write-Host "  $disk"
