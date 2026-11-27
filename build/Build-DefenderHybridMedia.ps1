[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$EfiPath,
    [Parameter(Mandatory)] [string]$KernelPath,
    [Parameter(Mandatory)] [string]$LimineDirectory,
    [string]$OutputDirectory = '',
    [switch]$CreateIso
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $root 'artifacts\installer-media' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$efi = [IO.Path]::GetFullPath($EfiPath); $kernel = [IO.Path]::GetFullPath($KernelPath); $limine = [IO.Path]::GetFullPath($LimineDirectory)
foreach ($file in @($efi,$kernel)) { if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required file not found: $file" } }
$pin = Join-Path $limine 'DEFENDER_SOURCE_PIN.json'
if (-not (Test-Path -LiteralPath $pin -PathType Leaf)) { throw 'Limine source pin is missing. Run ports\boot\limine\Stage-Limine.ps1 first.' }
$stage = Join-Path $OutputDirectory 'root'
Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'EFI\BOOT'), (Join-Path $stage 'EFI\DEFENDER\SLOT-A'), (Join-Path $stage 'boot') | Out-Null
Copy-Item -LiteralPath $efi -Destination (Join-Path $stage 'EFI\BOOT\BOOTX64.EFI') -Force
Copy-Item -LiteralPath $kernel -Destination (Join-Path $stage 'EFI\DEFENDER\SLOT-A\KERNEL.PKG') -Force
Copy-Item -LiteralPath $kernel -Destination (Join-Path $stage 'boot\KERNEL.PKG') -Force
$hash = (Get-FileHash -LiteralPath $kernel -Algorithm SHA256).Hash.ToLowerInvariant()
@(
    'timeout: 5'
    '/DefenderOS'
    '    protocol: limine'
    '    path: boot():/boot/KERNEL.PKG'
) | Set-Content -LiteralPath (Join-Path $stage 'limine.conf') -Encoding ASCII
@("KERNEL_SHA256=$hash", 'BOOT_POLICY=HYBRID-UEFI-BIOS') | Set-Content -LiteralPath (Join-Path $stage 'DEFENDER.MAN') -Encoding ASCII
Copy-Item -LiteralPath $pin -Destination (Join-Path $stage 'LIMINE_PIN.json') -Force
if ($CreateIso) {
    $xorriso = Get-Command xorriso -ErrorAction SilentlyContinue
    if (-not $xorriso) { throw 'xorriso is required to build a bootable hybrid ISO.' }
    $biosCd = Join-Path $limine 'limine-bios-cd.bin'; $uefiCd = Join-Path $limine 'limine-uefi-cd.bin'
    if (-not (Test-Path $biosCd) -or -not (Test-Path $uefiCd)) { throw 'Built Limine BIOS/UEFI CD images were not found.' }
    Copy-Item $biosCd,$uefiCd -Destination $stage -Force
    $iso = Join-Path $OutputDirectory 'DefenderOS-v046-Installer.iso'
    & $xorriso.Source -as mkisofs -b limine-bios-cd.bin -no-emul-boot -boot-load-size 4 -boot-info-table --efi-boot limine-uefi-cd.bin -efi-boot-part --efi-boot-image --protective-msdos-label $stage -o $iso
    if ($LASTEXITCODE -ne 0) { throw 'xorriso failed to create the hybrid installer ISO.' }
    Write-Host "Hybrid installer ISO created: $iso"
} else {
    Write-Host "Hybrid media staging directory created: $stage"
}
