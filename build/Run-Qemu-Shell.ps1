[CmdletBinding()]
param(
    [string]$Qemu = "qemu-system-x86_64.exe",
    [string]$OvmfCode = "C:\Program Files\qemu\share\edk2-x86_64-code.fd",
    [string]$Disk = "",
    [ValidateRange(1, 16)]
    [int]$ProcessorCount = 1,
    [ValidateSet("tcg", "whpx")]
    [string]$Accelerator = "tcg",
    [switch]$NoUsb,
    [switch]$EnableAudio,
    [switch]$EnableExperimentalSmp,
    [switch]$ExitOnGuestReset
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-WritableVhdx {
    param([Parameter(Mandatory)] [string]$Path)
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Persistent Fusion OS data disk not found: $fullPath. Run .\build\Format-DefenderDisk.ps1 -Force."
    }
    $item = Get-Item -LiteralPath $fullPath
    if (($item.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) {
        throw "Persistent Fusion OS data disk is read-only: $fullPath"
    }
    try {
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $stream.Dispose()
    } catch {
        throw "Persistent Fusion OS data disk cannot be opened read/write (it may still be mounted by Windows or locked by another VM): $fullPath. $($_.Exception.Message)"
    }
    return $fullPath
}

$root = Split-Path -Parent $PSScriptRoot
$esp = Join-Path $root "artifacts\esp"
$efi = Join-Path $esp "EFI\BOOT\BOOTX64.EFI"
$reports = Join-Path $root "artifacts\reports"
$debugLog = Join-Path $reports "qemu-debugcon.log"
$qemuLog = Join-Path $reports "qemu-diagnostics.log"
New-Item -ItemType Directory -Force -Path $reports | Out-Null
Remove-Item -LiteralPath $debugLog, $qemuLog -Force -ErrorAction SilentlyContinue

if (-not (Test-Path -LiteralPath $efi))
{
    throw "BOOTX64.EFI not found. Run Build-FirstBoot.ps1 first."
}
if (-not (Test-Path -LiteralPath $OvmfCode))
{
    throw "OVMF firmware not found: $OvmfCode"
}
if ($null -eq (Get-Command $Qemu -ErrorAction SilentlyContinue))
{
    throw "QEMU executable not found: $Qemu"
}
if ([string]::IsNullOrWhiteSpace($Disk))
{
    $Disk = Join-Path $root "artifacts\DefenderOS-FirstBoot.vhdx"
}
$Disk = Assert-WritableVhdx -Path $Disk
if ($ProcessorCount -gt 1 -and -not $EnableExperimentalSmp)
{
    throw "ProcessorCount greater than 1 enters the experimental NativeAOT AP bootstrap. Use -EnableExperimentalSmp explicitly, or use the stable default ProcessorCount=1 desktop profile."
}

$cpuTopology = "$ProcessorCount,sockets=1,cores=$ProcessorCount,threads=1"
$acceleratorArgument = if ($Accelerator -eq "tcg")
{
    if ($ProcessorCount -eq 1) { "tcg,thread=single" } else { "tcg,thread=multi" }
}
else
{
    $Accelerator
}

$qemuArguments = @(
    '-machine', 'q35'
    '-accel', $acceleratorArgument
    '-m', '256M'
    '-smp', $cpuTopology
    '-cpu', 'qemu64,+nx,+rdrand,+rdseed'
    '-display', 'gtk'
    '-parallel', 'none'
    '-drive', "if=pflash,format=raw,readonly=on,file=$OvmfCode"
    '-drive', "format=raw,file=fat:rw:$esp"
    '-drive', "if=none,id=defenderdisk,format=vhdx,file=$Disk,cache=writeback,aio=threads,snapshot=off,werror=stop,rerror=stop"
    '-device', 'virtio-blk-pci,drive=defenderdisk,disable-modern=on'
    '-serial', 'none'
    '-debugcon', "file:$debugLog"
    '-global', 'isa-debugcon.iobase=0xe9'
    '-d', 'guest_errors,cpu_reset'
    '-D', $qemuLog
    '-no-shutdown'
)

# Use a standard Intel 82540EM/E1000 adapter with QEMU user-mode networking.
# Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, and DNS remain wire-compatible
# with ordinary Windows, Linux, macOS, and Android hosts. The user backend
# provides DHCP, DNS forwarding, NAT, and outbound TCP/UDP without requiring
# administrator-only TAP/bridge configuration.
$qemuArguments += @(
    '-netdev', 'user,id=defendernet,ipv4=on,ipv6=on'
    '-device', 'e1000,netdev=defendernet,mac=52:54:00:12:34:56'
    '-rtc', 'base=utc,clock=host'
)

# Expose an xHCI controller by default so the HAL and USB service can
# inventory a modern host controller. Device enumeration remains disabled in
# the kernel until the bounded xHCI command/event-ring driver is certified.
if (-not $NoUsb)
{
    $qemuArguments += @('-device', 'qemu-xhci,id=defenderxhci')
}

# Intel HDA is opt-in because the current operational audio path is the PC
# speaker. The HAL inventories HDA immediately; PCM playback remains behind
# the Ring-3 audiod milestone.
if ($EnableAudio)
{
    $qemuArguments += @(
        '-audiodev', 'dsound,id=defenderaudio'
        '-device', 'ich9-intel-hda'
        '-device', 'hda-duplex,audiodev=defenderaudio'
    )
}

if ($ExitOnGuestReset)
{
    $qemuArguments += '-no-reboot'
}

Write-Host "QEMU profile       : $(if ($ProcessorCount -eq 1) { 'stable BSP desktop with VHDX' } else { 'experimental SMP diagnostic with VHDX' })"
Write-Host "Processors         : $ProcessorCount"
Write-Host "Accelerator        : $acceleratorArgument"
Write-Host "Exit on guest reset: $($ExitOnGuestReset.IsPresent)"
Write-Host "Network            : mandatory E1000 + QEMU dual-stack NAT/DHCP/DNS"
Write-Host "Data disk          : $Disk"
Write-Host "Persistence mode   : writable VHDX + guest flush barriers"
Write-Host "USB controller     : $(if ($NoUsb) { 'disabled' } else { 'QEMU xHCI inventory device' })"
Write-Host "Audio device       : $(if ($EnableAudio) { 'Intel HDA inventory device' } else { 'PC speaker only' })"
Write-Host "Debug console      : $debugLog"
Write-Host "QEMU diagnostics   : $qemuLog"

& $Qemu @qemuArguments
$exitCode = $LASTEXITCODE

if ($exitCode -ne 0)
{
    if (Test-Path -LiteralPath $debugLog)
    {
        Write-Host "`nLast kernel debug-console lines:" -ForegroundColor Yellow
        Get-Content -LiteralPath $debugLog -Tail 80 -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $qemuLog)
    {
        Write-Host "`nLast QEMU diagnostic lines:" -ForegroundColor Yellow
        Get-Content -LiteralPath $qemuLog -Tail 80 -ErrorAction SilentlyContinue
    }
    throw "QEMU exited with code $exitCode. Diagnostic logs: $debugLog and $qemuLog"
}

Write-Host "QEMU debug console: $debugLog"
Write-Host "QEMU diagnostics : $qemuLog"
