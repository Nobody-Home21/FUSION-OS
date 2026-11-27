[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)] [string]$EfiPath,
    [Parameter(Mandatory)] [string]$KernelPath,
    [ValidateSet('Vhdx','PhysicalDisk')] [string]$TargetType = 'Vhdx',
    [string]$TargetPath = '',
    [int]$DiskNumber = -1,
    [ValidateRange(8, 2048)] [int]$SizeGiB = 32,
    [ValidateSet('FAT32','NTFS')] [string]$SystemFileSystem = 'FAT32',
    [switch]$AllowStagedProvider,
    [string]$UserName = 'admin',
    [string]$DisplayName = 'Defender Administrator',
    [string]$TimeZone = 'America/New_York',
    [string]$KeyboardLayout = 'en-US',
    [string]$ConfirmErase = '',
    [switch]$LegacyBiosCompatibility,
    [switch]$ForceRecreate
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Fusion OS installation requires an elevated 64-bit PowerShell session.'
    }
}
function Assert-File([string]$Path, [string]$Name) {
    $full = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "$Name not found: $full" }
    return $full
}
function Get-FreeDriveLetter {
    $used = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
    return @('Z','Y','X','W','V','U','T','S','R','Q','P') | Where-Object { $_ -notin $used } | Select-Object -First 1
}
function Write-InstallMetadata([string]$RootPath) {
    $config = Join-Path $RootPath 'CONFIG'
    New-Item -ItemType Directory -Force -Path $config | Out-Null
    @(
        'DEFENDER-INSTALL-V1'
        "USER=$UserName"
        "DISPLAY=$DisplayName"
        "TIMEZONE=$TimeZone"
        "KEYBOARD=$KeyboardLayout"
        "FILESYSTEM=$SystemFileSystem"
        "BOOT=$(if ($LegacyBiosCompatibility) { 'UEFI+BIOS' } else { 'UEFI' })"
    ) -join "`r`n" | Set-Content -LiteralPath (Join-Path $config 'INSTALL.CFG') -Encoding ASCII
}
function Stage-DefenderPayload([string]$EfiRoot, [string]$SystemRoot) {
    $boot = Join-Path $EfiRoot 'EFI\BOOT'
    $defender = Join-Path $EfiRoot 'EFI\DEFENDER'
    New-Item -ItemType Directory -Force -Path $boot, (Join-Path $defender 'SLOT-A'), (Join-Path $defender 'SLOT-B') | Out-Null
    Copy-Item -LiteralPath $efiFull -Destination (Join-Path $boot 'BOOTX64.EFI') -Force
    Copy-Item -LiteralPath $kernelFull -Destination (Join-Path $defender 'SLOT-A\KERNEL.PKG') -Force
    Copy-Item -LiteralPath $kernelFull -Destination (Join-Path $defender 'SLOT-B\KERNEL.PKG') -Force
    New-Item -ItemType Directory -Force -Path (Join-Path $SystemRoot 'CONFIG'), (Join-Path $SystemRoot 'SYSTEM'), (Join-Path $SystemRoot 'USERS'), (Join-Path $SystemRoot 'RECOVERY') | Out-Null
    Copy-Item -LiteralPath $kernelFull -Destination (Join-Path $SystemRoot 'SYSTEM\KERNEL.PKG') -Force
    Write-InstallMetadata -RootPath $SystemRoot
    $kernelHash = (Get-FileHash -LiteralPath $kernelFull -Algorithm SHA256).Hash.ToLowerInvariant()
    "KERNEL_SHA256=$kernelHash`r`n" | Set-Content -LiteralPath (Join-Path $SystemRoot 'SYSTEM\BOOT.MAN') -Encoding ASCII
}

Assert-Administrator
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell.' }
if ($SystemFileSystem -notin @('FAT32','NTFS')) { throw 'Windows host installation supports FAT32 and NTFS only. Use New-DefenderInstallImage.sh for ext4. APFS is not a production installation target.' }
if ($SystemFileSystem -eq 'NTFS' -and -not $AllowStagedProvider) {
    throw 'NTFS is a staged interoperability provider, not a certified Fusion OS system root. Re-run with -AllowStagedProvider only for disposable provider-development media.'
}
$efiFull = Assert-File $EfiPath 'EFI loader'
$kernelFull = Assert-File $KernelPath 'Kernel package'
$root = Split-Path -Parent $PSScriptRoot
$temporaryLetters = New-Object System.Collections.Generic.List[string]
$mountedImage = $null
$disk = $null

try {
    if ($TargetType -eq 'Vhdx') {
        if ([string]::IsNullOrWhiteSpace($TargetPath)) { $TargetPath = Join-Path $root 'artifacts\DefenderOS-Installed.vhdx' }
        $TargetPath = [IO.Path]::GetFullPath($TargetPath)
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $TargetPath) | Out-Null
        if (Test-Path -LiteralPath $TargetPath) {
            if (-not $ForceRecreate) { throw "Refusing to replace existing VHDX: $TargetPath. Use -ForceRecreate and the erase phrase." }
            if ($ConfirmErase -ne 'ERASE DEFENDER VHDX') { throw 'Set -ConfirmErase "ERASE DEFENDER VHDX" for destructive recreation.' }
            Dismount-DiskImage -ImagePath $TargetPath -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $TargetPath -Force
        }
        if (-not $PSCmdlet.ShouldProcess($TargetPath, 'Create and install Fusion OS')) { return }
        if (Get-Command New-VHD -ErrorAction SilentlyContinue) {
            New-VHD -Path $TargetPath -Dynamic -SizeBytes ([int64]$SizeGiB * 1GB) | Out-Null
        } else {
            $dp = Join-Path $env:TEMP ("defender-install-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
            @("create vdisk file=`"$TargetPath`" maximum=$($SizeGiB * 1024) type=expandable", 'select vdisk file="' + $TargetPath + '"', 'attach vdisk', 'exit') | Set-Content -LiteralPath $dp -Encoding ASCII
            & "$env:SystemRoot\System32\diskpart.exe" /s $dp | Out-Host
            Remove-Item -LiteralPath $dp -Force
            if ($LASTEXITCODE -ne 0) { throw 'DiskPart VHDX creation failed.' }
        }
        Mount-DiskImage -ImagePath $TargetPath -Access ReadWrite -NoDriveLetter | Out-Null
        $mountedImage = $TargetPath
        $disk = Get-DiskImage -ImagePath $TargetPath | Get-Disk
    } else {
        if ($DiskNumber -lt 0) { throw 'PhysicalDisk target requires -DiskNumber.' }
        if ($ConfirmErase -ne "ERASE DISK $DiskNumber") { throw "Set -ConfirmErase `"ERASE DISK $DiskNumber`"." }
        $disk = Get-Disk -Number $DiskNumber
        if ($disk.IsBoot -or $disk.IsSystem) { throw 'Refusing to erase the running Windows boot/system disk.' }
        if (-not $PSCmdlet.ShouldProcess("Physical disk $DiskNumber", 'Erase and install Fusion OS')) { return }
    }

    if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
    if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
    Clear-Disk -Number $disk.Number -RemoveData -RemoveOEM -Confirm:$false
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT

    if ($LegacyBiosCompatibility) {
        New-Partition -DiskNumber $disk.Number -Size 8MB -GptType '{21686148-6449-6E6F-744E-656564454649}' | Out-Null
    }
    $efiLetter = Get-FreeDriveLetter; if (-not $efiLetter) { throw 'No drive letter is available for the EFI partition.' }
    $temporaryLetters.Add($efiLetter)
    $efiPartition = New-Partition -DiskNumber $disk.Number -Size 512MB -DriveLetter $efiLetter -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}'
    Format-Volume -Partition $efiPartition -FileSystem FAT32 -NewFileSystemLabel 'DEFENDER-EFI' -Force -Confirm:$false | Out-Null

    $recoveryLetter = Get-FreeDriveLetter; if (-not $recoveryLetter) { throw 'No drive letter is available for the recovery partition.' }
    $temporaryLetters.Add($recoveryLetter)
    $recovery = New-Partition -DiskNumber $disk.Number -Size 1GB -DriveLetter $recoveryLetter -GptType '{DE94BBA4-06D1-4D40-A16A-BFD50179D6AC}'
    Format-Volume -Partition $recovery -FileSystem FAT32 -NewFileSystemLabel 'DEFENDER-RECOVERY' -Force -Confirm:$false | Out-Null

    $systemLetter = Get-FreeDriveLetter; if (-not $systemLetter) { throw 'No drive letter is available for the system partition.' }
    $temporaryLetters.Add($systemLetter)
    if ($SystemFileSystem -eq 'FAT32' -and $disk.Size -gt 32GB) {
        # Windows' built-in FAT32 formatter is intentionally bounded. Keep the native
        # DefenderOS root below the host formatter limit and leave remaining capacity
        # unallocated for a future certified data/provider partition.
        $system = New-Partition -DiskNumber $disk.Number -Size 30GB -DriveLetter $systemLetter -GptType '{0FC63DAF-8483-4772-8E79-3D69D8477DE4}'
        Write-Warning 'FAT32 system volume is capped at 30 GiB by the Windows host formatter. Remaining disk capacity is intentionally left unallocated.'
    } else {
        $system = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $systemLetter -GptType '{0FC63DAF-8483-4772-8E79-3D69D8477DE4}'
    }
    Format-Volume -Partition $system -FileSystem $SystemFileSystem -NewFileSystemLabel 'DEFENDER-SYSTEM' -Force -Confirm:$false | Out-Null

    Stage-DefenderPayload -EfiRoot "$efiLetter`:\" -SystemRoot "$systemLetter`:\"
    Copy-Item -LiteralPath $efiFull -Destination "$recoveryLetter`:\BOOTX64.EFI" -Force
    Copy-Item -LiteralPath $kernelFull -Destination "$recoveryLetter`:\KERNEL.PKG" -Force
    @('DEFENDER-RECOVERY-V1', 'MODE=READONLY', 'ACTION=REPAIR_OR_REINSTALL') -join "`r`n" |
        Set-Content -LiteralPath "$recoveryLetter`:\RECOVERY.CFG" -Encoding ASCII

    if ($LegacyBiosCompatibility) {
        Write-Warning 'The GPT BIOS boot partition is reserved, but a verified Limine deployment must still be applied with Build-DefenderHybridMedia.ps1.'
    }
    Write-Host "Fusion OS payload staged to $($disk.FriendlyName) using $SystemFileSystem."
    if ($SystemFileSystem -eq 'NTFS') { Write-Warning 'This image is for NTFS provider development; Fusion OS cannot use NTFS as a certified system root in v0.46.' }
    Write-Host 'UEFI hard-disk boot payload is present and ready to boot.'
}
finally {
    foreach ($letter in $temporaryLetters) {
        try { Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue | Remove-PartitionAccessPath -AccessPath "$letter`:" -ErrorAction SilentlyContinue } catch { }
    }
    if ($mountedImage) { Dismount-DiskImage -ImagePath $mountedImage -ErrorAction SilentlyContinue }
}
