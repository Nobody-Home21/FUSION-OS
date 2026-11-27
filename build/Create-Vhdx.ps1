[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$EfiPath,

    [Parameter(Mandatory)]
    [string]$KernelPath,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$SplashImagePath,

    [string]$OutputPath = "",

    [ValidateRange(256, 32768)]
    [int]$SizeMiB = 2048,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$TrustKeyPath,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$NativeApplicationsDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$DefenderBasicDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$MediaRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$TlsRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$BrowserBrokerConfigPath,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$AvRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$UniversalRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$FirmwareDirectory,

    [switch]$ForceDiskPart,

    [switch]$ForceRecreate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'TlsPayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'UniversalRuntimeIntegrity.ps1')
. (Join-Path $PSScriptRoot 'DefenderBasicPayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')
. (Join-Path $PSScriptRoot 'FirmwarePayloadIntegrity.ps1')

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'VHDX creation requires an elevated 64-bit PowerShell session.'
    }
}

function Invoke-DiskPartChecked {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]]$Commands,
        [Parameter(Mandatory)] [string]$Operation
    )

    $scriptPath = Join-Path $env:TEMP ("DefenderOS-DiskPart-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
    $logPath = "$scriptPath.log"
    try {
        ($Commands + 'exit') | Set-Content -LiteralPath $scriptPath -Encoding ASCII
        $output = & "$env:SystemRoot\System32\diskpart.exe" /s $scriptPath 2>&1
        $exitCode = $LASTEXITCODE
        $text = ($output | Out-String).Trim()
        $text | Set-Content -LiteralPath $logPath -Encoding UTF8

        if ($text) { Write-Host $text }

        $failed = $exitCode -ne 0 -or $text -match '(?im)^\s*(DiskPart has encountered an error|Virtual Disk Service error|The operation failed|Access is denied|The parameter is incorrect|The system cannot find|There is not enough usable space)'
        if ($failed) {
            throw @"
DiskPart failed during: $Operation
Exit code: $exitCode
Script: $scriptPath
Log: $logPath

Commands:
$($Commands -join [Environment]::NewLine)

DiskPart output:
$text
"@
        }
    }
    finally {
        Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $logPath) {
            Write-Verbose "DiskPart log retained at $logPath"
        }
    }
}


function Get-DefenderFat32AllocationUnitSize {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateRange(256, 32768)]
        [int]$VolumeSizeMiB
    )

    # Select an allocation unit compatible with the requested capacity while
    # keeping the data-cluster count safely within the FAT32 range.
    if ($VolumeSizeMiB -ge 4096) { return 32768 }
    if ($VolumeSizeMiB -ge 2048) { return 16384 }
    if ($VolumeSizeMiB -ge 1024) { return 8192 }
    if ($VolumeSizeMiB -ge 512)  { return 4096 }
    return 2048
}

function Format-DefenderFat32Volume {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $partition,
        [Parameter(Mandatory)] [int]$PreferredAllocationUnitSize
    )

    $supported = @(32768, 16384, 8192, 4096, 2048, 1024, 512)
    $candidates = @($supported | Where-Object { $_ -le $PreferredAllocationUnitSize })
    $lastError = $null

    foreach ($allocationUnitSize in $candidates) {
        try {
            Write-Host ("Formatting FAT32 with {0}-byte allocation units..." -f $allocationUnitSize)
            Format-Volume -Partition $partition -FileSystem FAT32 -AllocationUnitSize $allocationUnitSize -NewFileSystemLabel 'DEFENDER' -Confirm:$false -Force -ErrorAction Stop | Out-Null
            return $allocationUnitSize
        }
        catch {
            $lastError = $_
            Write-Warning ("FAT32 allocation unit {0} was rejected; trying the next supported size. {1}" -f $allocationUnitSize, $_.Exception.Message)
        }
    }

    if ($lastError) { throw $lastError }
    throw 'No supported FAT32 allocation unit size was available.'
}

function Dismount-DefenderImage {
    param([Parameter(Mandatory)] [string]$ImagePath)

    try {
        if (Get-Command Dismount-DiskImage -ErrorAction SilentlyContinue) {
            Dismount-DiskImage -ImagePath $ImagePath -ErrorAction SilentlyContinue
        }
    } catch { }

    try {
        Invoke-DiskPartChecked -Operation 'stale VHDX detach' -Commands @(
            "select vdisk file=`"$ImagePath`"",
            'detach vdisk noerr'
        )
    } catch {
        Write-Verbose $_.Exception.Message
    }
}

Assert-Administrator

if (-not [Environment]::Is64BitProcess) {
    throw 'Run this script from 64-bit PowerShell, not SysWOW64 PowerShell.'
}

$root = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $root 'artifacts'
$vhdFullPath = if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    [IO.Path]::GetFullPath((Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx'))
} else {
    [IO.Path]::GetFullPath($OutputPath)
}
$efiFullPath = [IO.Path]::GetFullPath($EfiPath)
$kernelFullPath = [IO.Path]::GetFullPath($KernelPath)
$splashFullPath = if ([string]::IsNullOrWhiteSpace($SplashImagePath)) { $null } else { [IO.Path]::GetFullPath($SplashImagePath) }
$nativeApplicationsFullPath = if ($NativeApplicationsDirectory) {
    [IO.Path]::GetFullPath($NativeApplicationsDirectory)
} else { $null }
$defenderBasicFullPath = if ($DefenderBasicDirectory) {
    [IO.Path]::GetFullPath($DefenderBasicDirectory)
} else { $null }
$mediaRuntimeFullPath = if ($MediaRuntimeDirectory) {
    [IO.Path]::GetFullPath($MediaRuntimeDirectory)
} else { $null }
$tlsRuntimeFullPath = if ($TlsRuntimeDirectory) {
    [IO.Path]::GetFullPath($TlsRuntimeDirectory)
} else { $null }
$browserBrokerConfigFullPath = if ($BrowserBrokerConfigPath) {
    [IO.Path]::GetFullPath($BrowserBrokerConfigPath)
} else { $null }
$avRuntimeFullPath = if ($AvRuntimeDirectory) {
    [IO.Path]::GetFullPath($AvRuntimeDirectory)
} else { $null }
$avRuntimePayload = if ($avRuntimeFullPath) {
    Get-DefenderAvRuntimeManifest -RuntimeDirectory $avRuntimeFullPath -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs')
} else { $null }
$universalRuntimeFullPath = if ($UniversalRuntimeDirectory) {
    [IO.Path]::GetFullPath($UniversalRuntimeDirectory)
} else { $null }
if ($universalRuntimeFullPath) {
    $null = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $universalRuntimeFullPath
}
$defenderBasicPayload = if ($defenderBasicFullPath) {
    Get-DefenderBasicPayloadManifest -PayloadDirectory $defenderBasicFullPath
} else { $null }
$firmwareFullPath = if ($FirmwareDirectory) {
    [IO.Path]::GetFullPath($FirmwareDirectory)
} else { $null }
$firmwarePayload = if ($firmwareFullPath) {
    Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $firmwareFullPath `
        -BootPinsPath (Join-Path $root 'src\Defender.Boot\FirmwareTrustPins.Generated.cs') `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\FirmwarePayloadPins.Generated.cs')
} else { $null }

New-Item -ItemType Directory -Force -Path $artifacts | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $vhdFullPath) | Out-Null

if (-not (Test-Path -LiteralPath $efiFullPath -PathType Leaf)) {
    throw "EFI image not found: $efiFullPath"
}
if (-not (Test-Path -LiteralPath $kernelFullPath -PathType Leaf)) {
    throw "Kernel package not found: $kernelFullPath"
}
if ($splashFullPath -and -not (Test-Path -LiteralPath $splashFullPath -PathType Leaf)) {
    throw "Splash image not found: $splashFullPath"
}

$usedLetters = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
$driveLetter = @('Z','Y','W','V','U','T','S','R','Q','P') | Where-Object { $_ -notin $usedLetters } | Select-Object -First 1
if (-not $driveLetter) {
    throw 'No unused temporary drive letter is available.'
}

if (Test-Path -LiteralPath $vhdFullPath -PathType Leaf) {
    if (-not $ForceRecreate) {
        throw "Refusing to overwrite persistent Fusion OS disk: $vhdFullPath. Use -ForceRecreate only for an intentional clean rebuild."
    }
    Dismount-DefenderImage -ImagePath $vhdFullPath
    Remove-Item -LiteralPath $vhdFullPath -Force
}

$createdWithNewVhd = $false
$mounted = $false
$creationCompleted = $false
try {
    if (-not $ForceDiskPart -and (Get-Command New-VHD -ErrorAction SilentlyContinue)) {
        Write-Host 'Creating VHDX with Hyper-V New-VHD...'
        New-VHD -Path $vhdFullPath -Dynamic -SizeBytes ([int64]$SizeMiB * 1024 * 1024) | Out-Null
        $createdWithNewVhd = $true
    } else {
        Write-Host 'Creating VHDX with DiskPart fallback...'
        Invoke-DiskPartChecked -Operation 'VHDX creation' -Commands @(
            "create vdisk file=`"$vhdFullPath`" maximum=$SizeMiB type=expandable"
        )
    }

    if (-not (Test-Path -LiteralPath $vhdFullPath -PathType Leaf)) {
        throw "VHDX file was not created: $vhdFullPath"
    }

    if (Get-Command Mount-DiskImage -ErrorAction SilentlyContinue) {
        Write-Host 'Mounting VHDX with Storage cmdlets...'
        Mount-DiskImage -ImagePath $vhdFullPath -Access ReadWrite -NoDriveLetter | Out-Null
        $mounted = $true

        $diskImage = Get-DiskImage -ImagePath $vhdFullPath
        $disk = $diskImage | Get-Disk
        if (-not $disk) { throw 'Mounted VHDX did not resolve to a Windows disk object.' }

        if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
        if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
        Clear-Disk -Number $disk.Number -RemoveData -RemoveOEM -Confirm:$false -ErrorAction SilentlyContinue
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT

        $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $driveLetter -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}'
        $preferredAllocationUnitSize = Get-DefenderFat32AllocationUnitSize -VolumeSizeMiB $SizeMiB
        $actualAllocationUnitSize = Format-DefenderFat32Volume -Partition $partition -PreferredAllocationUnitSize $preferredAllocationUnitSize
        Write-Host ("FAT32 volume formatted with {0}-byte allocation units." -f $actualAllocationUnitSize)
    } else {
        Write-Host 'Storage cmdlets unavailable; mounting and partitioning with DiskPart...'
        $preferredAllocationUnitSize = Get-DefenderFat32AllocationUnitSize -VolumeSizeMiB $SizeMiB
        $diskPartFormatCommand = 'format quick fs=fat32 unit={0} label=DEFENDER' -f $preferredAllocationUnitSize
        Invoke-DiskPartChecked -Operation 'VHDX attach and GPT/EFI partition creation' -Commands @(
            "select vdisk file=`"$vhdFullPath`"",
            'attach vdisk',
            'online disk noerr',
            'attributes disk clear readonly noerr',
            'convert gpt',
            'create partition efi',
            $diskPartFormatCommand,
            "assign letter=$driveLetter"
        )
        $mounted = $true
    }

    $volumePath = "$driveLetter`:\"
    for ($attempt = 0; $attempt -lt 40 -and -not (Test-Path -LiteralPath $volumePath); $attempt++) {
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Path -LiteralPath $volumePath)) {
        throw "The mounted EFI volume $volumePath did not become available."
    }

    $bootPath = Join-Path $volumePath 'EFI\BOOT'
    $defenderPath = Join-Path $volumePath 'EFI\DEFENDER'
    New-Item -ItemType Directory -Force -Path $bootPath | Out-Null
    New-Item -ItemType Directory -Force -Path $defenderPath | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $defenderPath 'SLOT-A') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $defenderPath 'SLOT-B') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $defenderPath 'FIRMWARE') | Out-Null

    # Create the first stable DefenderOS filesystem layout. Directory names are
    # intentionally FAT 8.3 compatible because the freestanding kernel does not
    # yet consume VFAT long-file-name entries.
    $systemFolders = @(
        'CONFIG',
        'CONFIG\SSH',
        'CONFIG\SECURITY',
        'CONFIG\CERTS',
        'SYSTEM',
        'SYSTEM\BIN',
        'SYSTEM\DRIVERS',
        'SYSTEM\LIB',
        'SYSTEM\CODECS',
        'SYSTEM\CODECS\DEFENDER',
        'SYSTEM\BROWSER',
        'SYSTEM\LOGS',
        'SYSTEM\SERVICES',
        'SYSTEM\SVC',
        'SYSTEM\RUNTIME',
        'SYSTEM\RUNTIME\LINUX',
        'SYSTEM\FIRMWARE',
        'SYSTEM\TRUST',
        'SYSTEM\UPDATE',
        'PROGRAMS',
        'PROGRAMS\COMPAT',
        'PROGRAMS\COMPAT\WINDOWS',
        'PROGRAMS\COMPAT\LINUX',
        'PROGRAMS\COMPAT\LINUX\PROBES',
        'PROGRAMS\COMPAT\LINUX\NETTOOLS',
        'PROGRAMS\COMPAT\ANDROID',
        'PROGRAMS\COMPAT\MAC',
        'PACKAGES',
        'PACKAGES\INBOX',
        'PACKAGES\STAGING',
        'PACKAGES\DRIVERS',
        'PACKAGES\FOREIGN',
        'PACKAGES\QUARANT',
        'USERS',
        'USERS\DEFAULT',
        'USERS\DEFAULT\DESKTOP',
        'USERS\DEFAULT\DOCUMENTS',
        'USERS\DEFAULT\PICTURES',
        'USERS\DEFAULT\MUSIC',
        'USERS\DEFAULT\DOWNLOADS',
        'USERS\DEFAULT\APPDATA',
        'USERS\DEFAULT\APPDATA\LOCAL',
        'USERS\DEFAULT\APPDATA\ROAMING',
        'USERS\DEFAULT\STARTMENU',
        'USERS\DEFAULT\STARTMENU\PROGRAMS',
        'USERS\DEFAULT\STARTMENU\GAMES',
        'USERS\DEFAULT\STARTMENU\CONTROL',
        'USERS\DEFAULT\STARTMENU\STARTUP',
        'USERS\ADMIN',
        'USERS\ADMIN\DESKTOP',
        'USERS\ADMIN\DOCUMENTS',
        'USERS\ADMIN\PICTURES',
        'USERS\ADMIN\MUSIC',
        'USERS\ADMIN\DOWNLOADS',
        'USERS\ADMIN\APPDATA',
        'USERS\ADMIN\APPDATA\LOCAL',
        'USERS\ADMIN\APPDATA\ROAMING',
        'USERS\ADMIN\STARTMENU',
        'USERS\ADMIN\STARTMENU\PROGRAMS',
        'USERS\ADMIN\STARTMENU\GAMES',
        'USERS\ADMIN\STARTMENU\CONTROL',
        'USERS\ADMIN\STARTMENU\STARTUP',
        'PUBLIC',
        'PUBLIC\DESKTOP',
        'PUBLIC\DOCS',
        'PROGRAMDATA',
        'PROGRAMDATA\COMPAT',
        'PROGRAMDATA\COMPAT\ROOT',
        'SHARES',
        'SHARES\PUBLIC',
        'SPOOL',
        'SPOOL\CUPS',
        'MEDIA',
        'MEDIA\IMAGES',
        'MEDIA\MUSIC',
        'MEDIA\VIDEO',
        'FONTS',
        'RECYCLE',
        'RECYCLE\ADMIN',
        'TEMP',
        'TEMP\SHM'
    )
    # Account records use stable numeric profile slots. The display name can
    # change without requiring a FAT directory rename, which is important until
    # the kernel gains transactional directory allocation and VFAT long names.
    foreach ($profile in 1..7) {
        $systemFolders += @(
            "USERS\USER$profile",
            "USERS\USER$profile\DESKTOP",
            "USERS\USER$profile\DOCUMENTS",
            "USERS\USER$profile\PICTURES",
            "USERS\USER$profile\MUSIC",
            "USERS\USER$profile\DOWNLOADS",
            "USERS\USER$profile\APPDATA",
            "USERS\USER$profile\APPDATA\LOCAL",
            "USERS\USER$profile\APPDATA\ROAMING",
            "USERS\USER$profile\STARTMENU",
            "USERS\USER$profile\STARTMENU\PROGRAMS",
            "USERS\USER$profile\STARTMENU\GAMES",
            "USERS\USER$profile\STARTMENU\CONTROL",
            "USERS\USER$profile\STARTMENU\STARTUP",
            "RECYCLE\USER$profile"
        )
    }
    foreach ($folder in $systemFolders) {
        New-Item -ItemType Directory -Force -Path (Join-Path $volumePath $folder) | Out-Null
    }

    function Write-FixedConfigFile {
        param(
            [Parameter(Mandatory)] [string]$Path,
            [Parameter(Mandatory)] [AllowEmptyString()] [string]$InitialText,
            [ValidateRange(4096, 1048576)] [int]$SizeBytes = 4096
        )
        $buffer = New-Object byte[] $SizeBytes
        $content = [Text.Encoding]::ASCII.GetBytes($InitialText)
        if ($content.Length -gt $buffer.Length) {
            throw "Initial configuration content is too large: $Path"
        }
        [Array]::Copy($content, 0, $buffer, 0, $content.Length)
        [IO.File]::WriteAllBytes($Path, $buffer)
    }

    function Write-SampleBitmap {
        param([Parameter(Mandatory)] [string]$Path)

        $width = 160
        $height = 100
        $rowStride = [int]([Math]::Ceiling(($width * 3) / 4.0) * 4)
        $pixelBytes = $rowStride * $height
        $fileSize = 54 + $pixelBytes
        $bitmap = New-Object byte[] $fileSize

        $bitmap[0] = [byte][char]'B'
        $bitmap[1] = [byte][char]'M'
        [Array]::Copy([BitConverter]::GetBytes([int]$fileSize), 0, $bitmap, 2, 4)
        [Array]::Copy([BitConverter]::GetBytes([int]54), 0, $bitmap, 10, 4)
        [Array]::Copy([BitConverter]::GetBytes([int]40), 0, $bitmap, 14, 4)
        [Array]::Copy([BitConverter]::GetBytes([int]$width), 0, $bitmap, 18, 4)
        [Array]::Copy([BitConverter]::GetBytes([int]$height), 0, $bitmap, 22, 4)
        [Array]::Copy([BitConverter]::GetBytes([int16]1), 0, $bitmap, 26, 2)
        [Array]::Copy([BitConverter]::GetBytes([int16]24), 0, $bitmap, 28, 2)
        [Array]::Copy([BitConverter]::GetBytes([int]$pixelBytes), 0, $bitmap, 34, 4)

        for ($y = 0; $y -lt $height; $y++) {
            for ($x = 0; $x -lt $width; $x++) {
                $offset = 54 + $y * $rowStride + $x * 3
                $checker = (([int]($x / 20) + [int]($y / 20)) % 2) -eq 0
                $bitmap[$offset] = if ($checker) { 96 } else { 64 }
                $bitmap[$offset + 1] = if ($checker) { 150 } else { 112 }
                $bitmap[$offset + 2] = if ($checker) { 20 } else { 8 }
            }
        }
        [IO.File]::WriteAllBytes($Path, $bitmap)
    }

    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\USERS.CFG') -InitialText "DEFENDER-USERS-V1`r`nADMINISTRATOR||ADMIN`r`n"
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\SYSTEM.CFG') -InitialText "DEFENDER-SYSTEM-V1`r`nCOMPUTERNAME=DEFENDER-PC`r`nWORKGROUP=WORKGROUP`r`nDESCRIPTION=Fusion OS Workstation`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\DESKTOP.CFG') -InitialText "DEFENDER-DESKTOP-V5`r`nCOLOR=3A6EA5`r`nTHEME=0`r`nDPI=100`r`nA11Y=0`r`nKEYBOARD=0`r`nTIMEZONE=0`r`nCURSOR=0`r`nPOINTERSPEED=5`r`nWALLPAPER=`r`nICONCMD=26,24`r`nICONPC=26,104`r`nICONCTL=26,184`r`nICONINFO=26,264`r`nICONHOME=26,344`r`nICONBIN=26,424`r`n"
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\FILETYPE.CFG') -InitialText "DEFENDER-FILETYPES-V2`r`nTXT=TEXT`r`nBMP=IMAGE`r`nPNG=IMAGE`r`nJPG=IMAGE`r`nJPEG=IMAGE`r`nGIF=IMAGE`r`nWEBP=IMAGE`r`nMID=MIDI`r`nMIDI=MIDI`r`nMP3=AUDIO`r`nWAV=AUDIO`r`nOGG=AUDIO`r`nMOV=VIDEO`r`nMP4=VIDEO`r`nWEBM=VIDEO`r`nFON=FONT`r`nTTF=FONT`r`nOTF=FONT`r`nDEXE=NATIVE`r`nDAPP=NATIVE-BUNDLE`r`nDPK=NATIVE-PACKAGE`r`nDBPROJ=DEFENDER-BASIC-PROJECT`r`nDBAS=DEFENDER-BASIC-SOURCE`r`nDBBLOCKS=DEFENDER-BASIC-BLOCKS`r`nELF=LINUX-IMPORT`r`nEXE=WINDOWS-IMPORT`r`nMSI=WINDOWS-IMPORT`r`nDEB=LINUX-PACKAGE`r`nAPK=ANDROID-PACKAGE`r`nDMG=MAC-IMPORT`r`nAPP=MAC-APPLICATION`r`nPKG=MAC-PACKAGE`r`n"
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\FSJOURN.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\VFSJNL.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\BOOTGEN.CFG') -InitialText "DEFENDER-BOOT-GENERATION-V1`r`nGENERATION=0`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\INSTSTAT.CFG') -InitialText "DEFENDER-INSTALLED-STATE-V1`r`nSTATE=CLEAN`r`nGENERATION=0`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\PKGTRN.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\PKGDB.CFG') -InitialText "DEFENDER-PACKAGE-REGISTRY-V2`r`n" -SizeBytes 16384
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\DRIVERST.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\DRIVER0.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\DRIVER1.BIN') -InitialText '' -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\NETWORK.CFG') -InitialText "DEFENDER-NETWORK-V2`r`nPROFILE=QEMU-USERNET-V1`r`nMODE=STATIC`r`nADDRESS=10.0.2.15`r`nNETMASK=255.255.255.0`r`nGATEWAY=10.0.2.2`r`nDNS=10.0.2.3`r`nFALLBACK_ADDRESS=10.0.2.15`r`nFALLBACK_NETMASK=255.255.255.0`r`nFALLBACK_GATEWAY=10.0.2.2`r`nFALLBACK_DNS=10.0.2.3`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\NETWORK6.CFG') -InitialText "DEFENDER-NETWORK6-V1`r`nMODE=SLAAC`r`nADDRESS=::`r`nPREFIX=64`r`nGATEWAY=::`r`nDNS=::`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\FIREWALL.CFG') -InitialText "DEFENDER-FIREWALL-V2`r`nIPV4_FORWARD=0`r`nIPV6_FORWARD=0`r`nPOLICY4 INPUT ACCEPT`r`nPOLICY4 FORWARD DROP`r`nPOLICY4 OUTPUT ACCEPT`r`nPOLICY6 INPUT ACCEPT`r`nPOLICY6 FORWARD DROP`r`nPOLICY6 OUTPUT ACCEPT`r`nRULE IPV4 -t filter -A INPUT --ctstate ESTABLISHED,RELATED -j ACCEPT`r`nRULE IPV6 -t filter -A INPUT --ctstate ESTABLISHED,RELATED -j ACCEPT`r`nRULE IPV4 -t filter -A INPUT -i lo -j ACCEPT`r`nRULE IPV6 -t filter -A INPUT -i lo -j ACCEPT`r`n" -SizeBytes 65536
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\ROUTES.CFG') -InitialText "DEFENDER-ROUTES-V1`r`n" -SizeBytes 16384
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\REGISTRY.CFG') -InitialText "DEFENDER-REGISTRY-V1`r`n" -SizeBytes 32768
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\SERVICES.CFG') -InitialText "logd=2`r`nnetd=2`r`nfirewalld=2`r`npackaged=2`r`nsessiond=2`r`ndisplayd=2`r`ncompositord=2`r`nshelld=2`r`nportald=2`r`nnotifyd=2`r`ndriverd=2`r`nvolumed=2`r`ndesktopd=2`r`ntimed=2`r`naudiod=2`r`nusbd=2`r`nbrowserd=2`r`nupdated=1`r`nsshd=1`r`nmediad=1`r`nsmbd=1`r`nnfsd=1`r`natalkd=1`r`nafpd=1`r`nftpd=1`r`ncupsd=1`r`nippd=1`r`nwincompat=1`r`nlinuxcompat=1`r`nandroidd=1`r`ndarwind=1`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\SOUND.CFG') -InitialText "VOLUME=75`r`nMUTED=0`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\UPDATE.CFG') -InitialText "DEFENDER-UPDATE-V1`r`nCHANNEL=STABLE`r`nTRANSPORT=DISABLED_UNTIL_TLS`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\SECURITY\GROUPS.CFG') -InitialText "DEFENDER-GROUPS-V1`r`n0=root`r`n10=administrators`r`n100=users`r`n110=media`r`n120=network`r`n130=storage`r`n140=ssh`r`n150=package-managers`r`n160=auditors`r`n170=file-sharing`r`n180=printing`r`n190=compatibility`r`n" -SizeBytes 4096
    Write-FixedConfigFile -Path (Join-Path $volumePath 'CONFIG\SECURITY\AUTH.CFG') -InitialText "DEFENDER-AUTH-V1`r`nELEVATION_TICKS=3000`r`nEMPTY_ADMIN_PASSWORD=DENY`r`nPASSWORD_FORMAT=PBKDF2-SHA256`r`nPASSWORD_ITERATIONS=20000`r`n" -SizeBytes 4096
    @"
DefenderOS SSH configuration root
No host keys are generated until an audited SSH crypto provider is installed.
Initial server policy: public-key authentication only, root login disabled, password login disabled.
SCP and SFTP remain provider-gated; no separate NCP-over-SSH protocol is defined.
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'CONFIG\SSH\README.TXT') -Encoding ASCII
    @"
DefenderOS codec provider directory
MEDIACOD.ELF is a release-hashed, sealed Ring-3 image decoder for BMP, PNG, JPEG, GIF, and WebP.
WAV PCM and DFV1 raw BGRA presentation are built in. Ogg/Vorbis, WebM VP8/VP9, and MP4 H.264/AAC require separately hashed providers.
No provider receives renderer identity, direct framebuffer ownership, or unrestricted network/filesystem access.
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'SYSTEM\CODECS\README.TXT') -Encoding ASCII
    @"
Defender Media Codec adapter
Clean-room validators: ISO-BMFF/MP4, H.264 Annex-B, AAC ADTS.
H.264 and AAC decoding are disabled until a licensed sandboxed provider is supplied by a licensed isolated provider.
No copied FFmpeg, x264, OpenH264, or platform codec source is included in this adapter.
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'SYSTEM\CODECS\DEFENDER\POLICY.TXT') -Encoding ASCII
    Write-FixedConfigFile -Path (Join-Path $volumePath 'SYSTEM\LOGS\SYSTEM.LOG') -InitialText "DEFENDER-EVENT-LOG-V1`r`n" -SizeBytes 16384

    if ($TrustKeyPath) {
        $trustKey = [IO.File]::ReadAllBytes([IO.Path]::GetFullPath($TrustKeyPath))
        if ($trustKey.Length -ne 32) { throw 'The supplied Fusion OS trust key must be exactly 32 bytes.' }
        Write-Host 'Reusing the supplied Fusion OS package trust key.'
    } else {
        $trustKey = New-Object byte[] 32
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($trustKey) } finally { $random.Dispose() }
        Write-Warning 'A new package trust key was generated. Back up artifacts\DefenderOS-TrustKey.bin before recreating the disk.'
    }
    [IO.File]::WriteAllBytes((Join-Path $volumePath 'CONFIG\TRUSTKEY.BIN'), $trustKey)
    [IO.File]::WriteAllBytes((Join-Path $artifacts 'DefenderOS-TrustKey.bin'), $trustKey)

    Write-SampleBitmap -Path (Join-Path $volumePath 'MEDIA\IMAGES\WALLPAPR.BMP')

    Copy-Item -LiteralPath $efiFullPath -Destination (Join-Path $bootPath 'BOOTX64.EFI') -Force
    Copy-Item -LiteralPath $kernelFullPath -Destination (Join-Path $defenderPath 'DefenderKernel.dki') -Force
    Copy-Item -LiteralPath $kernelFullPath -Destination (Join-Path $defenderPath 'SLOT-A\DefenderKernel.dki') -Force
    Copy-Item -LiteralPath $kernelFullPath -Destination (Join-Path $defenderPath 'SLOT-B\DefenderKernel.dki') -Force
    if ($splashFullPath) {
        Copy-Item -LiteralPath $splashFullPath -Destination (Join-Path $defenderPath 'FusionSplash.dfs') -Force
    }

    $stagedNativeApplicationFiles = @()
    if ($nativeApplicationsFullPath) {
        $nativeTarget = Join-Path $volumePath 'PROGRAMS\COMPAT\LINUX\NETTOOLS'
        $nativeMap = [ordered]@{
            'curl.elf' = 'CURL.ELF'
            'dig.elf' = 'DIG.ELF'
            'ifconfig.elf' = 'IFCONFIG.ELF'
            'route.elf' = 'ROUTE.ELF'
            'netstat.elf' = 'NETSTAT.ELF'
            'ssh-status.elf' = 'SSHSTAT.ELF'
            'media-status.elf' = 'MEDSTAT.ELF'
            'mediainfo.elf' = 'MEDINFO.ELF'
            'native-applications.json' = 'NATIVE.JSN'
        }
        foreach ($entry in $nativeMap.GetEnumerator()) {
            $source = Join-Path $nativeApplicationsFullPath $entry.Key
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                throw "Required native application is missing: $source"
            }
            $destination = Join-Path $nativeTarget $entry.Value
            Copy-Item -LiteralPath $source -Destination $destination -Force
            $stagedNativeApplicationFiles += $destination
        }
    }

    $stagedDefenderBasicFiles = @()
    if ($null -ne $defenderBasicPayload) {
        $activatedBasic = Copy-DefenderBasicPayload -PayloadDirectory $defenderBasicFullPath -DestinationRoot $volumePath
        if ($activatedBasic.ManifestSha256 -ne $defenderBasicPayload.ManifestSha256) {
            throw 'Fusion Basic payload identity changed during VHDX staging.'
        }
        $stagedDefenderBasicFiles += @($activatedBasic.Files)
    }

    $stagedMediaRuntimeFiles = @()
    if ($mediaRuntimeFullPath) {
        $mediaTarget = Join-Path $volumePath 'SYSTEM\CODECS'
        $mediaMap = [ordered]@{
            'media_codecd.elf' = 'MEDIACOD.ELF'
            'media-runtime.json' = 'MEDIA.JSN'
        }
        foreach ($entry in $mediaMap.GetEnumerator()) {
            $source = Join-Path $mediaRuntimeFullPath $entry.Key
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                throw "Required media runtime file is missing: $source"
            }
            $destination = Join-Path $mediaTarget $entry.Value
            Copy-Item -LiteralPath $source -Destination $destination -Force
            $stagedMediaRuntimeFiles += $destination
        }
        $expected = '1545f6b47a424029a804ba3edd4e7109cb8128174df7cfb4f84fca6dc4010114'
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $mediaTarget 'MEDIACOD.ELF')).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Media codec provider hash mismatch. Expected $expected, received $actual."
        }
    }


    $stagedAvRuntimeFiles = @()
    if ($null -ne $avRuntimePayload) {
        $avTarget = Join-Path $volumePath 'SYSTEM\CODECS'
        $avMap = [ordered]@{
            'av_codecd.elf' = (Join-Path $avTarget 'AVCODEC.ELF')
            'av_codecd.elf.sha256' = (Join-Path $avTarget 'AVCODEC.SHA')
            'av-runtime.json' = (Join-Path $avTarget 'AVCODEC.JSN')
            'FFMPEG-LICENSE.txt' = (Join-Path $avTarget 'AVCODEC.LIC')
            'THIRD-PARTY-NOTICES.txt' = (Join-Path $avTarget 'AVCODEC.NOT')
        }
        foreach ($entry in $avMap.GetEnumerator()) {
            $source = Join-Path $avRuntimeFullPath $entry.Key
            Copy-Item -LiteralPath $source -Destination $entry.Value -Force
            $stagedAvRuntimeFiles += $entry.Value
        }
        $stagedAvHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $avTarget 'AVCODEC.ELF')).Hash.ToLowerInvariant()
        $stagedAvSidecar = (Get-Content -LiteralPath (Join-Path $avTarget 'AVCODEC.SHA') -Raw).Trim().ToLowerInvariant()
        if ($stagedAvHash -ne $avRuntimePayload.ProviderSha256 -or $stagedAvSidecar -ne $avRuntimePayload.ProviderSha256) {
            throw 'A/V runtime identity changed during VHDX staging.'
        }
    }

    $stagedTlsRuntimeFiles = @()
    if ($tlsRuntimeFullPath) {
        $tlsCodecTarget = Join-Path $volumePath 'SYSTEM\CODECS'
        $tlsCertTarget = Join-Path $volumePath 'CONFIG\CERTS'
        $tlsMap = [ordered]@{
            'tls_fetchd.elf' = (Join-Path $tlsCodecTarget 'TLSFETCH.ELF')
            'tls-runtime.json' = (Join-Path $tlsCodecTarget 'TLS.JSN')
            'roots.pem' = (Join-Path $tlsCertTarget 'ROOTS.PEM')
            'roots.manifest.json' = (Join-Path $tlsCertTarget 'ROOTS.JSN')
        }
        foreach ($entry in $tlsMap.GetEnumerator()) {
            $source = Join-Path $tlsRuntimeFullPath $entry.Key
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                throw "Required TLS runtime file is missing: $source"
            }
            Copy-Item -LiteralPath $source -Destination $entry.Value -Force
            $stagedTlsRuntimeFiles += $entry.Value
        }
        $null = Assert-DefenderTlsPayloadIntegrity `
            -RuntimeDirectory $tlsRuntimeFullPath `
            -StagedProviderPath (Join-Path $tlsCodecTarget 'TLSFETCH.ELF') `
            -StagedRootsPath (Join-Path $tlsCertTarget 'ROOTS.PEM') `
            -StagedManifestPath (Join-Path $tlsCodecTarget 'TLS.JSN')
    }

    $stagedBrowserBrokerFiles = @()
    if ($browserBrokerConfigFullPath) {
        if (-not (Test-Path -LiteralPath $browserBrokerConfigFullPath -PathType Leaf)) {
            throw "Browser broker configuration not found: $browserBrokerConfigFullPath"
        }
        $brokerText = Get-Content -LiteralPath $browserBrokerConfigFullPath -Raw
        if ($brokerText -notmatch '(?m)^DEFENDER-BROWSER-BROKER-V1\s*$' -or
            $brokerText -notmatch '(?m)^HOST=10\.0\.2\.100\s*$' -or
            $brokerText -notmatch '(?m)^PORT=7331\s*$' -or
            $brokerText -notmatch '(?m)^TOKEN=[0-9a-f]{64}\s*$' -or
            $brokerText -notmatch '(?m)^MAX_FRAME_BYTES=8388608\s*$' -or
            $brokerText -notmatch '(?m)^NAVIGATION_TIMEOUT_TICKS=4500\s*$') {
            throw 'Browser broker configuration is invalid.'
        }
        $brokerTarget = Join-Path $volumePath 'SYSTEM\BROWSER\BROKER.CFG'
        Copy-Item -LiteralPath $browserBrokerConfigFullPath -Destination $brokerTarget -Force
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $brokerTarget).Hash -ne
            (Get-FileHash -Algorithm SHA256 -LiteralPath $browserBrokerConfigFullPath).Hash) {
            throw 'Browser broker configuration hash validation failed while creating the VHDX.'
        }
        $stagedBrowserBrokerFiles += $brokerTarget
    }

    $stagedUniversalRuntimeFiles = @()
    if ($universalRuntimeFullPath) {
        $runtimePayload = Copy-DefenderUniversalRuntimePayload `
            -RuntimeDirectory $universalRuntimeFullPath `
            -DestinationRoot $volumePath
        foreach ($record in $runtimePayload.Files) {
            $stagedUniversalRuntimeFiles += (Join-Path $volumePath $record.RelativePath)
        }
        $stagedUniversalRuntimeFiles += (Join-Path $volumePath 'SYSTEM\RUNTIME\runtime-manifest.json')
        $stagedUniversalRuntimeFiles += (Join-Path $volumePath 'SYSTEM\RUNTIME\runtime-manifest.sha256')
    }

    $stagedFirmwareFiles = @()
    if ($null -ne $firmwarePayload) {
        $firmwareTarget = Join-Path $volumePath 'SYSTEM\FIRMWARE'
        foreach ($record in @($firmwarePayload.RuntimeFiles)) {
            $destination = Join-Path $firmwareTarget $record.RelativePath
            Copy-Item -LiteralPath $record.SourcePath -Destination $destination -Force
            Copy-Item -LiteralPath $record.SidecarPath -Destination "$destination.SHA" -Force
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash.ToLowerInvariant() -ne $record.Sha256) {
                throw "Firmware identity changed during VHDX staging: $($record.RelativePath)"
            }
            $stagedFirmwareFiles += $destination
            $stagedFirmwareFiles += "$destination.SHA"
        }
        foreach ($record in @($firmwarePayload.EarlyFiles)) {
            $destination = Join-Path $volumePath ($record.Destination.Replace('/', [IO.Path]::DirectorySeparatorChar))
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
            Copy-Item -LiteralPath $record.SourcePath -Destination $destination -Force
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash.ToLowerInvariant() -ne $record.Sha256) {
                throw "Early firmware identity changed during VHDX staging: $($record.Destination)"
            }
            $stagedFirmwareFiles += $destination
        }
        $catalogDestination = Join-Path $firmwareTarget 'FIRMWARE-CATALOG.json'
        Copy-Item -LiteralPath $firmwarePayload.ManifestPath -Destination $catalogDestination -Force
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $catalogDestination).Hash.ToLowerInvariant() -ne $firmwarePayload.ManifestSha256) {
            throw 'Firmware catalog identity changed during VHDX staging.'
        }
        $stagedFirmwareFiles += $catalogDestination
    }

    @"
Defender OS v0.62.0 boot volume
This FAT32 volume is mounted automatically as C:\ by the DefenderOS storage stack.
Use .DEXE for DefenderOS ELF64 applications and .DPK/.DAPP for DefenderOS packages.
Use build\Mark-DefenderExecutable.ps1 to apply the Defender OSABI marker to a validated x86-64 ELF build, then use RUN for DEXE/DAPP execution. Foreign EXE/MSI, ELF/DEB, APK, APP/DMG/PKG inputs execute through a validated native provider or the manifest-verified universal runtime bundle; missing or invalid engines fail closed.
Use COMPATIMPORT to register validated foreign input inside an isolated PROGRAMS\COMPAT prefix.
Administrator-only RUNCOMPAT assigns a trusted immutable role before entering a DefenderOS-marked static Linux ELF. Bundled probes are under PROGRAMS\COMPAT\LINUX\PROBES. Native network and media diagnostics are under PROGRAMS\COMPAT\LINUX\NETTOOLS. Shell wrappers include CURL, DIG, SSHSTATUS, and MEDIAINFO; IFCONFIG, ROUTE, and NETSTAT remain native built-ins.
Drag-and-drop moves use CONFIG\FSJOURN.BIN for recoverable same-volume directory-entry transactions.
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'README.TXT') -Encoding ASCII

    @"
SYSTEM folder layout
BIN       trusted DefenderOS executables
DRIVERS   device-driver modules
FIRMWARE  hash-pinned CPU/GPU/APU/network/storage firmware selected by device ID
LIB       shared runtime libraries
LOGS      persistent diagnostics
SERVICES  Ring-3 service binaries and manifests
TRUST     public verification roots and revocation metadata
UPDATE    transactional operating-system update staging
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'SYSTEM\LAYOUT.TXT') -Encoding ASCII

    @"
Defender package format
.DEXE  DefenderOS native ELF64 executable (OSABI 0xDF, ABI version 1)
.DPK   DPK2 authenticated archive with SHA-256 payload integrity and developer trust authentication
.DAPP  installed application bundle
Foreign packages are signature-inspected and staged into FOREIGN or QUARANT.
Use run, pkginspect, pkgstage, pkginstall, compatimport, and compatstatus from Command Prompt.
Validated DEXE, DAPP, and trusted DPK2 packages install through transactional staging and rollback.
Foreign compatibility imports execute only through an installed, manifest-verified Ring-3 personality; missing, incomplete, or invalid runtime payloads fail closed.
"@ | Set-Content -LiteralPath (Join-Path $volumePath 'PACKAGES\README.TXT') -Encoding ASCII

    $required = @(
        (Join-Path $bootPath 'BOOTX64.EFI'),
        (Join-Path $defenderPath 'DefenderKernel.dki'),
        $(if ($splashFullPath) { Join-Path $defenderPath 'FusionSplash.dfs' }),
        (Join-Path $volumePath 'README.TXT'),
        (Join-Path $volumePath 'CONFIG\USERS.CFG'),
        (Join-Path $volumePath 'CONFIG\SYSTEM.CFG'),
        (Join-Path $volumePath 'CONFIG\DESKTOP.CFG'),
        (Join-Path $volumePath 'CONFIG\FILETYPE.CFG'),
        (Join-Path $volumePath 'CONFIG\FSJOURN.BIN'),
        (Join-Path $volumePath 'CONFIG\VFSJNL.BIN'),
        (Join-Path $volumePath 'CONFIG\BOOTGEN.CFG'),
        (Join-Path $volumePath 'CONFIG\INSTSTAT.CFG'),
        (Join-Path $volumePath 'CONFIG\PKGTRN.BIN'),
        (Join-Path $volumePath 'CONFIG\PKGDB.CFG'),
        (Join-Path $volumePath 'CONFIG\DRIVERST.BIN'),
        (Join-Path $volumePath 'CONFIG\DRIVER0.BIN'),
        (Join-Path $volumePath 'CONFIG\DRIVER1.BIN'),
        (Join-Path $volumePath 'CONFIG\NETWORK.CFG'),
        (Join-Path $volumePath 'CONFIG\NETWORK6.CFG'),
        (Join-Path $volumePath 'CONFIG\FIREWALL.CFG'),
        (Join-Path $volumePath 'CONFIG\ROUTES.CFG'),
        (Join-Path $volumePath 'CONFIG\REGISTRY.CFG'),
        (Join-Path $volumePath 'CONFIG\SERVICES.CFG'),
        (Join-Path $volumePath 'CONFIG\SOUND.CFG'),
        (Join-Path $volumePath 'CONFIG\UPDATE.CFG'),
        (Join-Path $volumePath 'CONFIG\SSH\README.TXT'),
        (Join-Path $volumePath 'SYSTEM\CODECS\README.TXT'),
        (Join-Path $volumePath 'SYSTEM\LOGS\SYSTEM.LOG'),
        (Join-Path $volumePath 'CONFIG\TRUSTKEY.BIN'),
        (Join-Path $artifacts 'DefenderOS-TrustKey.bin'),
        (Join-Path $volumePath 'MEDIA\IMAGES\WALLPAPR.BMP')
    )
    if ($stagedNativeApplicationFiles.Count -gt 0) { $required += $stagedNativeApplicationFiles }
    if ($stagedDefenderBasicFiles.Count -gt 0) { $required += $stagedDefenderBasicFiles }
    if ($stagedMediaRuntimeFiles.Count -gt 0) { $required += $stagedMediaRuntimeFiles }
    if ($stagedTlsRuntimeFiles.Count -gt 0) { $required += $stagedTlsRuntimeFiles }
    if ($stagedBrowserBrokerFiles.Count -gt 0) { $required += $stagedBrowserBrokerFiles }
    if ($stagedUniversalRuntimeFiles.Count -gt 0) { $required += $stagedUniversalRuntimeFiles }
    if ($stagedFirmwareFiles.Count -gt 0) { $required += $stagedFirmwareFiles }
    if ($stagedAvRuntimeFiles.Count -gt 0) { $required += $stagedAvRuntimeFiles }
    foreach ($path in $required) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required VHDX content was not copied: $path"
        }
    }

    Write-Host "Boot files copied to $driveLetter`:"
    $creationCompleted = $true
}
finally {
    if ($mounted) {
        try {
            if (Get-Command Dismount-DiskImage -ErrorAction SilentlyContinue) {
                Dismount-DiskImage -ImagePath $vhdFullPath -ErrorAction Stop
            } else {
                Invoke-DiskPartChecked -Operation 'VHDX detach' -Commands @(
                    "select volume $driveLetter",
                    'remove noerr',
                    "select vdisk file=`"$vhdFullPath`"",
                    'detach vdisk'
                )
            }
        } catch {
            Write-Warning "Automatic VHDX detach failed: $($_.Exception.Message)"
        }
    }
    if (-not $creationCompleted -and (Test-Path -LiteralPath $vhdFullPath -PathType Leaf)) {
        try {
            Remove-Item -LiteralPath $vhdFullPath -Force -ErrorAction Stop
            Write-Warning 'Removed the incomplete VHDX after a creation failure.'
        }
        catch {
            Write-Warning "The incomplete VHDX could not be removed automatically: $($_.Exception.Message)"
        }
    }
}

if (-not (Test-Path -LiteralPath $vhdFullPath -PathType Leaf)) {
    throw "VHDX output was not created: $vhdFullPath"
}

Write-Host 'Bootable VHDX created successfully:'
Write-Host "  $vhdFullPath"
