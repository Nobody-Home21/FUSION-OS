[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$Disk = "",
    [ValidateRange(512, 32768)] [int]$SizeMiB = 2048,
    [int64]$RequiredFreeBytes = 0,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($RequiredFreeBytes -lt 0) { throw 'RequiredFreeBytes cannot be negative.' }

function Invoke-DiskPartChecked {
    param(
        [Parameter(Mandatory = $true)][string[]]$Commands,
        [Parameter(Mandatory = $true)][string]$Operation
    )

    $scriptPath = Join-Path $env:TEMP ('DefenderOS-Vhdx-' + [Guid]::NewGuid().ToString('N') + '.txt')
    $logPath = $scriptPath + '.log'
    try {
        ($Commands + 'exit') | Set-Content -LiteralPath $scriptPath -Encoding ASCII
        & diskpart.exe /s $scriptPath *> $logPath
        $text = if (Test-Path -LiteralPath $logPath) { Get-Content -LiteralPath $logPath -Raw } else { '' }
        $diskPartReportedFailure =
            $text -match '(?im)DiskPart has encountered an error' -or
            $text -match '(?im)Virtual Disk Service error' -or
            $text -match '(?im)The arguments specified for this command are not valid'
        if ($LASTEXITCODE -ne 0 -or $diskPartReportedFailure) {
            throw "DiskPart failed during $Operation. Exit code: $LASTEXITCODE`n$text"
        }
    }
    finally {
        Remove-Item -LiteralPath $scriptPath, $logPath -Force -ErrorAction SilentlyContinue
    }
}

# DefenderOS VHDX capacity probe revision: volume-free-space-single-output-v1
function Get-DefenderVirtualDiskState {
    [OutputType([psobject])]
    param([Parameter(Mandatory = $true)][string]$Path)

    $mountedForProbe = $false
    $result = $null
    try {
        Mount-DiskImage -ImagePath $Path -Access ReadOnly -NoDriveLetter -ErrorAction Stop | Out-Null
        $mountedForProbe = $true

        $diskImage = Get-DiskImage -ImagePath $Path -ErrorAction Stop
        $diskRecords = @($diskImage | Get-Disk -ErrorAction Stop)
        if ($diskRecords.Count -ne 1) {
            throw "Expected exactly one disk record for mounted image '$Path'; found $($diskRecords.Count)."
        }
        $diskRecord = $diskRecords[0]
        if ($diskRecord.IsOffline) {
            Set-Disk -Number $diskRecord.Number -IsOffline $false -ErrorAction Stop | Out-Null
            $diskRecord = @(Get-Disk -Number $diskRecord.Number -ErrorAction Stop)[0]
        }

        $partitions = @(Get-Partition -DiskNumber $diskRecord.Number -ErrorAction Stop |
            Where-Object GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}')
        if ($partitions.Count -ne 1) {
            throw "Expected exactly one Fusion OS EFI/FAT32 partition in '$Path'; found $($partitions.Count)."
        }
        $volumeRecords = @($partitions[0] | Get-Volume -ErrorAction Stop)
        if ($volumeRecords.Count -ne 1) {
            throw "Expected exactly one volume record for '$Path'; found $($volumeRecords.Count)."
        }

        [int64]$diskSize = [int64]$diskRecord.Size
        [int64]$volumeSize = [int64]$volumeRecords[0].Size
        [int64]$freeBytes = [int64]$volumeRecords[0].SizeRemaining
        if ($diskSize -le 0 -or $volumeSize -le 0 -or $freeBytes -lt 0 -or $freeBytes -gt $volumeSize) {
            throw "The Fusion OS VHDX capacity probe returned invalid values for '$Path'."
        }

        $result = [pscustomobject]@{
            DiskSizeBytes = $diskSize
            VolumeSizeBytes = $volumeSize
            UsedBytes = [int64]($volumeSize - $freeBytes)
            FreeBytes = $freeBytes
        }
    }
    finally {
        if ($mountedForProbe) {
            Dismount-DiskImage -ImagePath $Path -ErrorAction SilentlyContinue | Out-Null
        }
    }

    if ($null -eq $result) {
        throw "The Fusion OS VHDX capacity probe produced no result for '$Path'."
    }
    return $result
}

function Get-DefenderTreeStatistics {
    param([Parameter(Mandatory = $true)][string]$Root)

    $files = @(Get-ChildItem -LiteralPath $Root -File -Force -Recurse -ErrorAction Stop | Where-Object {
        $_.FullName -notmatch '(?i)\\System Volume Information(\\|$)' -and
        $_.FullName -notmatch '(?i)\\\$RECYCLE\\.BIN(\\|$)'
    })
    $bytes = [int64]0
    foreach ($file in $files) { $bytes += [int64]$file.Length }
    return [pscustomobject]@{ Files = $files.Count; Bytes = $bytes }
}

function Assert-DefenderCriticalFiles {
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$DestinationRoot
    )

    foreach ($relativePath in @('EFI\BOOT\BOOTX64.EFI', 'EFI\DEFENDER\DefenderKernel.dki')) {
        $source = Join-Path $SourceRoot $relativePath
        $destination = Join-Path $DestinationRoot $relativePath
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "The existing Fusion OS disk is missing a critical file: $relativePath"
        }
        if (-not (Test-Path -LiteralPath $destination -PathType Leaf)) {
            throw "The replacement Fusion OS disk is missing a critical file after migration: $relativePath"
        }
        $sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash
        $destinationHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash
        if ($sourceHash -ne $destinationHash) {
            throw "Critical-file hash mismatch after Fusion OS disk migration: $relativePath"
        }
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Disk migration requires elevated 64-bit PowerShell.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell.' }
if (-not (Get-Command Mount-DiskImage -ErrorAction SilentlyContinue)) {
    throw 'Mount-DiskImage is required for safe Fusion OS VHDX migration.'
}
if (-not (Get-Command robocopy.exe -ErrorAction SilentlyContinue)) {
    throw 'Robocopy is required for safe Fusion OS VHDX migration.'
}

$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Disk)) { $Disk = Join-Path $root 'artifacts\DefenderOS-FirstBoot.vhdx' }
$Disk = [IO.Path]::GetFullPath($Disk)
if (-not (Test-Path -LiteralPath $Disk -PathType Leaf)) { throw "VHDX not found: $Disk" }
try { $lock = [IO.File]::Open($Disk, 'Open', 'ReadWrite', 'None'); $lock.Dispose() }
catch { throw "VHDX is mounted or locked: $Disk" }

$requestedSize = [int64]$SizeMiB * 1MB
$currentState = Get-DefenderVirtualDiskState -Path $Disk
$capacitySatisfied = $currentState.DiskSizeBytes -ge $requestedSize
$freeSpaceSatisfied = $currentState.FreeBytes -ge $RequiredFreeBytes
if ($capacitySatisfied -and $freeSpaceSatisfied) {
    Write-Host ("Fusion OS VHDX capacity is sufficient: {0:N0} MiB virtual, {1:N0} MiB free; required free space {2:N0} MiB. No migration is required: {3}" -f
        ([Math]::Floor($currentState.DiskSizeBytes / 1MB)),
        ([Math]::Floor($currentState.FreeBytes / 1MB)),
        ([Math]::Ceiling($RequiredFreeBytes / 1MB)),
        $Disk) -ForegroundColor Green
    return
}

[int64]$minimumTargetBytes = [Math]::Max($requestedSize, [int64]($currentState.UsedBytes + $RequiredFreeBytes))
if (-not $freeSpaceSatisfied) {
    [int64]$freeSpaceDeficit = $RequiredFreeBytes - $currentState.FreeBytes
    $minimumTargetBytes = [Math]::Max($minimumTargetBytes, [int64]($currentState.DiskSizeBytes + $freeSpaceDeficit))
}
[int]$targetSizeMiB = [int]([Math]::Ceiling(([Math]::Ceiling($minimumTargetBytes / 1MB)) / 256.0) * 256)
if ($targetSizeMiB -lt $SizeMiB) { $targetSizeMiB = $SizeMiB }
if ($targetSizeMiB -gt 32768) {
    throw ("The Fusion OS VHDX requires at least {0:N0} MiB to provide {1:N0} MiB of transactional free space, exceeding the supported 32 GiB system image." -f
        $targetSizeMiB,
        ([Math]::Ceiling($RequiredFreeBytes / 1MB)))
}
$targetSizeBytes = [int64]$targetSizeMiB * 1MB

if (-not ($Force -or $PSCmdlet.ShouldProcess($Disk, "Migrate installed disk to a new $targetSizeMiB MiB FAT32 VHDX"))) { return }

$diskExtension = [IO.Path]::GetExtension($Disk)
if ($diskExtension -notin @('.vhd', '.vhdx')) {
    throw "Unsupported virtual disk extension '$diskExtension'. Fusion OS disk migration requires a .vhd or .vhdx file."
}
$diskDirectory = [IO.Path]::GetDirectoryName($Disk)
$diskBaseName = [IO.Path]::GetFileNameWithoutExtension($Disk)
$replacement = Join-Path $diskDirectory ($diskBaseName + '.expand.new' + $diskExtension)
$legacyReplacement = $Disk + '.expand.new'
$backup = $Disk + '.pre-expand.bak'
foreach ($stalePath in @($replacement, $legacyReplacement, $backup)) {
    if (Test-Path -LiteralPath $stalePath) {
        Remove-Item -LiteralPath $stalePath -Force -ErrorAction Stop
    }
}

if (Get-Command New-VHD -ErrorAction SilentlyContinue) {
    New-VHD -Path $replacement -Dynamic -SizeBytes $targetSizeBytes | Out-Null
}
else {
    Invoke-DiskPartChecked -Operation ("$targetSizeMiB MiB replacement VHDX creation") -Commands @(
        "create vdisk file=`"$replacement`" maximum=$targetSizeMiB type=expandable"
    )
}
if (-not (Test-Path -LiteralPath $replacement -PathType Leaf)) {
    throw "Replacement VHDX was not created: $replacement"
}

$usedLetters = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
$availableLetters = @('Z','Y','W','V','U','T','S','R','Q','P') | Where-Object { $_ -notin $usedLetters } | Select-Object -First 2
if ($availableLetters.Count -ne 2) { throw 'Two unused temporary drive letters are required for VHDX migration.' }
$sourceLetter = [string]$availableLetters[0]
$destinationLetter = [string]$availableLetters[1]
$sourceMounted = $false
$destinationMounted = $false
$migrationFailure = $null

try {
    Mount-DiskImage -ImagePath $Disk -Access ReadOnly -NoDriveLetter | Out-Null
    $sourceMounted = $true
    $sourceDisk = Get-DiskImage -ImagePath $Disk | Get-Disk
    if ($sourceDisk.IsOffline) { Set-Disk -Number $sourceDisk.Number -IsOffline $false | Out-Null }
    $sourcePartition = Get-Partition -DiskNumber $sourceDisk.Number |
        Where-Object GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' |
        Select-Object -First 1
    if (-not $sourcePartition) { throw 'The existing Fusion OS VHDX does not contain an EFI/FAT32 system partition.' }
    Set-Partition -DiskNumber $sourceDisk.Number -PartitionNumber $sourcePartition.PartitionNumber -NewDriveLetter $sourceLetter | Out-Null

    Mount-DiskImage -ImagePath $replacement -Access ReadWrite -NoDriveLetter | Out-Null
    $destinationMounted = $true
    $destinationDisk = Get-DiskImage -ImagePath $replacement | Get-Disk
    if ($destinationDisk.IsOffline) { Set-Disk -Number $destinationDisk.Number -IsOffline $false | Out-Null }
    if ($destinationDisk.IsReadOnly) { Set-Disk -Number $destinationDisk.Number -IsReadOnly $false | Out-Null }
    Clear-Disk -Number $destinationDisk.Number -RemoveData -RemoveOEM -Confirm:$false -ErrorAction SilentlyContinue
    Initialize-Disk -Number $destinationDisk.Number -PartitionStyle GPT | Out-Null
    $destinationPartition = New-Partition -DiskNumber $destinationDisk.Number -UseMaximumSize -DriveLetter $destinationLetter -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}'
    Format-Volume -Partition $destinationPartition -FileSystem FAT32 -AllocationUnitSize 16384 -NewFileSystemLabel 'DEFENDER' -Confirm:$false -Force | Out-Null

    $sourceRoot = "$sourceLetter`:\"
    $destinationRoot = "$destinationLetter`:\"
    for ($attempt = 0; $attempt -lt 30 -and (-not (Test-Path -LiteralPath $sourceRoot) -or -not (Test-Path -LiteralPath $destinationRoot)); $attempt++) {
        Start-Sleep -Milliseconds 200
    }
    if (-not (Test-Path -LiteralPath $sourceRoot)) { throw 'The existing Fusion OS volume did not become accessible.' }
    if (-not (Test-Path -LiteralPath $destinationRoot)) { throw 'The replacement Fusion OS volume did not become accessible.' }

    $sourceStatistics = Get-DefenderTreeStatistics -Root $sourceRoot
    & robocopy.exe $sourceRoot $destinationRoot /MIR /COPY:DAT /DCOPY:DAT /R:2 /W:1 /XJ /NFL /NDL /NP /NJH /NJS /XD 'System Volume Information' '$RECYCLE.BIN' | Out-Null
    $robocopyExitCode = $LASTEXITCODE
    if ($robocopyExitCode -ge 8) {
        throw "Robocopy failed while migrating the Fusion OS VHDX. Exit code: $robocopyExitCode"
    }

    $destinationStatistics = Get-DefenderTreeStatistics -Root $destinationRoot
    if ($sourceStatistics.Files -ne $destinationStatistics.Files -or
        $sourceStatistics.Bytes -ne $destinationStatistics.Bytes) {
        throw ("Fusion OS migration verification failed. Source: {0} files/{1} bytes. Destination: {2} files/{3} bytes." -f
            $sourceStatistics.Files, $sourceStatistics.Bytes, $destinationStatistics.Files, $destinationStatistics.Bytes)
    }
    Assert-DefenderCriticalFiles -SourceRoot $sourceRoot -DestinationRoot $destinationRoot
}
catch {
    $migrationFailure = $_
}
finally {
    if ($destinationMounted) { Dismount-DiskImage -ImagePath $replacement -ErrorAction SilentlyContinue | Out-Null }
    if ($sourceMounted) { Dismount-DiskImage -ImagePath $Disk -ErrorAction SilentlyContinue | Out-Null }
}
if ($null -ne $migrationFailure) {
    Remove-Item -LiteralPath $replacement -Force -ErrorAction SilentlyContinue
    throw $migrationFailure
}

try {
    Move-Item -LiteralPath $Disk -Destination $backup -Force
    Move-Item -LiteralPath $replacement -Destination $Disk -Force
    $finalState = Get-DefenderVirtualDiskState -Path $Disk
    if ($finalState.DiskSizeBytes -lt $targetSizeBytes -or $finalState.FreeBytes -lt $RequiredFreeBytes) {
        throw "Replacement VHDX capacity verification failed. Expected at least $targetSizeBytes bytes and $RequiredFreeBytes bytes free; found $($finalState.DiskSizeBytes) bytes and $($finalState.FreeBytes) bytes free."
    }
    Remove-Item -LiteralPath $backup -Force
}
catch {
    $replacementFailure = $_
    if (Test-Path -LiteralPath $Disk -PathType Leaf) {
        Remove-Item -LiteralPath $Disk -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $backup -PathType Leaf) {
        Move-Item -LiteralPath $backup -Destination $Disk -Force
    }
    throw $replacementFailure
}
finally {
    Remove-Item -LiteralPath $replacement -Force -ErrorAction SilentlyContinue
}

Write-Host ("Migrated DefenderOS-FirstBoot.vhdx to a {0} MiB dynamic VHDX with {1:N0} MiB free while preserving all installed files: {2}" -f $targetSizeMiB, ([Math]::Floor($finalState.FreeBytes / 1MB)), $Disk) -ForegroundColor Green
