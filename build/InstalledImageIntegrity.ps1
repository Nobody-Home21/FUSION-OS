Set-StrictMode -Version Latest

# DefenderOS installed-image integrity revision: mutable-vhdx-anchor-verification-v1
# The VHDX is a writable system disk. Its whole-file SHA-256 is build evidence,
# not a stable launch invariant. Launch validation mounts the disk read-only and
# verifies the installed immutable boot/runtime anchors recorded by attestation.

. (Join-Path $PSScriptRoot 'BrowserCutoverIntegrity.ps1')

function Get-DefenderInstalledAnchorSha256 {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$Description
    )

    if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "$Description attested SHA-256 is invalid."
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is missing from the installed Fusion OS image: $Path"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "$Description hash mismatch. Expected $expected; actual $actual; path $Path"
    }
    return $actual
}

function Assert-DefenderInstalledImageAnchors {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Disk,
        [Parameter(Mandatory)]$Attestation
    )

    $diskFull = [IO.Path]::GetFullPath($Disk)
    if (-not (Test-Path -LiteralPath $diskFull -PathType Leaf)) {
        throw "Installed Fusion OS VHDX is missing: $diskFull"
    }

    $schema = [string]$Attestation.schema
    if ($schema -notin @('defenderos-installed-browser-attestation-v3',
                         'defenderos-installed-browser-attestation-v4')) {
        throw "Installed-image attestation schema is unsupported: $schema"
    }
    if ([string]$Attestation.result -ne 'VERIFIED') {
        throw 'Installed-image attestation is not marked VERIFIED.'
    }

    $attestedDisk = [IO.Path]::GetFullPath([string]$Attestation.disk.path)
    if (-not [string]::Equals($diskFull, $attestedDisk, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Launch disk does not match the attested Fusion OS disk. Launch: $diskFull; attested: $attestedDisk"
    }

    $minimumVirtualBytes = [int64]$Attestation.disk.virtual_bytes
    if ($minimumVirtualBytes -lt 2GB) {
        throw 'Installed-image attestation contains an invalid virtual disk capacity.'
    }

    $usedLetters = @(Get-Volume -ErrorAction SilentlyContinue |
        Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
    $letter = @('Z','Y','W','V','U','T','S','R') |
        Where-Object { $_ -notin $usedLetters } | Select-Object -First 1
    if (-not $letter) {
        throw 'No temporary drive letter is available for installed-image launch verification.'
    }

    $mounted = $false
    $accessPathAdded = $false
    $diskObject = $null
    $partition = $null
    $verifiedAnchors = 0
    try {
        Mount-DiskImage -ImagePath $diskFull -Access ReadOnly -NoDriveLetter -ErrorAction Stop | Out-Null
        $mounted = $true
        $diskRecords = @(Get-DiskImage -ImagePath $diskFull -ErrorAction Stop | Get-Disk -ErrorAction Stop)
        if ($diskRecords.Count -ne 1) {
            throw "The mounted Fusion OS VHDX resolved to $($diskRecords.Count) disk records; exactly one is required."
        }
        $diskObject = $diskRecords[0]
        $actualVirtualBytes = [int64]$diskObject.Size
        if ($actualVirtualBytes -lt $minimumVirtualBytes) {
            throw "Installed Fusion OS VHDX capacity regressed. Attested minimum: $minimumVirtualBytes; actual: $actualVirtualBytes"
        }

        $partition = $diskObject | Get-Partition -ErrorAction Stop |
            Where-Object { $_.Size -gt 64MB } |
            Sort-Object Size -Descending | Select-Object -First 1
        if ($null -eq $partition) {
            throw 'The Fusion OS system partition was not found during launch verification.'
        }

        Add-PartitionAccessPath -DiskNumber $diskObject.Number `
            -PartitionNumber $partition.PartitionNumber -AccessPath "$letter`:\" -ErrorAction Stop | Out-Null
        $accessPathAdded = $true
        $volume = "$letter`:\"
        for ($attempt = 0; $attempt -lt 40 -and -not (Test-Path -LiteralPath $volume); $attempt++) {
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-Path -LiteralPath $volume -PathType Container)) {
            throw 'The read-only Fusion OS volume did not become accessible for launch verification.'
        }

        $brokerConfig = Join-Path $volume 'SYSTEM\BROWSER\BROKER.CFG'
        $efi = Join-Path $volume 'EFI\BOOT\BOOTX64.EFI'
        $kernel = Join-Path $volume 'EFI\DEFENDER\DefenderKernel.dki'
        $null = Get-DefenderInstalledAnchorSha256 -Path $brokerConfig `
            -ExpectedSha256 ([string]$Attestation.installed.broker_config_sha256) `
            -Description 'Installed browser broker configuration'
        $verifiedAnchors++
        $null = Get-DefenderInstalledAnchorSha256 -Path $efi `
            -ExpectedSha256 ([string]$Attestation.installed.efi_sha256) `
            -Description 'Installed UEFI loader'
        $verifiedAnchors++
        $null = Get-DefenderInstalledAnchorSha256 -Path $kernel `
            -ExpectedSha256 ([string]$Attestation.installed.kernel_sha256) `
            -Description 'Installed Fusion OS kernel'
        $verifiedAnchors++

        Assert-DefenderHostBrowserCutover -ImageRoot $volume

        $av = $Attestation.installed.av_runtime
        if ($null -ne $av) {
            $codecDirectory = Join-Path $volume 'SYSTEM\CODECS'
            $null = Get-DefenderInstalledAnchorSha256 `
                -Path (Join-Path $codecDirectory 'AVCODEC.ELF') `
                -ExpectedSha256 ([string]$av.provider_sha256) `
                -Description 'Installed A/V provider'
            $verifiedAnchors++
            $null = Get-DefenderInstalledAnchorSha256 `
                -Path (Join-Path $codecDirectory 'AVCODEC.JSN') `
                -ExpectedSha256 ([string]$av.manifest_sha256) `
                -Description 'Installed A/V provider manifest'
            $verifiedAnchors++
            $null = Get-DefenderInstalledAnchorSha256 `
                -Path (Join-Path $codecDirectory 'AVCODEC.LIC') `
                -ExpectedSha256 ([string]$av.license_sha256) `
                -Description 'Installed A/V provider license'
            $verifiedAnchors++
            $null = Get-DefenderInstalledAnchorSha256 `
                -Path (Join-Path $codecDirectory 'AVCODEC.NOT') `
                -ExpectedSha256 ([string]$av.notice_sha256) `
                -Description 'Installed A/V provider notice'
            $verifiedAnchors++
        }

        $firmware = $Attestation.installed.firmware
        if ($null -ne $firmware) {
            $null = Get-DefenderInstalledAnchorSha256 `
                -Path (Join-Path $volume 'SYSTEM\FIRMWARE\FIRMWARE-CATALOG.json') `
                -ExpectedSha256 ([string]$firmware.manifest_sha256) `
                -Description 'Installed firmware profile catalog'
            $verifiedAnchors++
        }

        return [pscustomobject]@{
            Disk = $diskFull
            VirtualBytes = $actualVirtualBytes
            VerifiedAnchors = $verifiedAnchors
            IntegrityMode = 'installed-anchor-sha256-v1'
        }
    }
    finally {
        if ($accessPathAdded -and $null -ne $diskObject -and $null -ne $partition) {
            Remove-PartitionAccessPath -DiskNumber $diskObject.Number `
                -PartitionNumber $partition.PartitionNumber -AccessPath "$letter`:\" `
                -ErrorAction SilentlyContinue | Out-Null
        }
        if ($mounted) {
            Dismount-DiskImage -ImagePath $diskFull -ErrorAction SilentlyContinue | Out-Null
        }
    }
}
