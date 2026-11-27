Set-StrictMode -Version Latest

function Resolve-DefenderFirmwareRelativePath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    $normalized = $RelativePath.Replace('\','/').TrimStart('/')
    if ([string]::IsNullOrWhiteSpace($normalized) -or $normalized.Length -gt 240 -or
        $normalized -match '(^|/)\.\.(/|$)' -or $normalized -match '^[A-Za-z]:' -or
        $normalized -notmatch '^[A-Za-z0-9._/-]+$') {
        throw "Unsafe firmware relative path: $RelativePath"
    }
    return $normalized
}

function Assert-DefenderFirmwareEvidenceText {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Description
    )
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '(?i)REPLACE_|PLACEHOLDER|CHANGEME' -or
        $Value -match '^(?i:unknown|none|n/a)$') {
        throw "$Description is missing or contains placeholder evidence."
    }
}

function Assert-DefenderFirmwareBootPins {
    param(
        [Parameter(Mandatory = $true)][string]$BootPinsPath,
        [Parameter(Mandatory = $true)][bool]$EarlyEnabled,
        [string]$ExpectedRootSha256 = ''
    )
    $pins = [IO.Path]::GetFullPath($BootPinsPath)
    if (-not (Test-Path -LiteralPath $pins -PathType Leaf)) {
        throw "Generated early-firmware boot trust pin source was not found: $pins"
    }
    $text = Get-Content -LiteralPath $pins -Raw
    if ($EarlyEnabled) {
        if ($ExpectedRootSha256 -notmatch '^[0-9a-f]{64}$') {
            throw 'Early-firmware root certificate SHA-256 is malformed.'
        }
        if ($text -notmatch 'EarlyMicrocodeRootConfigured\s*=\s*true') {
            throw 'Generated early-firmware boot trust pins do not enable the selected root certificate.'
        }
        foreach ($offset in 0,8,16,24) {
            $bytes = for ($index = $offset; $index -lt ($offset + 8); $index++) {
                '0x' + $ExpectedRootSha256.Substring($index * 2, 2)
            }
            if ($text -notmatch [regex]::Escape(($bytes -join ','))) {
                throw 'Generated early-firmware boot trust pin does not match ROOT.CER.'
            }
        }
    }
    elseif ($text -notmatch 'EarlyMicrocodeRootConfigured\s*=\s*false') {
        throw 'Generated early-firmware boot trust pins remain enabled for a profile without early microcode.'
    }
}

function Assert-DefenderFirmwareKernelPins {
    param(
        [Parameter(Mandatory = $true)][string]$KernelPinsPath,
        [Parameter(Mandatory = $true)]$RuntimeFiles
    )
    $pins = [IO.Path]::GetFullPath($KernelPinsPath)
    if (-not (Test-Path -LiteralPath $pins -PathType Leaf)) {
        throw "Generated runtime-firmware kernel pin source was not found: $pins"
    }
    $text = Get-Content -LiteralPath $pins -Raw
    $records = @($RuntimeFiles)
    if ($records.Count -eq 0) {
        if ($text -notmatch 'RuntimeFirmwareConfigured\s*=\s*false') {
            throw 'Generated runtime-firmware kernel pins remain enabled for a profile without runtime firmware.'
        }
        return
    }
    if ($text -notmatch 'RuntimeFirmwareConfigured\s*=\s*true') {
        throw 'Generated runtime-firmware kernel pins do not enable the selected payload.'
    }
    $classMap = @{
        'cpu-microcode' = 'CpuMicrocode'; 'gpu' = 'Graphics'; 'apu' = 'Apu';
        'network' = 'Network'; 'storage' = 'Storage'; 'wireless' = 'Wireless';
        'usb' = 'Usb'; 'platform' = 'Platform'
    }
    foreach ($record in $records) {
        if ($text -notmatch [regex]::Escape("// Firmware: $($record.RelativePath)")) {
            throw "Generated runtime-firmware pins do not include $($record.RelativePath)."
        }
        $enumName = [string]$classMap[$record.Class]
        if ([string]::IsNullOrWhiteSpace($enumName) -or
            $text -notmatch [regex]::Escape("DefenderFirmwareClass.$enumName")) {
            throw "Generated runtime-firmware class pin is missing for $($record.RelativePath)."
        }
        foreach ($offset in 0,8,16,24) {
            $bytes = for ($index = $offset; $index -lt ($offset + 8); $index++) {
                '0x' + $record.Sha256.Substring($index * 2, 2)
            }
            if ($text -notmatch [regex]::Escape(($bytes -join ','))) {
                throw "Generated runtime-firmware SHA-256 pin is missing for $($record.RelativePath)."
            }
        }
        foreach ($device in @($record.Devices)) {
            $vendor = ([string]$device.vendorId).ToUpperInvariant().Replace('0X','0x')
            $deviceId = ([string]$device.deviceId).ToUpperInvariant().Replace('0X','0x')
            $selector = "vendorId == $vendor && deviceId == $deviceId && revision >= $([uint32]$device.minimumRevision)U"
            if ($text -notmatch [regex]::Escape($selector)) {
                throw "Generated runtime-firmware device selector is missing for $($record.RelativePath)."
            }
        }
    }
}

function Get-DefenderFirmwarePayloadManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$FirmwareDirectory,
        [string]$BootPinsPath = '',
        [string]$KernelPinsPath = ''
    )

    $directory = [IO.Path]::GetFullPath($FirmwareDirectory)
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "Firmware staging directory was not found: $directory"
    }
    $manifestPath = Join-Path $directory 'FIRMWARE-CATALOG.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Firmware staging directory is missing FIRMWARE-CATALOG.json: $directory"
    }
    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json }
    catch { throw "Firmware catalog is invalid JSON: $($_.Exception.Message)" }

    $runtimeFiles = New-Object System.Collections.Generic.List[object]
    $earlyFiles = New-Object System.Collections.Generic.List[object]
    $runtimeNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $earlyDestinations = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $earlyEnabled = $false
    $rootCertificateSha256 = ''

    if ([string]$manifest.schema -eq 'defenderos-firmware-catalog-v2') {
        if ([string]::IsNullOrWhiteSpace([string]$manifest.profile) -or
            [string]::IsNullOrWhiteSpace([string]$manifest.platform) -or
            [string]$manifest.builderSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$manifest.profileSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$manifest.selectionSha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw 'Firmware catalog v2 identity fields are invalid.'
        }
        # DefenderOS firmware builder path revision: control-byte-free-join-v1
        $repositoryRoot = Split-Path -Parent $PSScriptRoot
        $toolsDirectory = Join-Path $repositoryRoot 'tools'
        $builderPath = [IO.Path]::GetFullPath((Join-Path $toolsDirectory 'build_firmware_profile.py'))
        if (-not (Test-Path -LiteralPath $builderPath -PathType Leaf) -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $builderPath).Hash.ToLowerInvariant() -ne
                ([string]$manifest.builderSha256).ToLowerInvariant()) {
            throw 'Firmware catalog was not generated by the current profile builder source.'
        }
        if ($null -eq $manifest.source) { throw 'Firmware catalog source evidence is missing.' }
        Assert-DefenderFirmwareEvidenceText -Value ([string]$manifest.source.id) -Description 'Firmware source identifier'
        $requiresExternal = [bool]$manifest.requiresExternalFirmware
        if ($requiresExternal) {
            Assert-DefenderFirmwareEvidenceText -Value ([string]$manifest.source.pin) -Description 'Firmware source pin'
        }
        elseif ([string]::IsNullOrWhiteSpace([string]$manifest.source.pin)) {
            throw 'No-external-firmware profile is missing its explicit source pin.'
        }

        $records = @($manifest.files)
        $earlyEnabled = $null -ne $manifest.earlyMicrocode -and [bool]$manifest.earlyMicrocode.enabled
        if ($requiresExternal -and $records.Count -eq 0 -and -not $earlyEnabled) {
            throw 'Firmware profile requires external firmware but contains no runtime or early-microcode payload.'
        }
        if (-not $requiresExternal -and ($records.Count -ne 0 -or $earlyEnabled)) {
            throw 'No-external-firmware profile unexpectedly contains a payload.'
        }

        foreach ($record in $records) {
            $relative = Resolve-DefenderFirmwareRelativePath -RelativePath ([string]$record.path)
            if ($relative.Contains('/')) { throw "Runtime firmware must use a flat filename: $relative" }
            if (-not $runtimeNames.Add($relative)) { throw "Duplicate runtime firmware filename: $relative" }
            if ([string]$record.class -notin @('cpu-microcode','gpu','apu','network','storage','wireless','usb','platform')) {
                throw "Unsupported runtime firmware class for ${relative}: $($record.class)"
            }
            Assert-DefenderFirmwareEvidenceText -Value ([string]$record.license) -Description "Redistribution license for $relative"
            Assert-DefenderFirmwareEvidenceText -Value ([string]$record.provenance) -Description "Provenance for $relative"
            $deviceRecords = @($record.devices)
            if ([string]$record.class -in @('gpu','apu','network','storage','wireless','usb') -and $deviceRecords.Count -eq 0) {
                throw "Device-specific firmware requires at least one PCI selector: $relative"
            }
            foreach ($device in $deviceRecords) {
                if ([string]$device.vendorId -notmatch '^0x[0-9A-Fa-f]{4}$' -or
                    [string]$device.deviceId -notmatch '^0x[0-9A-Fa-f]{4}$' -or
                    [uint64]$device.minimumRevision -gt [uint32]::MaxValue) {
                    throw "Firmware device selector is invalid: $relative"
                }
            }
            $source = Join-Path $directory $relative
            $sidecar = "$source.SHA"
            foreach ($path in @($source,$sidecar)) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Firmware payload file is missing: $path" }
            }
            $expected = ([string]$record.sha256).ToLowerInvariant()
            $sidecarHash = (Get-Content -LiteralPath $sidecar -Raw).Trim().ToLowerInvariant()
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
            if ($expected -notmatch '^[0-9a-f]{64}$' -or $expected -ne $sidecarHash -or $expected -ne $actual) {
                throw "Firmware SHA-256 mismatch: $relative"
            }
            $item = Get-Item -LiteralPath $source
            if ([int64]$record.bytes -ne $item.Length -or $item.Length -le 0 -or $item.Length -gt 4MB) {
                throw "Firmware size evidence is invalid: $relative"
            }
            $runtimeFiles.Add([pscustomobject]@{
                RelativePath = $relative
                SourcePath = $source
                SidecarPath = $sidecar
                Sha256 = $actual
                Bytes = [int64]$item.Length
                Class = [string]$record.class
                Devices = @($record.devices)
            }) | Out-Null
        }

        if ($earlyEnabled) {
            $rootCertificateSha256 = ([string]$manifest.earlyMicrocode.rootCertificateSha256).ToLowerInvariant()
            if ($rootCertificateSha256 -notmatch '^[0-9a-f]{64}$' -or
                [string]$manifest.earlyMicrocode.catalogSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
                [string]$manifest.earlyMicrocode.signatureSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
                [uint64]$manifest.earlyMicrocode.generation -gt [uint32]::MaxValue -or
                [int]$manifest.earlyMicrocode.entries -le 0) {
                throw 'Early firmware catalog evidence is incomplete.'
            }
            foreach ($record in @($manifest.earlyMicrocode.artifacts)) {
                $sourceRelative = Resolve-DefenderFirmwareRelativePath -RelativePath ([string]$record.path)
                $destination = Resolve-DefenderFirmwareRelativePath -RelativePath ([string]$record.destination)
                if ($destination -notmatch '^EFI/DEFENDER/FIRMWARE/') {
                    throw "Early firmware destination escapes EFI/DEFENDER/FIRMWARE: $destination"
                }
                if (-not $earlyDestinations.Add($destination)) { throw "Duplicate early firmware destination: $destination" }
                $source = Join-Path $directory ($sourceRelative.Replace('/', [IO.Path]::DirectorySeparatorChar))
                if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Early firmware artifact is missing: $source" }
                $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
                $item = Get-Item -LiteralPath $source
                if ([string]$record.sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
                    $actual -ne ([string]$record.sha256).ToLowerInvariant() -or
                    $item.Length -ne [int64]$record.bytes -or $item.Length -le 0 -or $item.Length -gt 4MB) {
                    throw "Early firmware artifact evidence is invalid: $sourceRelative"
                }
                if ([string]$record.kind -eq 'microcode-payload') {
                    Assert-DefenderFirmwareEvidenceText -Value ([string]$record.license) -Description "Redistribution license for $destination"
                    Assert-DefenderFirmwareEvidenceText -Value ([string]$record.provenance) -Description "Provenance for $destination"
                    if ($null -eq $record.selector -or [string]$record.selector.vendor -notin @('intel','amd')) {
                        throw "Early firmware selector is invalid: $destination"
                    }
                }
                $earlyFiles.Add([pscustomobject]@{
                    RelativePath = $sourceRelative
                    SourcePath = $source
                    Destination = $destination
                    Sha256 = $actual
                    Bytes = [int64]$item.Length
                    Kind = [string]$record.kind
                }) | Out-Null
            }
            foreach ($required in @('EFI/DEFENDER/FIRMWARE/CATALOG.BIN','EFI/DEFENDER/FIRMWARE/CATALOG.P7S','EFI/DEFENDER/FIRMWARE/ROOT.CER')) {
                if (@($earlyFiles.ToArray() | Where-Object Destination -eq $required).Count -ne 1) {
                    throw "Early firmware catalog is incomplete: $required"
                }
            }
            $catalogRecord = @($earlyFiles.ToArray() | Where-Object Destination -eq 'EFI/DEFENDER/FIRMWARE/CATALOG.BIN')[0]
            $signatureRecord = @($earlyFiles.ToArray() | Where-Object Destination -eq 'EFI/DEFENDER/FIRMWARE/CATALOG.P7S')[0]
            $rootRecord = @($earlyFiles.ToArray() | Where-Object Destination -eq 'EFI/DEFENDER/FIRMWARE/ROOT.CER')[0]
            if ($catalogRecord.Sha256 -ne ([string]$manifest.earlyMicrocode.catalogSha256).ToLowerInvariant() -or
                $signatureRecord.Sha256 -ne ([string]$manifest.earlyMicrocode.signatureSha256).ToLowerInvariant() -or
                $rootRecord.Sha256 -ne $rootCertificateSha256) {
                throw 'Early firmware summary hashes do not match their staged artifacts.'
            }
            if (@($earlyFiles.ToArray() | Where-Object Kind -eq 'microcode-payload').Count -ne [int]$manifest.earlyMicrocode.entries) {
                throw 'Early firmware entry count does not match the staged microcode payload count.'
            }
        }
    }
    elseif ([int]$manifest.schema -eq 1) {
        foreach ($record in @($manifest.files)) {
            $name = [string]$record.name
            if ($name -notmatch '^[A-Za-z0-9._-]{1,90}$') { throw "Firmware catalog contains an invalid name: $name" }
            $source = Join-Path $directory $name
            $sidecar = "$source.SHA"
            foreach ($path in @($source,$sidecar)) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Firmware payload file is missing: $path" }
            }
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
            $expected = ([string]$record.sha256).ToLowerInvariant()
            if ($expected -notmatch '^[0-9a-f]{64}$' -or $actual -ne $expected -or
                (Get-Content -LiteralPath $sidecar -Raw).Trim().ToLowerInvariant() -ne $expected) {
                throw "Firmware SHA-256 mismatch: $name"
            }
            $runtimeFiles.Add([pscustomobject]@{
                RelativePath = $name; SourcePath = $source; SidecarPath = $sidecar
                Sha256 = $actual; Bytes = [int64](Get-Item -LiteralPath $source).Length; Class = [string]$record.class; Devices = @()
            }) | Out-Null
        }
    }
    else {
        throw "Unsupported firmware catalog schema: $($manifest.schema)"
    }

    if (-not [string]::IsNullOrWhiteSpace($BootPinsPath) -and [string]$manifest.schema -eq 'defenderos-firmware-catalog-v2') {
        Assert-DefenderFirmwareBootPins -BootPinsPath $BootPinsPath -EarlyEnabled $earlyEnabled -ExpectedRootSha256 $rootCertificateSha256
    }
    if (-not [string]::IsNullOrWhiteSpace($KernelPinsPath) -and [string]$manifest.schema -eq 'defenderos-firmware-catalog-v2') {
        Assert-DefenderFirmwareKernelPins -KernelPinsPath $KernelPinsPath -RuntimeFiles $runtimeFiles.ToArray()
    }

    return [pscustomobject]@{
        Directory = $directory
        ManifestPath = $manifestPath
        ManifestSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash.ToLowerInvariant()
        Manifest = $manifest
        RuntimeFiles = $runtimeFiles.ToArray()
        EarlyFiles = $earlyFiles.ToArray()
        RequiresExternalFirmware = if ([string]$manifest.schema -eq 'defenderos-firmware-catalog-v2') { [bool]$manifest.requiresExternalFirmware } else { $true }
        Profile = if ([string]$manifest.schema -eq 'defenderos-firmware-catalog-v2') { [string]$manifest.profile } else { 'legacy-v1' }
        EarlyMicrocodeEnabled = $earlyEnabled
        RootCertificateSha256 = $rootCertificateSha256
    }
}
