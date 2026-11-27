# DefenderOS host-browser runtime manifest contract revision: supply-chain-v3-consumer-v1

function Assert-DefenderHostBrowserRuntimeManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [object]$Manifest,

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')]
        [string]$ExpectedVersion,

        [Parameter(Mandatory = $true)]
        [string]$RuntimeRoot,

        [switch]$VerifyFiles
    )

    $schema = [string]$Manifest.schema
    if (-not [string]::Equals($schema, 'defenderos-host-browser-runtime-v3', [StringComparison]::Ordinal)) {
        throw "Unsupported host browser runtime manifest schema '$schema'. Expected 'defenderos-host-browser-runtime-v3'."
    }
    if (-not [string]::Equals([string]$Manifest.platform, 'win-x64', [StringComparison]::Ordinal)) {
        throw "Host browser runtime targets unsupported platform '$([string]$Manifest.platform)'."
    }
    if (-not [string]::Equals([string]$Manifest.version, $ExpectedVersion, [StringComparison]::Ordinal)) {
        throw "Host browser runtime version '$([string]$Manifest.version)' does not match '$ExpectedVersion'."
    }
    if (-not [string]::Equals([string]$Manifest.executable_version, $ExpectedVersion, [StringComparison]::Ordinal)) {
        throw "Host browser executable version '$([string]$Manifest.executable_version)' does not match '$ExpectedVersion'."
    }
    if (-not [string]::Equals([string]$Manifest.executable, 'chrome-headless-shell.exe', [StringComparison]::Ordinal)) {
        throw "Host browser runtime executable '$([string]$Manifest.executable)' is unsupported."
    }
    if ([string]$Manifest.source_sha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Host browser runtime source SHA-256 is missing or malformed.'
    }

    $expectedDownloadUrl = "https://storage.googleapis.com/chrome-for-testing-public/$ExpectedVersion/win64/chrome-headless-shell-win64.zip"
    if (-not [string]::Equals([string]$Manifest.official_download_url, $expectedDownloadUrl, [StringComparison]::Ordinal)) {
        throw "Host browser runtime official download URL is unexpected: '$([string]$Manifest.official_download_url)'."
    }

    $versionSource = [string]$Manifest.executable_version_source
    if ($versionSource -notmatch '^(file-version-resource|product-version-resource|runtime-version-output|official-cft-metadata)$') {
        throw "Host browser runtime uses unsupported executable-version evidence '$versionSource'."
    }
    $fallbackUsed = $Manifest.executable_version_evidence.official_metadata_fallback_used -eq $true
    if ([string]::Equals($versionSource, 'official-cft-metadata', [StringComparison]::Ordinal) -ne $fallbackUsed) {
        throw 'Host browser runtime executable-version fallback evidence is internally inconsistent.'
    }

    $origin = [string]$Manifest.source_origin
    if ($origin -notmatch '^(official-download|supplied-archive)$') {
        throw "Host browser runtime source origin '$origin' is unsupported."
    }

    $supplyChain = $Manifest.supply_chain
    if ($null -eq $supplyChain -or $supplyChain.trusted -ne $true) {
        throw 'Host browser runtime has no trusted supply-chain attestation.'
    }
    if ($supplyChain.object_integrity_verified -ne $true) {
        throw 'Host browser runtime archive object-integrity verification is missing.'
    }

    $trustBasis = [string]$supplyChain.trust_basis
    switch ($trustBasis) {
        'official-cft-url+gcs-object-checksum' {
            if (-not [string]::Equals($origin, 'official-download', [StringComparison]::Ordinal)) {
                throw 'Official CfT/GCS trust evidence is attached to a non-official source origin.'
            }
            if ($Manifest.official_metadata_validated -ne $true) {
                throw 'Official Chrome for Testing metadata validation is missing.'
            }
            if (-not [string]::Equals([string]$supplyChain.object_integrity_basis, 'gcs-object-md5', [StringComparison]::Ordinal)) {
                throw "Official Chrome archive integrity basis '$([string]$supplyChain.object_integrity_basis)' is unsupported."
            }
            [int64]$objectBytes = 0
            if (-not [int64]::TryParse([string]$supplyChain.official_object_bytes, [ref]$objectBytes) -or $objectBytes -lt 1MB) {
                throw 'Official Chrome object length evidence is missing or invalid.'
            }
            $officialMd5 = [string]$supplyChain.official_object_md5_base64
            $localMd5 = [string]$supplyChain.local_archive_md5_base64
            if ([string]::IsNullOrWhiteSpace($officialMd5) -or
                -not [string]::Equals($officialMd5, $localMd5, [StringComparison]::Ordinal)) {
                throw 'Local Chrome archive MD5 does not match the official Google Cloud Storage object metadata.'
            }
        }
        'caller-sha256-pin' {
            if (-not [string]::Equals($origin, 'supplied-archive', [StringComparison]::Ordinal)) {
                throw 'Caller SHA-256 trust evidence is attached to a non-supplied source origin.'
            }
            if ($Manifest.source_sha256_pin_supplied -ne $true) {
                throw 'The supplied Chrome archive is not bound to a caller SHA-256 pin.'
            }
            if (-not [string]::Equals([string]$supplyChain.object_integrity_basis, 'caller-sha256-pin', [StringComparison]::Ordinal)) {
                throw "Supplied Chrome archive integrity basis '$([string]$supplyChain.object_integrity_basis)' is unsupported."
            }
        }
        default {
            throw "Host browser runtime supply-chain trust basis '$trustBasis' is unsupported."
        }
    }

    if ([string]::Equals($versionSource, 'official-cft-metadata', [StringComparison]::Ordinal) -and
        (-not [string]::Equals($origin, 'official-download', [StringComparison]::Ordinal) -or
         $Manifest.official_metadata_validated -ne $true)) {
        throw 'Official metadata cannot be used as executable-version evidence for a non-official archive.'
    }

    $authenticode = $Manifest.authenticode
    if ($null -eq $authenticode) {
        throw 'Host browser runtime Authenticode evidence is missing.'
    }
    if ($authenticode.required -ne $false -or $authenticode.supplemental_check_accepted -ne $true) {
        throw 'Host browser runtime Authenticode policy evidence is inconsistent.'
    }
    $signatureStatus = [string]$authenticode.status
    if ($signatureStatus -notmatch '^(Valid|NotSigned|Unavailable)$') {
        throw "Host browser runtime Authenticode status '$signatureStatus' is not acceptable."
    }
    if ([string]::Equals($signatureStatus, 'Valid', [StringComparison]::Ordinal) -and
        [string]$authenticode.signer_thumbprint -notmatch '^[0-9A-Fa-f]{40,128}$') {
        throw 'A valid Chrome Authenticode signature is missing its signer thumbprint.'
    }

    $extraction = $Manifest.extraction
    if ($null -eq $extraction -or
        $extraction.safe_path_validation -ne $true -or
        $extraction.symlinks_rejected -ne $true -or
        $extraction.duplicate_paths_rejected -ne $true) {
        throw 'Host browser runtime safe-extraction evidence is incomplete.'
    }

    $root = [IO.Path]::GetFullPath($RuntimeRoot).TrimEnd('\')
    $rootPrefix = $root + '\'
    $records = @($Manifest.files)
    if ($records.Count -lt 1) {
        throw 'Host browser runtime manifest contains no staged files.'
    }

    $seen = @{}
    $executableRecordFound = $false
    foreach ($record in $records) {
        $relative = [string]$record.path
        $segments = @($relative.Split('/'))
        $unsafeSegment = @($segments | Where-Object { [string]::IsNullOrWhiteSpace([string]$_) -or [string]$_ -eq '.' -or [string]$_ -eq '..' }).Count -gt 0
        if ([string]::IsNullOrWhiteSpace($relative) -or
            $relative.Length -gt 240 -or
            $relative.StartsWith('/') -or
            $relative.Contains('\') -or
            $relative -match '[\x00-\x1F<>:"|?*]' -or
            $unsafeSegment) {
            throw "Host browser runtime manifest contains an unsafe path: '$relative'."
        }
        $pathKey = $relative.ToLowerInvariant()
        if ($seen.ContainsKey($pathKey)) {
            throw "Host browser runtime manifest contains a duplicate path: '$relative'."
        }
        $seen[$pathKey] = $true

        [int64]$recordBytes = 0
        if (-not [int64]::TryParse([string]$record.bytes, [ref]$recordBytes) -or $recordBytes -lt 0) {
            throw "Host browser runtime manifest contains an invalid length for '$relative'."
        }
        if ([string]$record.sha256 -notmatch '^[0-9a-f]{64}$') {
            throw "Host browser runtime manifest contains an invalid SHA-256 for '$relative'."
        }
        if ([string]::Equals($relative, 'chrome-headless-shell.exe', [StringComparison]::OrdinalIgnoreCase)) {
            $executableRecordFound = $true
        }

        if ($VerifyFiles) {
            $candidate = [IO.Path]::GetFullPath((Join-Path $root ($relative.Replace('/', [IO.Path]::DirectorySeparatorChar))))
            if (-not $candidate.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Host browser runtime file escaped its root: '$relative'."
            }
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
                throw "Host browser runtime file is missing: '$candidate'."
            }
            $item = Get-Item -LiteralPath $candidate
            if ([int64]$item.Length -ne $recordBytes) {
                throw "Host browser runtime file length mismatch for '$relative'. Expected $recordBytes; actual $($item.Length)."
            }
            $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate).Hash.ToLowerInvariant()
            if (-not [string]::Equals($actualHash, [string]$record.sha256, [StringComparison]::Ordinal)) {
                throw "Host browser runtime file hash mismatch for '$relative'."
            }
        }
    }

    if (-not $executableRecordFound) {
        throw 'Host browser runtime manifest does not inventory chrome-headless-shell.exe.'
    }

    return $Manifest
}
