Set-StrictMode -Version Latest

function Read-DefenderSha256Sidecar {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description SHA-256 sidecar is missing: $Path"
    }

    $record = (Get-Content -LiteralPath $Path -Raw).Trim()
    $match = [regex]::Match($record, '^(?<hash>[0-9A-Fa-f]{64})(?:[ \t]+\*?[^\r\n]+)?$')
    if (-not $match.Success) {
        throw "$Description SHA-256 sidecar is invalid: $Path"
    }

    return $match.Groups['hash'].Value.ToLowerInvariant()
}

function Get-DefenderFileSha256 {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required integrity payload file is missing: $Path"
    }

    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-DefenderTlsPayloadIntegrity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$RuntimeDirectory,
        [string]$StagedProviderPath = '',
        [string]$StagedRootsPath = '',
        [string]$StagedManifestPath = ''
    )

    $runtime = [IO.Path]::GetFullPath($RuntimeDirectory)
    if (-not (Test-Path -LiteralPath $runtime -PathType Container)) {
        throw "Mandatory TLS runtime directory is missing: $runtime"
    }

    $providerPath = Join-Path $runtime 'tls_fetchd.elf'
    $providerSidecarPath = Join-Path $runtime 'tls_fetchd.elf.sha256'
    $rootsPath = Join-Path $runtime 'roots.pem'
    $rootsSidecarPath = Join-Path $runtime 'roots.pem.sha256'
    $manifestPath = Join-Path $runtime 'tls-runtime.json'
    $rootsManifestPath = Join-Path $runtime 'roots.manifest.json'

    foreach ($required in @($providerPath, $providerSidecarPath, $rootsPath, $rootsSidecarPath, $manifestPath, $rootsManifestPath)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            throw "Mandatory TLS payload is incomplete: $required"
        }
    }

    $providerPinned = Read-DefenderSha256Sidecar -Path $providerSidecarPath -Description 'TLS provider'
    $rootsPinned = Read-DefenderSha256Sidecar -Path $rootsSidecarPath -Description 'Trusted roots'
    $providerActual = Get-DefenderFileSha256 -Path $providerPath
    $rootsActual = Get-DefenderFileSha256 -Path $rootsPath

    if ($providerActual -ne $providerPinned) {
        throw "TLS provider hash mismatch. Expected $providerPinned, received $providerActual."
    }
    if ($rootsActual -ne $rootsPinned) {
        throw "TLS root-store hash mismatch. Expected $rootsPinned, received $rootsActual."
    }

    try {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    }
    catch {
        throw "TLS runtime manifest is invalid JSON: $manifestPath. $($_.Exception.Message)"
    }

    if ($null -eq $manifest.provider -or $null -eq $manifest.trustStore) {
        throw "TLS runtime manifest is missing provider or trust-store records: $manifestPath"
    }

    if ([string]$manifest.schema -ne 'defenderos-tls-runtime-v3' -or [int]$manifest.abi -ne 3) {
        throw "TLS runtime manifest schema/ABI mismatch. Expected defenderos-tls-runtime-v3 ABI 3."
    }

    $manifestProviderFile = [string]$manifest.provider.file
    $manifestRootsFile = [string]$manifest.trustStore.file
    $manifestProviderHash = ([string]$manifest.provider.sha256).ToLowerInvariant()
    $manifestRootsHash = ([string]$manifest.trustStore.sha256).ToLowerInvariant()

    if ($manifestProviderFile -ne 'tls_fetchd.elf' -or $manifestRootsFile -ne 'roots.pem') {
        throw 'TLS runtime manifest payload names do not match the sealed runtime layout.'
    }
    if ($manifestProviderHash -notmatch '^[0-9a-f]{64}$' -or $manifestRootsHash -notmatch '^[0-9a-f]{64}$') {
        throw 'TLS runtime manifest contains an invalid SHA-256 value.'
    }
    if ($manifestProviderHash -ne $providerPinned) {
        throw "TLS provider manifest hash mismatch. Sidecar $providerPinned, manifest $manifestProviderHash."
    }
    if ($manifestRootsHash -ne $rootsPinned) {
        throw "TLS root-store manifest hash mismatch. Sidecar $rootsPinned, manifest $manifestRootsHash."
    }

    if (-not [string]::IsNullOrWhiteSpace($StagedProviderPath)) {
        $stagedProviderHash = Get-DefenderFileSha256 -Path $StagedProviderPath
        if ($stagedProviderHash -ne $providerPinned) {
            throw "Staged TLS provider hash mismatch. Expected $providerPinned, received $stagedProviderHash."
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($StagedRootsPath)) {
        $stagedRootsHash = Get-DefenderFileSha256 -Path $StagedRootsPath
        if ($stagedRootsHash -ne $rootsPinned) {
            throw "Staged TLS root-store hash mismatch. Expected $rootsPinned, received $stagedRootsHash."
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($StagedManifestPath)) {
        $stagedManifestHash = Get-DefenderFileSha256 -Path $StagedManifestPath
        $sourceManifestHash = Get-DefenderFileSha256 -Path $manifestPath
        if ($stagedManifestHash -ne $sourceManifestHash) {
            throw "Staged TLS manifest hash mismatch. Expected $sourceManifestHash, received $stagedManifestHash."
        }
    }

    return [pscustomobject]@{
        RuntimeDirectory = $runtime
        ProviderPath = $providerPath
        ProviderSha256 = $providerPinned
        RootsPath = $rootsPath
        RootsSha256 = $rootsPinned
        ManifestPath = $manifestPath
        ManifestSha256 = (Get-DefenderFileSha256 -Path $manifestPath)
    }
}
