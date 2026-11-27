Set-StrictMode -Version Latest

function Get-DefenderBasicPayloadManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$PayloadDirectory)

    $root = [IO.Path]::GetFullPath($PayloadDirectory)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw "Fusion Basic payload directory was not found: $root"
    }
    $manifestPath = Join-Path $root 'defender-basic-payload.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Fusion Basic payload manifest was not found: $manifestPath"
    }
    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json }
    catch { throw "Fusion Basic payload manifest is not valid JSON: $($_.Exception.Message)" }
    if ($manifest.schema -ne 'defender-basic-payload-v1' -or -not $manifest.files) {
        throw 'Fusion Basic payload manifest has an unsupported schema or contains no files.'
    }

    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $validated = [Collections.Generic.List[object]]::new()
    foreach ($record in @($manifest.files)) {
        $relative = ([string]$record.path).Replace('/', '\')
        $segments = @($relative.Split('\'))
        if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or
            $segments -contains '' -or $segments -contains '.' -or $segments -contains '..' -or
            $relative.IndexOfAny([char[]]@(':','*','?','"','<','>','|')) -ge 0 -or -not $seen.Add($relative)) {
            throw "Unsafe or duplicate Fusion Basic payload path: $relative"
        }
        $source = [IO.Path]::GetFullPath((Join-Path $root $relative))
        $rootPrefix = $root.TrimEnd('\') + '\'
        if (-not $source.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase)) {
            throw "Fusion Basic payload path escapes its root: $relative"
        }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Fusion Basic payload file is missing: $source"
        }
        $expectedHash = ([string]$record.sha256).ToLowerInvariant()
        if ($expectedHash -notmatch '^[0-9a-f]{64}$') { throw "Invalid Fusion Basic SHA-256: $relative" }
        $file = Get-Item -LiteralPath $source
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
        if ($file.Length -ne [int64]$record.bytes -or $actualHash -ne $expectedHash) {
            throw "Fusion Basic payload integrity mismatch: $relative"
        }
        $validated.Add([pscustomobject]@{
            RelativePath = $relative
            SourcePath = $source
            Bytes = [int64]$file.Length
            Sha256 = $actualHash
        })
    }
    return [pscustomobject]@{
        Root = $root
        ManifestPath = $manifestPath
        Manifest = $manifest
        Files = $validated.ToArray()
        ManifestSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash.ToLowerInvariant()
        TotalBytes = [int64](@($validated | Measure-Object -Property Bytes -Sum).Sum)
    }
}

function Copy-DefenderBasicPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PayloadDirectory,
        [Parameter(Mandatory)][string]$DestinationRoot
    )
    $payload = Get-DefenderBasicPayloadManifest -PayloadDirectory $PayloadDirectory
    $destination = [IO.Path]::GetFullPath($DestinationRoot)
    $copied = [Collections.Generic.List[string]]::new()
    foreach ($record in $payload.Files) {
        $target = Join-Path $destination $record.RelativePath
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        Copy-Item -LiteralPath $record.SourcePath -Destination $target -Force
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
        if ($actual -ne $record.Sha256 -or (Get-Item -LiteralPath $target).Length -ne $record.Bytes) {
            throw "Fusion Basic payload copy verification failed: $($record.RelativePath)"
        }
        $copied.Add($target)
    }
    $manifestTarget = Join-Path $destination 'SYSTEM\SDK\DEFENDERBASIC\PAYLOAD.JSON'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $manifestTarget) | Out-Null
    Copy-Item -LiteralPath $payload.ManifestPath -Destination $manifestTarget -Force
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $manifestTarget).Hash.ToLowerInvariant() -ne $payload.ManifestSha256) {
        throw 'Fusion Basic payload manifest copy verification failed.'
    }
    $copied.Add($manifestTarget)
    return [pscustomobject]@{
        ManifestSha256 = $payload.ManifestSha256
        Files = $copied.ToArray()
        TotalBytes = $payload.TotalBytes
    }
}
