Set-StrictMode -Version Latest

function Get-DefenderWindowsPortablePathKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RelativePath)

    $parts = $RelativePath.Replace('/', '\').Split('\', [StringSplitOptions]::RemoveEmptyEntries)
    $normalized = foreach ($part in $parts) {
        $part.Normalize([Text.NormalizationForm]::FormC).TrimEnd([char[]]@(' ', '.')).ToUpperInvariant()
    }
    return ($normalized -join '\')
}

function Get-DefenderWindowsPortablePathDefects {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RelativePath)

    $defects = [Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [IO.Path]::IsPathRooted($RelativePath)) {
        $defects.Add('empty-or-rooted-path')
        return $defects.ToArray()
    }
    $parts = $RelativePath.Replace('/', '\').Split('\', [StringSplitOptions]::None)
    if ($parts.Count -eq 0 -or @($parts | Where-Object { $_ -eq '' -or $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
        $defects.Add('empty-or-navigation-component')
    }
    foreach ($part in $parts) {
        if ([string]::IsNullOrEmpty($part)) { continue }
        $normalized = $part.Normalize([Text.NormalizationForm]::FormC)
        if ($normalized -match '[<>:"/\\|?*]') { $defects.Add("forbidden-character:$part") }
        if ($normalized.EndsWith(' ') -or $normalized.EndsWith('.')) { $defects.Add("trailing-dot-or-space:$part") }
        if ($normalized.Length -gt 240) { $defects.Add("component-too-long:$part") }
        foreach ($character in $normalized.ToCharArray()) {
            $code = [int][char]$character
            if ($code -lt 32 -or $code -eq 127) {
                $defects.Add("control-character:$part")
                break
            }
        }
        $trimmed = $normalized.TrimEnd([char[]]@(' ', '.'))
        $stem = ($trimmed -split '\.', 2)[0]
        if ($stem -match '^(?i:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$') {
            $defects.Add("reserved-device-name:$part")
        }
    }
    if ($RelativePath.Length -gt 30000) { $defects.Add('relative-path-too-long') }
    return @($defects | Select-Object -Unique)
}

function Get-DefenderUniversalRuntimeManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
        [string]$RuntimeDirectory
    )

    $root = [IO.Path]::GetFullPath($RuntimeDirectory)
    $manifestPath = Join-Path $root 'SYSTEM\RUNTIME\runtime-manifest.json'
    $sidecarPath = Join-Path $root 'SYSTEM\RUNTIME\runtime-manifest.sha256'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Universal runtime manifest is missing: $manifestPath"
    }
    if (-not (Test-Path -LiteralPath $sidecarPath -PathType Leaf)) {
        throw "Universal runtime manifest hash sidecar is missing: $sidecarPath"
    }

    $sidecar = (Get-Content -LiteralPath $sidecarPath -Raw).Trim()
    if ($sidecar -notmatch '^([0-9a-fA-F]{64})\s+\*?runtime-manifest\.json$') {
        throw 'Universal runtime manifest hash sidecar has an invalid format.'
    }
    $expectedManifestHash = $Matches[1].ToLowerInvariant()
    $actualManifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash.ToLowerInvariant()
    if ($actualManifestHash -ne $expectedManifestHash) {
        throw 'Universal runtime manifest SHA-256 does not match its sidecar.'
    }

    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json }
    catch { throw "Universal runtime manifest JSON is invalid: $($_.Exception.Message)" }
    if ([int]$manifest.schema -ne 4) { throw "Unsupported universal runtime manifest schema: $($manifest.schema)" }
    if ([string]$manifest.architecture -ne 'x86_64') { throw 'Universal runtime architecture must be x86_64.' }
    if (-not $manifest.files -or -not $manifest.directories -or -not $manifest.components) {
        throw 'Universal runtime manifest is incomplete.'
    }
    if ([string]$manifest.composition_model -ne 'deterministic-multi-root-elf-graph-v1') {
        throw "Unsupported universal runtime composition model: $($manifest.composition_model)"
    }

    $allowedTopLevel = @('SYSTEM','CONFIG','PROGRAMDATA','SHARES','SPOOL','USERS','TEMP')
    $seenFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $seenDirectories = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $directoryRecords = [Collections.Generic.List[string]]::new()
    $records = [Collections.Generic.List[object]]::new()
    $fileDefects = [Collections.Generic.List[string]]::new()

    foreach ($record in @($manifest.files)) {
        $relative = ([string]$record.path).Replace('/', '\')
        $pathDefects = @(Get-DefenderWindowsPortablePathDefects -RelativePath $relative)
        if ($pathDefects.Count -gt 0) {
            throw "Unsafe universal runtime manifest path: $relative ($($pathDefects -join ', '))"
        }
        $parts = $relative.Split('\', [StringSplitOptions]::RemoveEmptyEntries)
        if ($parts.Count -lt 2 -or $parts[0] -notin $allowedTopLevel) {
            throw "Universal runtime manifest path is outside the allowed image roots: $relative"
        }
        $portableKey = Get-DefenderWindowsPortablePathKey -RelativePath $relative
        if (-not $seenFiles.Add($portableKey)) { throw "Duplicate universal runtime file record: $relative" }
        $source = Join-Path $root $relative
        $expectedBytes = [long]$record.bytes
        $expectedHash = ([string]$record.sha256).ToLowerInvariant()
        if ($expectedBytes -lt 0) {
            throw "Universal runtime manifest contains an invalid byte length: $relative"
        }
        if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
            throw "Universal runtime manifest contains an invalid SHA-256: $relative"
        }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            $fileDefects.Add("missing: $relative")
            continue
        }
        $item = Get-Item -LiteralPath $source -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $fileDefects.Add("reparse point forbidden: $relative")
            continue
        }
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
        if ($item.Length -ne $expectedBytes) {
            $fileDefects.Add(("length mismatch: {0} (expected {1} bytes, actual {2} bytes)" -f $relative, $expectedBytes, $item.Length))
        }
        if ($actualHash -ne $expectedHash) {
            $fileDefects.Add(("SHA-256 mismatch: {0} (expected {1}, actual {2})" -f $relative, $expectedHash, $actualHash))
        }
        if ($item.Length -eq $expectedBytes -and $actualHash -eq $expectedHash) {
            $records.Add([pscustomobject]@{
                RelativePath = $relative
                SourcePath = $source
                Bytes = $expectedBytes
                Sha256 = $expectedHash
            })
        }
    }
    if ($fileDefects.Count -gt 0) {
        $maximumShown = [Math]::Min($fileDefects.Count, 64)
        $shown = @($fileDefects | Select-Object -First $maximumShown)
        $message = "Universal runtime payload integrity found $($fileDefects.Count) defect(s):`n  - " + ($shown -join "`n  - ")
        if ($fileDefects.Count -gt $maximumShown) {
            $message += "`n  ... $($fileDefects.Count - $maximumShown) additional defect(s)"
        }
        throw $message
    }

    foreach ($entry in @($manifest.directories)) {
        $relative = ([string]$entry).Replace('/', '\').TrimEnd('\')
        $pathDefects = @(Get-DefenderWindowsPortablePathDefects -RelativePath $relative)
        if ($pathDefects.Count -gt 0) {
            throw "Unsafe universal runtime directory path: $relative ($($pathDefects -join ', '))"
        }
        $parts = $relative.Split('\', [StringSplitOptions]::RemoveEmptyEntries)
        if ($parts.Count -lt 1 -or $parts[0] -notin $allowedTopLevel) {
            throw "Universal runtime directory is outside the allowed image roots: $relative"
        }
        $portableKey = Get-DefenderWindowsPortablePathKey -RelativePath $relative
        if (-not $seenDirectories.Add($portableKey)) { throw "Duplicate universal runtime directory record: $relative" }
        $directoryRecords.Add($relative)
        $source = Join-Path $root $relative
        if (-not (Test-Path -LiteralPath $source -PathType Container)) {
            throw "Universal runtime directory is missing: $source"
        }
        $item = Get-Item -LiteralPath $source -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Universal runtime reparse points are forbidden: $source"
        }
    }

    $manifestRelative = 'SYSTEM\RUNTIME\runtime-manifest.json'
    $sidecarRelative = 'SYSTEM\RUNTIME\runtime-manifest.sha256'
    $actualFiles = @(Get-ChildItem -LiteralPath $root -File -Recurse -Force | ForEach-Object {
        if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Universal runtime reparse points are forbidden: $($_.FullName)"
        }
        $_.FullName.Substring($root.Length).TrimStart('\').Replace('/', '\')
    })
    foreach ($relative in $actualFiles) {
        if ($relative -ieq $manifestRelative -or $relative -ieq $sidecarRelative) { continue }
        $portableKey = Get-DefenderWindowsPortablePathKey -RelativePath $relative
        if (-not $seenFiles.Contains($portableKey)) {
            throw "Universal runtime image contains an unmanifested file: $relative"
        }
    }
    if ($actualFiles.Count -ne $records.Count + 2) {
        throw 'Universal runtime image file count does not match the manifest.'
    }

    return [pscustomobject]@{
        Root = $root
        ManifestPath = $manifestPath
        ManifestSha256 = $actualManifestHash
        Manifest = $manifest
        Files = $records.ToArray()
        Directories = $directoryRecords.ToArray()
    }
}

# DefenderOS universal-runtime transactional space revision: fat32-cluster-aware-v1
function Get-DefenderUniversalRuntimeStagingRequirement {
    [CmdletBinding()]
    [OutputType([int64])]
    param(
        [Parameter(Mandatory)]
        [psobject]$Payload,

        [ValidateRange(512, 65536)]
        [int]$AllocationUnitBytes = 32768,

        [int64]$ReserveBytes = 268435456
    )

    if ($ReserveBytes -lt 0) { throw 'Universal runtime staging reserve cannot be negative.' }

    [int64]$allocatedBytes = 0
    foreach ($record in @($Payload.Files)) {
        [int64]$fileBytes = [int64]$record.Bytes
        if ($fileBytes -lt 0) {
            throw "Universal runtime staging estimate encountered a negative file length: $($record.RelativePath)"
        }
        if ($fileBytes -gt 0) {
            [int64]$clusters = [int64][Math]::Ceiling([double]$fileBytes / [double]$AllocationUnitBytes)
            $allocatedBytes += $clusters * [int64]$AllocationUnitBytes
        }
    }

    foreach ($metadataPath in @(
        [string]$Payload.ManifestPath,
        (Join-Path ([string]$Payload.Root) 'SYSTEM\RUNTIME\runtime-manifest.sha256')
    )) {
        if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) {
            throw "Universal runtime staging metadata is missing: $metadataPath"
        }
        [int64]$metadataBytes = [int64](Get-Item -LiteralPath $metadataPath -Force).Length
        if ($metadataBytes -gt 0) {
            [int64]$metadataClusters = [int64][Math]::Ceiling([double]$metadataBytes / [double]$AllocationUnitBytes)
            $allocatedBytes += $metadataClusters * [int64]$AllocationUnitBytes
        }
    }

    # FAT directory tables also consume clusters. One allocation unit per
    # manifest directory is deliberately conservative and prevents large trees
    # with many tiny files from being underestimated by raw byte totals.
    $allocatedBytes += [int64]@($Payload.Directories).Count * [int64]$AllocationUnitBytes

    if ($allocatedBytes -gt ([int64]::MaxValue - $ReserveBytes)) {
        throw 'Universal runtime staging requirement exceeds the supported Int64 range.'
    }

    return [int64]($allocatedBytes + $ReserveBytes)
}

function Copy-DefenderUniversalRuntimePayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$RuntimeDirectory,
        [Parameter(Mandatory)] [string]$DestinationRoot
    )

    $validated = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $RuntimeDirectory
    $destinationRootFull = [IO.Path]::GetFullPath($DestinationRoot)

    # DefenderOS universal-runtime destination revision: mounted-root-safe-v1
    # A mounted VHDX volume such as Z:\ already exists and must never be passed
    # to New-Item as a directory creation target. Windows PowerShell can forward
    # the drive root to Directory.CreateDirectory, which rejects that form even
    # though the volume is online and writable.
    if (-not (Test-Path -LiteralPath $destinationRootFull -PathType Container)) {
        [char[]]$directorySeparators = @(
            [IO.Path]::DirectorySeparatorChar,
            [IO.Path]::AltDirectorySeparatorChar
        )
        $pathRoot = [IO.Path]::GetPathRoot($destinationRootFull)
        $normalizedDestination = $destinationRootFull.TrimEnd($directorySeparators)
        $normalizedPathRoot = if ([string]::IsNullOrWhiteSpace($pathRoot)) {
            ''
        } else {
            $pathRoot.TrimEnd($directorySeparators)
        }

        if (-not [string]::IsNullOrWhiteSpace($normalizedPathRoot) -and
            [string]::Equals(
                $normalizedDestination,
                $normalizedPathRoot,
                [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Universal runtime destination volume is not mounted or accessible: $destinationRootFull"
        }

        New-Item -ItemType Directory -Force -Path $destinationRootFull | Out-Null
    }

    if (-not (Test-Path -LiteralPath $destinationRootFull -PathType Container)) {
        throw "Universal runtime destination root is unavailable: $destinationRootFull"
    }

    foreach ($relative in $validated.Directories | Sort-Object { $_.Length }) {
        New-Item -ItemType Directory -Force -Path (Join-Path $destinationRootFull $relative) | Out-Null
    }
    foreach ($record in $validated.Files) {
        $destination = Join-Path $destinationRootFull $record.RelativePath
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath $record.SourcePath -Destination $destination -Force
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash.ToLowerInvariant()
        if ($actualHash -ne $record.Sha256) {
            throw "Universal runtime staging SHA-256 mismatch: $($record.RelativePath)"
        }
    }
    $manifestDestination = Join-Path $destinationRootFull 'SYSTEM\RUNTIME\runtime-manifest.json'
    $sidecarDestination = Join-Path $destinationRootFull 'SYSTEM\RUNTIME\runtime-manifest.sha256'
    Copy-Item -LiteralPath $validated.ManifestPath -Destination $manifestDestination -Force
    Copy-Item -LiteralPath (Join-Path $validated.Root 'SYSTEM\RUNTIME\runtime-manifest.sha256') -Destination $sidecarDestination -Force
    $copiedManifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestDestination).Hash.ToLowerInvariant()
    if ($copiedManifestHash -ne $validated.ManifestSha256) {
        throw 'Universal runtime staged manifest SHA-256 mismatch.'
    }
    return $validated
}
