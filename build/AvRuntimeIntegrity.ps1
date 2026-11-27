Set-StrictMode -Version Latest

function Assert-DefenderAvStringSet {
    param(
        [Parameter(Mandatory = $true)]$Actual,
        [Parameter(Mandatory = $true)][string[]]$Expected,
        [Parameter(Mandatory = $true)][string]$Description
    )
    # DefenderOS A/V manifest set comparison revision: materialized-difference-v1
    $actualValues = [string[]]@($Actual | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $expectedValues = [string[]]@($Expected | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $differences = @(Compare-Object -ReferenceObject $expectedValues -DifferenceObject $actualValues -CaseSensitive)
    if ($actualValues.Length -ne $expectedValues.Length -or $differences.Length -ne 0) {
        throw "$Description allowlist is invalid. Expected: $($expectedValues -join ', '); actual: $($actualValues -join ', ')."
    }
}


function Get-DefenderAvPinnedHashFromSource {
    param(
        [Parameter(Mandatory = $true)][string]$SourceText,
        [Parameter(Mandatory = $true)][string]$MethodName
    )

    $methodIndex = $SourceText.IndexOf($MethodName, [StringComparison]::Ordinal)
    if ($methodIndex -lt 0) { return '' }
    $nextMethodIndex = $SourceText.IndexOf('internal static void ', $methodIndex + $MethodName.Length, [StringComparison]::Ordinal)
    $methodText = if ($nextMethodIndex -gt $methodIndex) {
        $SourceText.Substring($methodIndex, $nextMethodIndex - $methodIndex)
    } else {
        $SourceText.Substring($methodIndex)
    }
    $matches = [regex]::Matches($methodText, '0x(?<value>[0-9a-fA-F]{2})')
    if ($matches.Count -lt 32) { return '' }
    $builder = [Text.StringBuilder]::new()
    for ($index = 0; $index -lt 32; $index++) {
        [void]$builder.Append($matches[$index].Groups['value'].Value.ToLowerInvariant())
    }
    return $builder.ToString()
}

function Test-DefenderAvKernelPins {
    param(
        [Parameter(Mandatory = $true)][string]$SourceText,
        [Parameter(Mandatory = $true)][string]$ProviderSha256
    )

    if ($SourceText -notmatch '(?m)\bAvProviderConfigured\b[^=;\r\n]*=\s*true\s*;') { return $false }
    $pinnedHash = Get-DefenderAvPinnedHashFromSource -SourceText $SourceText -MethodName 'CopyAvProviderSha256'
    return $pinnedHash -ceq $ProviderSha256.ToLowerInvariant()
}

function New-DefenderAvKernelPinSource {
    param(
        [Parameter(Mandatory = $true)][string]$ProviderSha256,
        [string]$ExistingSourceText = ''
    )

    $providerHash = $ProviderSha256.ToLowerInvariant()
    if ($providerHash -notmatch '^[0-9a-f]{64}$') { throw 'Cannot generate kernel media pins from a malformed provider SHA-256.' }

    $cdmConfigured = $false
    $cdmHash = ''
    if (-not [string]::IsNullOrWhiteSpace($ExistingSourceText)) {
        $cdmMatch = [regex]::Match($ExistingSourceText, '(?m)\bProductionCdmConfigured\b[^=;\r\n]*=\s*(?<value>true|false)\s*;', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($cdmMatch.Success -and $cdmMatch.Groups['value'].Value -ieq 'true') {
            $cdmConfigured = $true
            $cdmHash = Get-DefenderAvPinnedHashFromSource -SourceText $ExistingSourceText -MethodName 'CopyProductionCdmSha256'
            if ($cdmHash -notmatch '^[0-9a-f]{64}$') {
                throw 'Existing production CDM pins are enabled but their SHA-256 could not be preserved.'
            }
        }
    }

    $providerRows = New-Object 'System.Collections.Generic.List[string]'
    foreach ($offset in 0,8,16,24) {
        $values = New-Object 'System.Collections.Generic.List[string]'
        for ($index = $offset; $index -lt ($offset + 8); $index++) {
            [void]$values.Add(('0x' + $providerHash.Substring($index * 2, 2)))
        }
        [void]$providerRows.Add(('        ' + ($values -join ',')))
    }

    $cdmDeclaration = if ($cdmConfigured) { '    internal const bool ProductionCdmConfigured = true;' } else { '    internal const bool ProductionCdmConfigured = false;' }
    $cdmBody = if ($cdmConfigured) {
        $rows = New-Object 'System.Collections.Generic.List[string]'
        foreach ($offset in 0,8,16,24) {
            $values = New-Object 'System.Collections.Generic.List[string]'
            for ($index = $offset; $index -lt ($offset + 8); $index++) {
                [void]$values.Add(('0x' + $cdmHash.Substring($index * 2, 2)))
            }
            [void]$rows.Add(('        ' + ($values -join ',')))
        }
@"
        byte* value = stackalloc byte[32]
        {
$($rows -join ",`n")
        };
        for (int index = 0; index < 32; index++) destination[index] = value[index];
"@
    } else {
        '        for (int index = 0; index < 32; index++) destination[index] = 0;'
    }

    return @"
// DefenderOS media-provider pin revision: verified-provider-sync-v2
internal static unsafe class MediaProviderPinsGenerated
{
    internal static readonly bool AvProviderConfigured = true;
$cdmDeclaration

    internal static void CopyAvProviderSha256(byte* destination)
    {
        byte* value = stackalloc byte[32]
        {
$($providerRows -join ",`n")
        };
        for (int index = 0; index < 32; index++) destination[index] = value[index];
    }

    internal static void CopyProductionCdmSha256(byte* destination)
    {
$cdmBody
    }
}
"@
}

function Sync-DefenderAvKernelPins {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$KernelPinsPath,
        [Parameter(Mandatory = $true)][string]$ProviderSha256
    )

    $pins = [IO.Path]::GetFullPath($KernelPinsPath)
    $parent = Split-Path -Parent $pins
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        throw "Kernel media-pin source directory was not found: $parent"
    }
    $existingText = if (Test-Path -LiteralPath $pins -PathType Leaf) { Get-Content -LiteralPath $pins -Raw } else { '' }
    if (Test-DefenderAvKernelPins -SourceText $existingText -ProviderSha256 $ProviderSha256) {
        return $false
    }

    $source = New-DefenderAvKernelPinSource -ProviderSha256 $ProviderSha256 -ExistingSourceText $existingText
    $temporary = Join-Path $parent ('.' + [IO.Path]::GetFileName($pins) + '.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $backup = $pins + '.previous'
    $encoding = [Text.UTF8Encoding]::new($false)
    try {
        [IO.File]::WriteAllText($temporary, ($source.TrimStart([char[]]@([char]13,[char]10)) + "`n"), $encoding)
        $writtenText = [IO.File]::ReadAllText($temporary)
        if (-not (Test-DefenderAvKernelPins -SourceText $writtenText -ProviderSha256 $ProviderSha256)) {
            throw 'Generated kernel media-pin source failed its pre-commit validation.'
        }
        if (Test-Path -LiteralPath $pins -PathType Leaf) {
            Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            try {
                [IO.File]::Replace($temporary, $pins, $backup, $true)
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            } catch {
                Move-Item -LiteralPath $temporary -Destination $pins -Force
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            }
        } else {
            Move-Item -LiteralPath $temporary -Destination $pins
        }
    } finally {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }

    $committedText = Get-Content -LiteralPath $pins -Raw
    if (-not (Test-DefenderAvKernelPins -SourceText $committedText -ProviderSha256 $ProviderSha256)) {
        throw 'Committed kernel media-pin source does not match the validated A/V provider.'
    }
    Write-Host "Synchronized kernel A/V provider pins: $pins" -ForegroundColor Yellow
    return $true
}

function Get-DefenderAvRuntimeManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RuntimeDirectory,
        [string]$KernelPinsPath = '',
        [switch]$RepairKernelPins
    )

    $directory = [IO.Path]::GetFullPath($RuntimeDirectory)
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "A/V runtime directory was not found: $directory"
    }
    $manifestPath = Join-Path $directory 'av-runtime.json'
    $providerPath = Join-Path $directory 'av_codecd.elf'
    $sidecarPath = Join-Path $directory 'av_codecd.elf.sha256'
    foreach ($path in @($manifestPath, $providerPath, $sidecarPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "A/V runtime payload is incomplete. Missing: $path"
        }
    }

    try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json }
    catch { throw "A/V runtime manifest is invalid JSON: $($_.Exception.Message)" }
    if ([string]$manifest.schema -notin @('defenderos-av-runtime-v1','defenderos-av-runtime-v2')) {
        throw "Unsupported A/V runtime schema: $($manifest.schema)"
    }
    if ([int]$manifest.abi -ne 1 -or $null -eq $manifest.provider) {
        throw 'A/V runtime manifest ABI/provider contract is invalid.'
    }
    if ([string]$manifest.provider.file -cne 'av_codecd.elf' -or
        [string]$manifest.provider.role -cne 'MediaCodecService' -or
        [string]$manifest.provider.format -cne 'static-pie' -or
        [bool]$manifest.provider.network -or [int]$manifest.provider.threads -ne 1) {
        throw 'A/V runtime provider security contract is invalid.'
    }

    $expected = (Get-Content -LiteralPath $sidecarPath -Raw).Trim().ToLowerInvariant()
    $manifestHash = ([string]$manifest.provider.sha256).ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$' -or $manifestHash -notmatch '^[0-9a-f]{64}$') {
        throw 'A/V runtime provider SHA-256 metadata is malformed.'
    }
    $item = Get-Item -LiteralPath $providerPath
    if ($item.Length -le 0 -or $item.Length -gt 64MB) {
        throw "A/V runtime provider size is outside the accepted range: $($item.Length) bytes."
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $providerPath).Hash.ToLowerInvariant()
    if ($actual -ne $expected -or $actual -ne $manifestHash) {
        throw "A/V runtime provider SHA-256 mismatch. Manifest=$manifestHash Sidecar=$expected Actual=$actual"
    }

    $licensePath = ''
    $noticePath = ''
    if ([string]$manifest.schema -eq 'defenderos-av-runtime-v2') {
        if ($null -eq $manifest.source -or [string]$manifest.source.name -cne 'FFmpeg' -or
            [string]$manifest.source.version -notmatch '^\d+\.\d+(?:\.\d+){0,2}$' -or
            [string]$manifest.source.url -notmatch '^https://(?:www\.)?ffmpeg\.org/releases/ffmpeg-[A-Za-z0-9._-]+\.tar\.xz$' -or
            [string]$manifest.source.archiveSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$manifest.source.lockSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            $null -eq $manifest.build -or [string]$manifest.build.inputSha256 -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$manifest.build.configuration -cne 'allowlist-static-pie-v2') {
            throw 'A/V runtime v2 provenance/build evidence is incomplete.'
        }
        foreach ($property in @('network','programs','encoders','muxers','devices','hardwareAcceleration')) {
            if ([bool]$manifest.build.$property) { throw "A/V runtime build security property must be false: $property" }
        }
        if ([int64]$manifest.provider.bytes -ne [int64]$item.Length) {
            throw 'A/V runtime provider byte-count evidence does not match the provider file.'
        }
        Assert-DefenderAvStringSet -Actual $manifest.provider.containers `
            -Expected @('WAV','Ogg','WebM/Matroska','MOV/MP4') -Description 'A/V container'
        Assert-DefenderAvStringSet -Actual $manifest.provider.decoders `
            -Expected @('PCM U8/S16','Vorbis','VP8','VP9','H.264','AAC') -Description 'A/V decoder'
        Assert-DefenderAvStringSet -Actual $manifest.provider.outputs `
            -Expected @('signed 16-bit interleaved PCM','BGRA8888 frame') -Description 'A/V output'
        $limits = $manifest.provider.limits
        if ([int64]$limits.inputBytes -ne 8388608 -or [int64]$limits.outputBytes -ne 16777216 -or
            [int]$limits.width -ne 4096 -or [int]$limits.height -ne 4096 -or
            [int]$limits.channels -ne 8 -or [int]$limits.sampleRate -ne 192000) {
            throw 'A/V runtime resource limits differ from the kernel ABI contract.'
        }
        if ($null -eq $manifest.licensing -or
            [string]$manifest.licensing.configuration -cne 'LGPL-only decoder/demuxer allowlist' -or
            [string]$manifest.licensing.licenseFile -cne 'FFMPEG-LICENSE.txt' -or
            [string]$manifest.licensing.noticeFile -cne 'THIRD-PARTY-NOTICES.txt') {
            throw 'A/V runtime licensing evidence is incomplete.'
        }
        $licensePath = Join-Path $directory 'FFMPEG-LICENSE.txt'
        $noticePath = Join-Path $directory 'THIRD-PARTY-NOTICES.txt'
        foreach ($evidence in @(
            @{ Path = $licensePath; Hash = [string]$manifest.licensing.licenseSha256; Description = 'FFmpeg license' },
            @{ Path = $noticePath; Hash = [string]$manifest.licensing.noticeSha256; Description = 'FFmpeg notice' }
        )) {
            if (-not (Test-Path -LiteralPath $evidence.Path -PathType Leaf) -or $evidence.Hash -notmatch '^[0-9a-fA-F]{64}$') {
                throw "$($evidence.Description) evidence file or hash is missing."
            }
            $evidenceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $evidence.Path).Hash.ToLowerInvariant()
            if ($evidenceHash -ne $evidence.Hash.ToLowerInvariant()) {
                throw "$($evidence.Description) SHA-256 mismatch."
            }
        }
    }

    $kernelPinsRepaired = $false
    if (-not [string]::IsNullOrWhiteSpace($KernelPinsPath)) {
        $pins = [IO.Path]::GetFullPath($KernelPinsPath)
        if ($RepairKernelPins) {
            $kernelPinsRepaired = Sync-DefenderAvKernelPins -KernelPinsPath $pins -ProviderSha256 $actual
        }
        if (-not (Test-Path -LiteralPath $pins -PathType Leaf)) {
            throw "Generated A/V kernel pin source was not found: $pins"
        }
        $pinText = Get-Content -LiteralPath $pins -Raw
        if (-not (Test-DefenderAvKernelPins -SourceText $pinText -ProviderSha256 $actual)) {
            throw 'Generated kernel A/V provider pins do not match the validated provider. Rerun Build-OptionalAvRuntime.ps1 to synchronize them.'
        }
    }

    $files = @($providerPath, $sidecarPath, $manifestPath)
    if ($licensePath) { $files += $licensePath }
    if ($noticePath) { $files += $noticePath }
    return [pscustomobject]@{
        Directory = $directory
        ManifestPath = $manifestPath
        Manifest = $manifest
        ProviderPath = $providerPath
        ProviderSha256 = $actual
        ProviderBytes = [int64]$item.Length
        LicensePath = $licensePath
        NoticePath = $noticePath
        Files = $files
        KernelPinsRepaired = [bool]$kernelPinsRepaired
    }
}
