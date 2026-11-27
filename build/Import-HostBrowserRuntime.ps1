[CmdletBinding()]
param(
    [string]$RuntimeArchive = '',
    [string]$ExpectedArchiveSha256 = '',
    [string]$Version = '151.0.7922.47',
    [string]$OutputDirectory = '',
    [string]$DownloadCacheDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$out = if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    Join-Path $root 'ports\prebuilt\host-browser-runtime'
} else { [IO.Path]::GetFullPath($OutputDirectory) }
$cacheRoot = if (-not [string]::IsNullOrWhiteSpace($DownloadCacheDirectory)) {
    [IO.Path]::GetFullPath($DownloadCacheDirectory)
} elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Join-Path $env:LOCALAPPDATA 'DefenderOS\Cache\Chromium'
} else {
    Join-Path $root 'artifacts\cache\chromium'
}
$cacheDirectory = Join-Path $cacheRoot $Version
$cachedArchive = Join-Path $cacheDirectory 'chrome-headless-shell-win64.zip'
$cachedMetadata = Join-Path $cacheDirectory 'chrome-headless-shell-win64.json'
$versionMetadataUrl = "https://googlechromelabs.github.io/chrome-for-testing/$Version.json"
$sourceUrl = "https://storage.googleapis.com/chrome-for-testing-public/$Version/win64/chrome-headless-shell-win64.zip"
$sourceBucket = 'chrome-for-testing-public'
$sourceObjectName = "$Version/win64/chrome-headless-shell-win64.zip"
$temp = Join-Path ([IO.Path]::GetTempPath()) ('defenderos-host-browser-' + [Guid]::NewGuid().ToString('N'))
$maximumEntryCount = 20000
$maximumExpandedBytes = 8GB
$maximumEntryBytes = 2GB

function Normalize-Sha256 {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $normalized = $Value.Trim().ToLowerInvariant()
    if ($normalized -notmatch '^[0-9a-f]{64}$') { throw 'ExpectedArchiveSha256 must contain exactly 64 hexadecimal characters.' }
    return $normalized
}

$expectedHash = Normalize-Sha256 -Value $ExpectedArchiveSha256

function Get-FileSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-FileMd5Base64 {
    param([Parameter(Mandatory = $true)][string]$Path)

    $stream = $null
    $md5 = $null
    try {
        $stream = [IO.File]::Open([IO.Path]::GetFullPath($Path), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $md5 = [Security.Cryptography.MD5]::Create()
        return [Convert]::ToBase64String($md5.ComputeHash($stream))
    }
    finally {
        if ($null -ne $md5) { $md5.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Assert-ExpectedHash {
    param([Parameter(Mandatory = $true)][string]$Path)
    $hash = Get-FileSha256 -Path $Path
    if (-not [string]::IsNullOrWhiteSpace($expectedHash) -and $hash -ne $expectedHash) {
        throw "Chrome Headless Shell archive SHA-256 mismatch. Expected $expectedHash, found $hash for $Path"
    }
    return $hash
}

# DefenderOS Chrome archive validator revision: allow-empty-seen-v1
function Get-SafeZipEntryName {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [System.Collections.Generic.HashSet[string]]$Seen
    )
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    if ($Name.IndexOf([char]0) -ge 0) { throw 'The Chrome ZIP contains a NUL byte in an entry name.' }
    $normalized = $Name.Replace('\','/')
    if ($normalized.Length -gt 512) { throw "The Chrome ZIP contains an excessively long path: $normalized" }
    if ($normalized.StartsWith('/') -or $normalized.StartsWith('\\') -or $normalized -match '^[A-Za-z]:') {
        throw "The Chrome ZIP contains an absolute path: $normalized"
    }
    if ($normalized.Contains(':')) { throw "The Chrome ZIP contains an alternate-stream or drive path: $normalized" }
    $segments = $normalized.Split('/')
    foreach ($segment in $segments) {
        if ($segment -eq '..') { throw "The Chrome ZIP contains path traversal: $normalized" }
        if ($segment -eq '.') { throw "The Chrome ZIP contains a non-canonical path: $normalized" }
    }
    $key = $normalized.TrimEnd('/')
    if (-not [string]::IsNullOrWhiteSpace($key) -and -not $Seen.Add($key)) {
        throw "The Chrome ZIP contains a duplicate case-insensitive path: $normalized"
    }
    return $normalized
}

# DefenderOS Chrome ZIP external-attribute revision: signed-int32-mode-mask-v2
function Test-ZipEntryIsSymlink {
    param([Parameter(Mandatory = $true)][IO.Compression.ZipArchiveEntry]$Entry)
    # ZipArchiveEntry.ExternalAttributes is a signed Int32. Values whose high bit
    # is set are negative in PowerShell, so a direct [uint32] cast throws even
    # though the ZIP metadata is valid. Sign-extend to Int64, shift, and mask the
    # Unix file-type nibble; this preserves the original 32-bit pattern.
    $unixMode = (([int64]$Entry.ExternalAttributes -shr 16) -band 0xF000)
    return $unixMode -eq 0xA000
}

function Assert-WindowsHeadlessArchive {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Archive not found: $Path" }
    $item = Get-Item -LiteralPath $Path
    if ($item.Length -lt 1MB -or $item.Length -gt 2GB) { throw "Archive size is outside the allowed range: $($item.Length) bytes." }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = $null
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($item.FullName)
        if ($zip.Entries.Count -lt 2 -or $zip.Entries.Count -gt $maximumEntryCount) {
            throw "Archive entry count is outside the allowed range: $($zip.Entries.Count)."
        }
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        [int64]$totalExpanded = 0
        $chromeCount = 0
        $icuCount = 0
        foreach ($entry in $zip.Entries) {
            $normalized = Get-SafeZipEntryName -Name $entry.FullName -Seen $seen
            if (Test-ZipEntryIsSymlink -Entry $entry) { throw "Archive contains a symbolic link, which is not allowed: $normalized" }
            if ($entry.Length -lt 0 -or $entry.Length -gt $maximumEntryBytes) { throw "Archive entry is too large: $normalized" }
            $totalExpanded += [int64]$entry.Length
            if ($totalExpanded -gt $maximumExpandedBytes) { throw 'Archive expanded size exceeds the 8 GB safety limit.' }
            if ($normalized -match '(?i)(^|/)chrome-headless-shell\.exe$' -and $entry.Length -gt 1MB) { $chromeCount++ }
            if ($normalized -match '(?i)(^|/)icudtl\.dat$' -and $entry.Length -gt 1MB) { $icuCount++ }
        }
        if ($chromeCount -ne 1) { throw "Archive must contain exactly one chrome-headless-shell.exe; found $chromeCount." }
        if ($icuCount -lt 1) { throw 'Archive does not contain icudtl.dat.' }
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
}

function Expand-SafeZipArchive {
    param(
        [Parameter(Mandatory = $true)][string]$Archive,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    Assert-WindowsHeadlessArchive -Path $Archive
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $destinationRoot = [IO.Path]::GetFullPath($Destination).TrimEnd('\') + '\'
    $zip = $null
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($Archive))
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $zip.Entries) {
            $normalized = Get-SafeZipEntryName -Name $entry.FullName -Seen $seen
            if ([string]::IsNullOrWhiteSpace($normalized)) { continue }
            if (Test-ZipEntryIsSymlink -Entry $entry) { throw "Archive contains a symbolic link: $normalized" }
            $windowsRelative = $normalized.Replace('/', '\')
            $destinationPath = [IO.Path]::GetFullPath((Join-Path $Destination $windowsRelative))
            if (-not $destinationPath.StartsWith($destinationRoot, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Archive entry escaped the extraction directory: $normalized"
            }
            $isDirectory = $normalized.EndsWith('/') -or [string]::IsNullOrWhiteSpace($entry.Name)
            if ($isDirectory) {
                New-Item -ItemType Directory -Force -Path $destinationPath | Out-Null
                continue
            }
            $parent = Split-Path -Parent $destinationPath
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
            $input = $null
            $output = $null
            try {
                $input = $entry.Open()
                $output = New-Object IO.FileStream -ArgumentList $destinationPath,([IO.FileMode]::CreateNew),([IO.FileAccess]::Write),([IO.FileShare]::None)
                $input.CopyTo($output)
            }
            finally {
                if ($null -ne $output) { $output.Dispose() }
                if ($null -ne $input) { $input.Dispose() }
            }
            if ((Get-Item -LiteralPath $destinationPath).Length -ne $entry.Length) {
                throw "Extracted file length mismatch: $normalized"
            }
        }
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
}

# DefenderOS Chrome supply-chain revision: cft-gcs-object-md5-v4
function Get-WebResponseHeaderValue {
    param(
        [Parameter(Mandatory = $true)][ValidateNotNull()][object]$Response,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $value = $null
    try { $value = $Response.Headers[$Name] } catch { $value = $null }
    if ($null -eq $value) {
        try { $value = $Response.Headers.GetValues($Name) } catch { $value = $null }
    }
    if ($null -eq $value) { return '' }
    if ($value -is [System.Array]) {
        return (@($value | ForEach-Object { [string]$_ }) -join ',')
    }
    return [string]$value
}

function Get-OfficialObjectEvidence {
    param([Parameter(Mandatory = $true)][string]$Url)

    $headFailure = ''
    try {
        $response = Invoke-WebRequest -Uri $Url -Method Head -UseBasicParsing
        $contentLengthText = Get-WebResponseHeaderValue -Response $response -Name 'Content-Length'
        [int64]$contentLength = 0
        if (-not [int64]::TryParse($contentLengthText, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$contentLength) -or $contentLength -lt 1MB) {
            throw "The official Chrome object returned an invalid Content-Length header: '$contentLengthText'."
        }

        $hashHeader = Get-WebResponseHeaderValue -Response $response -Name 'x-goog-hash'
        $md5Match = [regex]::Match($hashHeader, '(?i)(?:^|,)\s*md5=([^,\s]+)')
        $crc32cMatch = [regex]::Match($hashHeader, '(?i)(?:^|,)\s*crc32c=([^,\s]+)')
        $md5Base64 = if ($md5Match.Success) { [string]$md5Match.Groups[1].Value } else { Get-WebResponseHeaderValue -Response $response -Name 'Content-MD5' }
        $crc32cBase64 = if ($crc32cMatch.Success) { [string]$crc32cMatch.Groups[1].Value } else { '' }
        if ([string]::IsNullOrWhiteSpace($md5Base64) -and [string]::IsNullOrWhiteSpace($expectedHash)) {
            throw 'The official Chrome object HEAD response did not expose an MD5 checksum, and no caller SHA-256 pin was supplied.'
        }

        $resolvedUrl = ''
        try {
            if ($null -ne $response.BaseResponse -and $null -ne $response.BaseResponse.ResponseUri) {
                $resolvedUrl = [string]$response.BaseResponse.ResponseUri.AbsoluteUri
            }
        }
        catch { $resolvedUrl = '' }
        if (-not [string]::IsNullOrWhiteSpace($resolvedUrl) -and -not [string]::Equals($resolvedUrl, $Url, [StringComparison]::Ordinal)) {
            throw "The official Chrome object request resolved to an unexpected URL: $resolvedUrl"
        }

        return [pscustomobject]@{
            bucket = $sourceBucket
            object_name = $sourceObjectName
            url = $Url
            resolved_url = $resolvedUrl
            evidence_source = 'gcs-object-head'
            content_length = $contentLength
            md5_base64 = $md5Base64
            crc32c_base64 = $crc32cBase64
            etag = (Get-WebResponseHeaderValue -Response $response -Name 'ETag').Trim('"')
            last_modified = Get-WebResponseHeaderValue -Response $response -Name 'Last-Modified'
        }
    }
    catch {
        $headFailure = $_.Exception.Message
        Write-Verbose "Google Cloud Storage HEAD metadata validation was unavailable: $headFailure"
    }

    # Some enterprise proxies permit GET but reject HEAD or strip x-goog-hash.
    # Fall back to the official Cloud Storage JSON metadata API and validate the
    # exact public bucket/object identity before trusting its checksums.
    $encodedObjectName = [Uri]::EscapeDataString($sourceObjectName)
    $metadataUrl = "https://storage.googleapis.com/storage/v1/b/$sourceBucket/o/$encodedObjectName`?fields=bucket%2Cname%2Csize%2Cmd5Hash%2Ccrc32c%2Cetag%2Cgeneration%2Cmetageneration%2Cupdated"
    try {
        $metadata = Invoke-RestMethod -Uri $metadataUrl -UseBasicParsing
        if (-not [string]::Equals([string]$metadata.bucket, $sourceBucket, [StringComparison]::Ordinal) -or
            -not [string]::Equals([string]$metadata.name, $sourceObjectName, [StringComparison]::Ordinal)) {
            throw "Cloud Storage metadata identified an unexpected object '$($metadata.bucket)/$($metadata.name)'."
        }

        [int64]$contentLength = 0
        if (-not [int64]::TryParse([string]$metadata.size, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$contentLength) -or $contentLength -lt 1MB) {
            throw "Cloud Storage metadata returned an invalid object size: '$($metadata.size)'."
        }
        $md5Base64 = [string]$metadata.md5Hash
        $crc32cBase64 = [string]$metadata.crc32c
        if ([string]::IsNullOrWhiteSpace($md5Base64) -and [string]::IsNullOrWhiteSpace($expectedHash)) {
            throw 'Cloud Storage metadata did not expose an MD5 checksum, and no caller SHA-256 pin was supplied.'
        }

        return [pscustomobject]@{
            bucket = [string]$metadata.bucket
            object_name = [string]$metadata.name
            url = $Url
            resolved_url = ''
            evidence_source = 'gcs-json-api'
            metadata_url = $metadataUrl
            content_length = $contentLength
            md5_base64 = $md5Base64
            crc32c_base64 = $crc32cBase64
            etag = [string]$metadata.etag
            generation = [string]$metadata.generation
            metageneration = [string]$metadata.metageneration
            last_modified = [string]$metadata.updated
        }
    }
    catch {
        $jsonFailure = $_.Exception.Message
        throw "Unable to obtain verifiable Google Cloud Storage metadata for the official Chrome archive. HEAD validation failed: $headFailure JSON metadata validation failed: $jsonFailure"
    }
}

function Assert-OfficialObjectIntegrity {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateNotNull()][object]$Evidence
    )

    $item = Get-Item -LiteralPath $Path
    if ([int64]$item.Length -ne [int64]$Evidence.content_length) {
        throw "Chrome archive length mismatch. Official object is $($Evidence.content_length) bytes; local archive is $($item.Length) bytes."
    }

    $localMd5 = ''
    $verificationBasis = ''
    if (-not [string]::IsNullOrWhiteSpace([string]$Evidence.md5_base64)) {
        $localMd5 = Get-FileMd5Base64 -Path $item.FullName
        if (-not [string]::Equals($localMd5, [string]$Evidence.md5_base64, [StringComparison]::Ordinal)) {
            throw "Chrome archive MD5 mismatch against the Google Cloud Storage object metadata. Expected '$($Evidence.md5_base64)', found '$localMd5'."
        }
        $verificationBasis = 'gcs-object-md5'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($expectedHash)) {
        [void](Assert-ExpectedHash -Path $item.FullName)
        $verificationBasis = 'caller-sha256-pin'
    }
    else {
        throw 'No verifiable object checksum is available for the official Chrome archive.'
    }

    return [pscustomobject]@{
        verified = $true
        basis = $verificationBasis
        local_md5_base64 = $localMd5
        bytes = [int64]$item.Length
    }
}

function Confirm-OfficialVersionMetadata {
    Write-Host "Validating Chrome for Testing metadata for $Version..." -ForegroundColor Cyan
    $metadata = Invoke-RestMethod -Uri $versionMetadataUrl -UseBasicParsing
    if (-not [string]::Equals([string]$metadata.version, $Version, [StringComparison]::Ordinal)) {
        throw "Chrome for Testing metadata returned version '$($metadata.version)' instead of '$Version'."
    }
    $download = @($metadata.downloads.'chrome-headless-shell' | Where-Object { [string]$_.platform -eq 'win64' }) | Select-Object -First 1
    if ($null -eq $download) { throw "Chrome for Testing metadata does not publish a win64 Headless Shell asset for $Version." }
    if (-not [string]::Equals([string]$download.url, $sourceUrl, [StringComparison]::Ordinal)) {
        throw "Chrome for Testing returned an unexpected win64 asset URL: $($download.url)"
    }

    Write-Host 'Validating Google Cloud Storage object metadata and checksums...' -ForegroundColor Cyan
    $objectEvidence = Get-OfficialObjectEvidence -Url ([string]$download.url)
    return [pscustomobject]@{
        version = [string]$metadata.version
        revision = [string]$metadata.revision
        url = [string]$download.url
        object = $objectEvidence
    }
}

function Write-CacheMetadata {
    param(
        [string]$Archive,
        [string]$Metadata,
        [string]$ArchiveHash,
        [string]$OfficialRevision,
        [ValidateSet('supplied-archive','official-download')][string]$Origin,
        [bool]$MetadataValidated,
        [bool]$ObjectIntegrityVerified,
        [string]$ObjectIntegrityBasis = '',
        [int64]$OfficialObjectBytes = 0,
        [string]$OfficialObjectMd5Base64 = '',
        [string]$OfficialObjectCrc32cBase64 = '',
        [string]$OfficialObjectEtag = '',
        [string]$LocalMd5Base64 = ''
    )
    $record = [ordered]@{
        schema = 'defenderos-host-chrome-cache-v4'
        version = $Version
        revision = $OfficialRevision
        origin = $Origin
        official_metadata_validated = $MetadataValidated
        official_download_url = $sourceUrl
        version_metadata_url = $versionMetadataUrl
        source_bucket = $sourceBucket
        source_object_name = $sourceObjectName
        bytes = (Get-Item -LiteralPath $Archive).Length
        sha256 = $ArchiveHash
        sha256_pin_supplied = -not [string]::IsNullOrWhiteSpace($expectedHash)
        object_integrity_verified = $ObjectIntegrityVerified
        object_integrity_basis = $ObjectIntegrityBasis
        official_object_bytes = $OfficialObjectBytes
        official_object_md5_base64 = $OfficialObjectMd5Base64
        official_object_crc32c_base64 = $OfficialObjectCrc32cBase64
        official_object_etag = $OfficialObjectEtag
        local_md5_base64 = $LocalMd5Base64
        cached_utc = [DateTime]::UtcNow.ToString('o')
    }
    $newMetadata = $Metadata + '.new'
    $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $newMetadata -Encoding UTF8
    Move-Item -LiteralPath $newMetadata -Destination $Metadata -Force
}

function Test-CachedArchive {
    if (-not (Test-Path -LiteralPath $cachedArchive -PathType Leaf) -or
        -not (Test-Path -LiteralPath $cachedMetadata -PathType Leaf)) { return $false }
    try {
        Assert-WindowsHeadlessArchive -Path $cachedArchive
        $metadata = Get-Content -LiteralPath $cachedMetadata -Raw | ConvertFrom-Json
        $hash = Assert-ExpectedHash -Path $cachedArchive
        $basicValid = [string]$metadata.version -eq $Version -and
            [string]$metadata.origin -match '^(supplied-archive|official-download)$' -and
            [string]$metadata.official_download_url -eq $sourceUrl -and
            [string]$metadata.sha256 -eq $hash -and
            [int64]$metadata.bytes -eq (Get-Item -LiteralPath $cachedArchive).Length
        if (-not $basicValid) { return $false }

        if ([string]$metadata.origin -eq 'official-download') {
            # Refresh the independent official evidence on every build. This
            # prevents a modified local archive and cache JSON from trusting
            # each other without consulting the CfT/GCS source of truth.
            $official = Confirm-OfficialVersionMetadata
            $integrity = Assert-OfficialObjectIntegrity -Path $cachedArchive -Evidence $official.object
            Write-CacheMetadata -Archive $cachedArchive -Metadata $cachedMetadata -ArchiveHash $hash -OfficialRevision ([string]$official.revision) -Origin 'official-download' -MetadataValidated $true -ObjectIntegrityVerified $true -ObjectIntegrityBasis ([string]$integrity.basis) -OfficialObjectBytes ([int64]$official.object.content_length) -OfficialObjectMd5Base64 ([string]$official.object.md5_base64) -OfficialObjectCrc32cBase64 ([string]$official.object.crc32c_base64) -OfficialObjectEtag ([string]$official.object.etag) -LocalMd5Base64 ([string]$integrity.local_md5_base64)
            return $true
        }

        if ([string]::IsNullOrWhiteSpace($expectedHash)) { return $false }
        Write-CacheMetadata -Archive $cachedArchive -Metadata $cachedMetadata -ArchiveHash $hash -OfficialRevision ([string]$metadata.revision) -Origin 'supplied-archive' -MetadataValidated $false -ObjectIntegrityVerified $true -ObjectIntegrityBasis 'caller-sha256-pin'
        return $true
    }
    catch {
        Write-Verbose "Cached Chrome validation failed: $($_.Exception.Message)"
        return $false
    }
}

# DefenderOS Chrome executable-version revision: chrome-version-evidence-v3
function Get-FourPartVersionToken {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $match = [regex]::Match($Value, '(?<![\d.])(\d+\.\d+\.\d+\.\d+)(?![\d.])')
    if ($match.Success) { return [string]$match.Groups[1].Value }
    return ''
}

function Invoke-ChromeVersionProbe {
    param([Parameter(Mandatory = $true)][string]$Path)

    $process = New-Object System.Diagnostics.Process
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = [IO.Path]::GetFullPath($Path)
    $startInfo.Arguments = '--version'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process.StartInfo = $startInfo

    try {
        if (-not $process.Start()) {
            return [pscustomobject]@{ exit_code = $null; output = ''; error = 'The process did not start.' }
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) {
            try { $process.Kill() } catch { }
            return [pscustomobject]@{ exit_code = $null; output = ''; error = 'The --version probe timed out after 15 seconds.' }
        }
        $stdout = [string]$stdoutTask.Result
        $stderr = [string]$stderrTask.Result
        $combined = (($stdout + [Environment]::NewLine + $stderr).Trim())
        if ($combined.Length -gt 1024) { $combined = $combined.Substring(0, 1024) }
        return [pscustomobject]@{ exit_code = [int]$process.ExitCode; output = $combined; error = '' }
    }
    catch {
        return [pscustomobject]@{ exit_code = $null; output = ''; error = [string]$_.Exception.Message }
    }
    finally {
        $process.Dispose()
    }
}

function Get-ExecutableVersionEvidence {
    param([Parameter(Mandatory = $true)][string]$Path)

    $item = Get-Item -LiteralPath $Path
    $fileVersionRaw = [string]$item.VersionInfo.FileVersion
    $productVersionRaw = [string]$item.VersionInfo.ProductVersion
    $fileVersion = Get-FourPartVersionToken -Value $fileVersionRaw
    if (-not [string]::IsNullOrWhiteSpace($fileVersion)) {
        return [pscustomobject]@{
            version = $fileVersion
            source = 'file-version-resource'
            file_version = $fileVersionRaw
            product_version = $productVersionRaw
            runtime_probe_exit_code = $null
            runtime_probe_output = ''
            runtime_probe_error = ''
        }
    }

    $productVersion = Get-FourPartVersionToken -Value $productVersionRaw
    if (-not [string]::IsNullOrWhiteSpace($productVersion)) {
        return [pscustomobject]@{
            version = $productVersion
            source = 'product-version-resource'
            file_version = $fileVersionRaw
            product_version = $productVersionRaw
            runtime_probe_exit_code = $null
            runtime_probe_output = ''
            runtime_probe_error = ''
        }
    }

    $runtimeProbe = Invoke-ChromeVersionProbe -Path $item.FullName
    $runtimeVersion = if ($runtimeProbe.exit_code -eq 0) { Get-FourPartVersionToken -Value ([string]$runtimeProbe.output) } else { '' }
    return [pscustomobject]@{
        version = $runtimeVersion
        source = if ([string]::IsNullOrWhiteSpace($runtimeVersion)) { 'unavailable' } else { 'runtime-version-output' }
        file_version = $fileVersionRaw
        product_version = $productVersionRaw
        runtime_probe_exit_code = $runtimeProbe.exit_code
        runtime_probe_output = [string]$runtimeProbe.output
        runtime_probe_error = [string]$runtimeProbe.error
    }
}

try {
    if ($Version -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw 'Chrome version must be a four-part numeric version.' }
    New-Item -ItemType Directory -Force -Path $cacheDirectory, $temp | Out-Null

    $archiveToUse = $null
    $officialRevision = ''
    $sourceOrigin = ''
    $officialMetadataValidated = $false
    $objectIntegrityVerified = $false
    $objectIntegrityBasis = ''
    [int64]$officialObjectBytes = 0
    $officialObjectMd5Base64 = ''
    $officialObjectCrc32cBase64 = ''
    $officialObjectEtag = ''
    $localArchiveMd5Base64 = ''
    if (-not [string]::IsNullOrWhiteSpace($RuntimeArchive)) {
        $candidate = [IO.Path]::GetFullPath($RuntimeArchive)
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "The supplied Chrome archive was not found: $candidate" }
        if ([string]::IsNullOrWhiteSpace($expectedHash)) {
            throw 'A supplied Chrome archive requires ExpectedArchiveSha256 because Chrome Headless Shell may not carry an Authenticode signature.'
        }
        Assert-WindowsHeadlessArchive -Path $candidate
        $candidateHash = Assert-ExpectedHash -Path $candidate
        $cachedHash = if (Test-Path -LiteralPath $cachedArchive -PathType Leaf) { Get-FileSha256 -Path $cachedArchive } else { '' }
        if ($candidateHash -ne $cachedHash) {
            $partial = $cachedArchive + '.partial'
            Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
            Copy-Item -LiteralPath $candidate -Destination $partial -Force
            Assert-WindowsHeadlessArchive -Path $partial
            $copiedHash = Assert-ExpectedHash -Path $partial
            if ($copiedHash -ne $candidateHash) { throw 'The supplied archive changed while it was copied into the cache.' }
            Move-Item -LiteralPath $partial -Destination $cachedArchive -Force
        }
        $sourceOrigin = 'supplied-archive'
        $objectIntegrityVerified = $true
        $objectIntegrityBasis = 'caller-sha256-pin'
        Write-CacheMetadata -Archive $cachedArchive -Metadata $cachedMetadata -ArchiveHash $candidateHash -OfficialRevision $officialRevision -Origin $sourceOrigin -MetadataValidated $false -ObjectIntegrityVerified $true -ObjectIntegrityBasis $objectIntegrityBasis
        $archiveToUse = $cachedArchive
        Write-Host "Using and caching the supplied Windows Chrome Headless Shell archive: $cachedArchive" -ForegroundColor Green
    }

    if (-not $archiveToUse) {
        if (Test-CachedArchive) {
            $archiveToUse = $cachedArchive
            $cachedRecord = Get-Content -LiteralPath $cachedMetadata -Raw | ConvertFrom-Json
            $officialRevision = [string]$cachedRecord.revision
            $sourceOrigin = [string]$cachedRecord.origin
            $officialMetadataValidated = [bool]$cachedRecord.official_metadata_validated
            $objectIntegrityVerified = [bool]$cachedRecord.object_integrity_verified
            $objectIntegrityBasis = [string]$cachedRecord.object_integrity_basis
            $officialObjectBytes = [int64]$cachedRecord.official_object_bytes
            $officialObjectMd5Base64 = [string]$cachedRecord.official_object_md5_base64
            $officialObjectCrc32cBase64 = [string]$cachedRecord.official_object_crc32c_base64
            $officialObjectEtag = [string]$cachedRecord.official_object_etag
            $localArchiveMd5Base64 = [string]$cachedRecord.local_md5_base64
            Write-Host "Reusing cached Windows Chrome Headless Shell $Version archive: $cachedArchive" -ForegroundColor Green
        }
        else {
            $official = Confirm-OfficialVersionMetadata
            $officialRevision = [string]$official.revision
            $sourceOrigin = 'official-download'
            $officialMetadataValidated = $true
            $officialObjectBytes = [int64]$official.object.content_length
            $officialObjectMd5Base64 = [string]$official.object.md5_base64
            $officialObjectCrc32cBase64 = [string]$official.object.crc32c_base64
            $officialObjectEtag = [string]$official.object.etag
            $downloadedHash = ''

            # A legacy or damaged cache record must not force a redownload when
            # the archive itself still matches the official GCS object.
            if (Test-Path -LiteralPath $cachedArchive -PathType Leaf) {
                try {
                    Write-Host 'Revalidating the existing cached Windows Chrome Headless Shell archive...' -ForegroundColor Cyan
                    Assert-WindowsHeadlessArchive -Path $cachedArchive
                    $downloadedHash = Assert-ExpectedHash -Path $cachedArchive
                    $integrity = Assert-OfficialObjectIntegrity -Path $cachedArchive -Evidence $official.object
                    $objectIntegrityVerified = [bool]$integrity.verified
                    $objectIntegrityBasis = [string]$integrity.basis
                    $localArchiveMd5Base64 = [string]$integrity.local_md5_base64
                    Write-CacheMetadata -Archive $cachedArchive -Metadata $cachedMetadata -ArchiveHash $downloadedHash -OfficialRevision $officialRevision -Origin $sourceOrigin -MetadataValidated $true -ObjectIntegrityVerified $objectIntegrityVerified -ObjectIntegrityBasis $objectIntegrityBasis -OfficialObjectBytes $officialObjectBytes -OfficialObjectMd5Base64 $officialObjectMd5Base64 -OfficialObjectCrc32cBase64 $officialObjectCrc32cBase64 -OfficialObjectEtag $officialObjectEtag -LocalMd5Base64 $localArchiveMd5Base64
                    $archiveToUse = $cachedArchive
                    Write-Host "Recovered and upgraded the cached Windows Headless Shell archive: $cachedArchive" -ForegroundColor Green
                }
                catch {
                    Write-Warning "Discarding an invalid cached Chrome archive: $($_.Exception.Message)"
                    Remove-Item -LiteralPath $cachedArchive, $cachedMetadata -Force -ErrorAction SilentlyContinue
                }
            }

            if (-not $archiveToUse) {
                $partial = $cachedArchive + '.partial'
                $partialReady = $false
                if (Test-Path -LiteralPath $partial -PathType Leaf) {
                    try {
                        Write-Host "Validating the previously downloaded Windows Chrome Headless Shell archive..." -ForegroundColor Cyan
                        Assert-WindowsHeadlessArchive -Path $partial
                        $downloadedHash = Assert-ExpectedHash -Path $partial
                        $integrity = Assert-OfficialObjectIntegrity -Path $partial -Evidence $official.object
                        $objectIntegrityVerified = [bool]$integrity.verified
                        $objectIntegrityBasis = [string]$integrity.basis
                        $localArchiveMd5Base64 = [string]$integrity.local_md5_base64
                        $partialReady = $true
                        Write-Host "Reusing the validated partial Chrome download: $partial" -ForegroundColor Green
                    }
                    catch {
                        Write-Warning "Discarding an incomplete or invalid cached Chrome download: $($_.Exception.Message)"
                        Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
                    }
                }
                if (-not $partialReady) {
                    Write-Host "Downloading and caching Windows Chrome Headless Shell $Version..." -ForegroundColor Cyan
                    Invoke-WebRequest -Uri $official.url -OutFile $partial -UseBasicParsing
                    Assert-WindowsHeadlessArchive -Path $partial
                    $downloadedHash = Assert-ExpectedHash -Path $partial
                    $integrity = Assert-OfficialObjectIntegrity -Path $partial -Evidence $official.object
                    $objectIntegrityVerified = [bool]$integrity.verified
                    $objectIntegrityBasis = [string]$integrity.basis
                    $localArchiveMd5Base64 = [string]$integrity.local_md5_base64
                }
                Move-Item -LiteralPath $partial -Destination $cachedArchive -Force
                Write-CacheMetadata -Archive $cachedArchive -Metadata $cachedMetadata -ArchiveHash $downloadedHash -OfficialRevision $officialRevision -Origin $sourceOrigin -MetadataValidated $true -ObjectIntegrityVerified $objectIntegrityVerified -ObjectIntegrityBasis $objectIntegrityBasis -OfficialObjectBytes $officialObjectBytes -OfficialObjectMd5Base64 $officialObjectMd5Base64 -OfficialObjectCrc32cBase64 $officialObjectCrc32cBase64 -OfficialObjectEtag $officialObjectEtag -LocalMd5Base64 $localArchiveMd5Base64
                $archiveToUse = $cachedArchive
                Write-Host "Cached Windows Headless Shell for future builds: $cachedArchive" -ForegroundColor Green
            }
        }
    }

    $archiveHash = Assert-ExpectedHash -Path $archiveToUse
    $expanded = Join-Path $temp 'expanded'
    Expand-SafeZipArchive -Archive $archiveToUse -Destination $expanded
    $chromeFiles = @(Get-ChildItem -LiteralPath $expanded -File -Filter 'chrome-headless-shell.exe' -Recurse | Where-Object { $_.Length -gt 1MB })
    if ($chromeFiles.Count -ne 1) { throw "Expected one extracted chrome-headless-shell.exe, found $($chromeFiles.Count)." }
    $chrome = $chromeFiles[0]
    $runtimeRoot = $chrome.Directory.FullName
    if (-not (Test-Path -LiteralPath (Join-Path $runtimeRoot 'icudtl.dat') -PathType Leaf)) { throw 'icudtl.dat is missing beside chrome-headless-shell.exe.' }

    $supplyChainTrustBasis = ''
    if ($sourceOrigin -eq 'official-download' -and $officialMetadataValidated -and $objectIntegrityVerified) {
        $supplyChainTrustBasis = 'official-cft-url+gcs-object-checksum'
    }
    elseif ($sourceOrigin -eq 'supplied-archive' -and -not [string]::IsNullOrWhiteSpace($expectedHash) -and $objectIntegrityVerified) {
        $supplyChainTrustBasis = 'caller-sha256-pin'
    }
    else {
        throw 'Chrome Headless Shell has no acceptable supply-chain trust evidence.'
    }

    $signatureCommand = Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue
    $signatureStatus = 'Unavailable'
    $signatureSubject = ''
    $signatureThumbprint = ''
    $signatureSupplementalAccepted = $false
    if ($null -ne $signatureCommand) {
        $signature = Get-AuthenticodeSignature -LiteralPath $chrome.FullName
        $signatureStatus = [string]$signature.Status
        if ($null -ne $signature.SignerCertificate) {
            $signatureSubject = [string]$signature.SignerCertificate.Subject
            $signatureThumbprint = [string]$signature.SignerCertificate.Thumbprint
        }

        if ($signatureStatus -eq 'Valid' -and -not [string]::IsNullOrWhiteSpace($signatureThumbprint)) {
            $signatureSupplementalAccepted = $true
        }
        elseif ($signatureStatus -eq 'NotSigned') {
            # Chrome for Testing Headless Shell can be distributed without an
            # Authenticode signature. The official CfT URL and Google Cloud
            # Storage object checksum are the mandatory trust boundary.
            $signatureSupplementalAccepted = $true
            Write-Warning "Chrome Headless Shell is not Authenticode-signed; accepting it because supply-chain verification succeeded via '$supplyChainTrustBasis'."
        }
        else {
            throw "Chrome Headless Shell contains an invalid or unverifiable Authenticode signature with status '$signatureStatus'."
        }
    }
    else {
        $signatureSupplementalAccepted = $true
        Write-Warning "Get-AuthenticodeSignature is unavailable; accepting Chrome because supply-chain verification succeeded via '$supplyChainTrustBasis'."
    }

    # Do not execute the extracted binary until mandatory supply-chain trust has been established.
    $versionEvidence = Get-ExecutableVersionEvidence -Path $chrome.FullName
    $executableVersion = [string]$versionEvidence.version
    $executableVersionSource = [string]$versionEvidence.source
    $metadataVersionFallback = $false
    if ([string]::IsNullOrWhiteSpace($executableVersion)) {
        if ($officialMetadataValidated -and [string]$sourceOrigin -eq 'official-download') {
            $executableVersion = $Version
            $executableVersionSource = 'official-cft-metadata'
            $metadataVersionFallback = $true
            Write-Warning ("Chrome Headless Shell does not expose a four-part PE or --version value; accepting version {0} from the already validated official Chrome for Testing metadata and exact official asset URL." -f $Version)
        }
        else {
            $probeDetail = if (-not [string]::IsNullOrWhiteSpace([string]$versionEvidence.runtime_probe_error)) {
                [string]$versionEvidence.runtime_probe_error
            } elseif (-not [string]::IsNullOrWhiteSpace([string]$versionEvidence.runtime_probe_output)) {
                [string]$versionEvidence.runtime_probe_output
            } else { 'No version evidence was returned.' }
            throw "The extracted Chrome executable exposes no four-part PE or --version value, and the archive was not obtained through validated official Chrome for Testing metadata. Probe detail: $probeDetail"
        }
    }
    if (-not [string]::Equals($executableVersion, $Version, [StringComparison]::Ordinal)) {
        throw "The extracted Chrome executable version is $executableVersion from '$executableVersionSource', expected $Version."
    }

    $stagedOutput = $out + '.new.' + [Guid]::NewGuid().ToString('N')
    New-Item -ItemType Directory -Force -Path $stagedOutput | Out-Null
    foreach ($file in Get-ChildItem -LiteralPath $runtimeRoot -File -Recurse) {
        $relative = $file.FullName.Substring($runtimeRoot.Length).TrimStart('\')
        if ($relative -match '(?i)\.(pdb|ilk|exp|lib)$') { continue }
        $destination = [IO.Path]::GetFullPath((Join-Path $stagedOutput $relative))
        $stageRoot = [IO.Path]::GetFullPath($stagedOutput).TrimEnd('\') + '\'
        if (-not $destination.StartsWith($stageRoot, [StringComparison]::OrdinalIgnoreCase)) { throw "Runtime file escaped staging root: $relative" }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $destination -Force
    }

    $files = @()
    foreach ($file in Get-ChildItem -LiteralPath $stagedOutput -File -Recurse | Sort-Object FullName) {
        $relative = $file.FullName.Substring($stagedOutput.Length).TrimStart('\').Replace('\','/')
        $files += [ordered]@{
            path = $relative
            bytes = $file.Length
            sha256 = Get-FileSha256 -Path $file.FullName
        }
    }
    $manifest = [ordered]@{
        schema = 'defenderos-host-browser-runtime-v3'
        version = $Version
        executable_version = $executableVersion
        executable_version_source = $executableVersionSource
        executable_version_evidence = [ordered]@{
            file_version = [string]$versionEvidence.file_version
            product_version = [string]$versionEvidence.product_version
            runtime_probe_exit_code = $versionEvidence.runtime_probe_exit_code
            runtime_probe_output = [string]$versionEvidence.runtime_probe_output
            runtime_probe_error = [string]$versionEvidence.runtime_probe_error
            official_metadata_fallback_used = $metadataVersionFallback
        }
        revision = $officialRevision
        platform = 'win-x64'
        executable = 'chrome-headless-shell.exe'
        source_archive = [IO.Path]::GetFullPath($archiveToUse)
        source_origin = $sourceOrigin
        official_download_url = $sourceUrl
        version_metadata_url = $versionMetadataUrl
        official_metadata_validated = $officialMetadataValidated
        source_sha256 = $archiveHash
        source_sha256_pin_supplied = -not [string]::IsNullOrWhiteSpace($expectedHash)
        supply_chain = [ordered]@{
            trusted = $true
            trust_basis = $supplyChainTrustBasis
            object_integrity_verified = $objectIntegrityVerified
            object_integrity_basis = $objectIntegrityBasis
            official_object_bytes = $officialObjectBytes
            official_object_md5_base64 = $officialObjectMd5Base64
            official_object_crc32c_base64 = $officialObjectCrc32cBase64
            official_object_etag = $officialObjectEtag
            local_archive_md5_base64 = $localArchiveMd5Base64
        }
        authenticode = [ordered]@{
            required = $false
            supplemental_check_accepted = $signatureSupplementalAccepted
            status = $signatureStatus
            signer_subject = $signatureSubject
            signer_thumbprint = $signatureThumbprint
        }
        extraction = [ordered]@{
            safe_path_validation = $true
            symlinks_rejected = $true
            duplicate_paths_rejected = $true
            maximum_entries = $maximumEntryCount
            maximum_expanded_bytes = [int64]$maximumExpandedBytes
        }
        generated_utc = [DateTime]::UtcNow.ToString('o')
        files = $files
    }
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stagedOutput 'host-browser-runtime.json') -Encoding UTF8

    Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
    Move-Item -LiteralPath $stagedOutput -Destination $out
    Write-Host "Host browser runtime ready: $out" -ForegroundColor Green
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath (Split-Path -Parent $out) -Directory -Filter ((Split-Path -Leaf $out) + '.new.*') -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
