[CmdletBinding()]
param(
    [string]$AndroidRuntimeReference = 'redroid/redroid:16.0.0_64only-latest',
    [string]$DarlingRelease = 'v0.1.20260608',
    [string]$DarlingAssetName = 'debs_20260608.zip',
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$DarlingArchiveSha256 = '',
    [string]$CacheDirectory = '',
    [string]$OutputLockPath = '',
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$AndroidRuntimeRoot = '',
    [string]$DarwinRuntimeRoot = '',
    [switch]$Offline,
    [switch]$ForceDownload,
    [switch]$ForceWslRebuild,
    [switch]$SkipWslBootstrap
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')

$transportInfo = Get-DefenderWslTransportInfo
if ($transportInfo.Version -lt 7 -or $transportInfo.Mode -ne 'staged-script-utf8-lf-v7-self-healing-distro') {
    throw 'The installed WSLBuildCommon.ps1 does not provide the required self-healing WSL distribution contract.'
}

if ([string]::IsNullOrWhiteSpace($CacheDirectory)) {
    $CacheDirectory = Join-Path $root '.cache\dependencies'
}
$CacheDirectory = [IO.Path]::GetFullPath($CacheDirectory)
if ([string]::IsNullOrWhiteSpace($OutputLockPath)) {
    $OutputLockPath = Join-Path $CacheDirectory 'dependency-lock.json'
}
$OutputLockPath = [IO.Path]::GetFullPath($OutputLockPath)

function Invoke-DefenderWebJson {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][hashtable]$Headers,
        [ValidateRange(1,8)][int]$Attempts = 4
    )
    $lastError = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            $response = Invoke-WebRequest -Uri $Uri -Headers $Headers -Method Get -MaximumRedirection 8 -UseBasicParsing
            if ([string]::IsNullOrWhiteSpace([string]$response.Content)) {
                throw "The server returned an empty response: $Uri"
            }
            return ($response.Content | ConvertFrom-Json)
        }
        catch {
            $lastError = $_
            if ($attempt -lt $Attempts) {
                Start-Sleep -Seconds ([Math]::Min(10, [Math]::Pow(2, $attempt)))
            }
        }
    }
    throw ("Request failed after {0} attempts: {1}`n{2}" -f $Attempts, $Uri, $lastError.Exception.Message)
}

function Resolve-OptionalDirectory {
    param(
        [string]$Path,
        [Parameter(Mandatory = $true)][string]$Description
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "$Description was not found: $full"
    }
    return $full
}

function Assert-RequiredPaths {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string[]]$RelativePaths,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $missing = @()
    foreach ($relative in $RelativePaths) {
        $candidate = Join-Path $Root $relative
        if (-not (Test-Path -LiteralPath $candidate)) {
            $missing += $candidate
        }
    }
    if ($missing.Count -gt 0) {
        throw ("{0} is incomplete. Missing:`n  {1}" -f $Description, ($missing -join "`n  "))
    }
}

function Get-VerifiedDarlingArchive {
    param(
        [Parameter(Mandatory = $true)][string]$Release,
        [Parameter(Mandatory = $true)][string]$AssetName,
        [string]$SuppliedSha256,
        [Parameter(Mandatory = $true)][string]$CacheRoot,
        [switch]$UseCachedOnly,
        [switch]$Force
    )

    $darlingDirectory = Join-Path $CacheRoot (Join-Path 'darling' $Release)
    New-Item -ItemType Directory -Force -Path $darlingDirectory | Out-Null
    $archivePath = Join-Path $darlingDirectory $AssetName
    $expectedSha256 = $SuppliedSha256.ToLowerInvariant()
    $expectedBytes = [Int64]0
    $publisherDigest = ''
    $assetUri = ''
    $releaseUri = "https://api.github.com/repos/darlinghq/darling/releases/tags/$Release"

    if ($UseCachedOnly) {
        if (-not (Test-Path -LiteralPath $OutputLockPath -PathType Leaf)) {
            throw "Offline dependency lock was not found: $OutputLockPath"
        }
        try {
            $cachedLock = Get-Content -LiteralPath $OutputLockPath -Raw | ConvertFrom-Json
        }
        catch {
            throw "Offline dependency lock is invalid JSON: $OutputLockPath. $($_.Exception.Message)"
        }
        if ([string]$cachedLock.schema -cne 'defenderos-compatibility-dependencies-wsl-v3') {
            throw "Offline dependency lock has an unsupported schema: $($cachedLock.schema)"
        }
        if ([string]$cachedLock.darling.release -cne $Release -or
            [string]$cachedLock.darling.asset -cne $AssetName) {
            throw "Offline Darling cache does not match $Release/$AssetName."
        }
        if ([string]::IsNullOrWhiteSpace($expectedSha256)) {
            $expectedSha256 = ([string]$cachedLock.darling.sha256).ToLowerInvariant()
        }
        if ($expectedSha256 -notmatch '^[0-9a-f]{64}$') {
            throw 'Offline Darling SHA-256 is missing or invalid.'
        }
        if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
            throw "Offline Darling archive was not found: $archivePath"
        }
    }
    else {
        $headers = @{
            'Accept' = 'application/vnd.github+json'
            'User-Agent' = 'DefenderOS-DependencyBootstrap/3.0'
            'X-GitHub-Api-Version' = '2022-11-28'
        }
        $githubToken = if (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) { $env:GH_TOKEN } else { $env:GITHUB_TOKEN }
        if (-not [string]::IsNullOrWhiteSpace($githubToken)) {
            $headers['Authorization'] = 'Bearer ' + $githubToken
        }
        Write-Host ("Resolving Darling release metadata: {0}" -f $Release) -ForegroundColor Cyan
        $metadata = Invoke-DefenderWebJson -Uri $releaseUri -Headers $headers
        if ([string]$metadata.tag_name -cne $Release) {
            throw "GitHub returned Darling release '$($metadata.tag_name)' instead of '$Release'."
        }
        $assets = @($metadata.assets | Where-Object { [string]$_.name -ceq $AssetName })
        if ($assets.Count -ne 1) {
            throw "Darling release $Release does not contain exactly one asset named $AssetName."
        }
        $asset = $assets[0]
        $assetUri = [string]$asset.browser_download_url
        if (-not $assetUri.StartsWith('https://github.com/darlinghq/darling/releases/download/', [StringComparison]::OrdinalIgnoreCase)) {
            throw "Darling asset URL is outside the authorized release path: $assetUri"
        }
        $expectedBytes = [Int64]$asset.size
        if ($expectedBytes -lt 1048576) {
            throw "Darling release asset is unexpectedly small: $expectedBytes bytes."
        }
        if ($null -ne $asset.PSObject.Properties['digest']) {
            $publisherDigest = [string]$asset.digest
        }
        $publisherSha256 = ''
        if ($publisherDigest -match '^sha256:([0-9a-fA-F]{64})$') {
            $publisherSha256 = $Matches[1].ToLowerInvariant()
        }
        if (-not [string]::IsNullOrWhiteSpace($expectedSha256) -and
            -not [string]::IsNullOrWhiteSpace($publisherSha256) -and
            $expectedSha256 -ne $publisherSha256) {
            throw "The supplied Darling SHA-256 does not match the publisher digest."
        }
        if ([string]::IsNullOrWhiteSpace($expectedSha256)) {
            $expectedSha256 = $publisherSha256
        }

        $reuse = $false
        if ((Test-Path -LiteralPath $archivePath -PathType Leaf) -and -not $Force) {
            $item = Get-Item -LiteralPath $archivePath
            $existingHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
            $sizeMatches = $expectedBytes -eq 0 -or $item.Length -eq $expectedBytes
            $hashMatches = [string]::IsNullOrWhiteSpace($expectedSha256) -or $existingHash -eq $expectedSha256
            if ($sizeMatches -and $hashMatches) {
                $reuse = $true
                Write-Host ("Reusing verified Darling archive: {0}" -f $archivePath) -ForegroundColor Green
            }
        }
        if (-not $reuse) {
            Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
            Write-Host ("Downloading Darling runtime packages: {0}" -f $AssetName) -ForegroundColor Cyan
            $assetHeaders = @{
                'Accept' = 'application/octet-stream'
                'User-Agent' = 'DefenderOS-DependencyBootstrap/3.0'
            }
            Invoke-DefenderDownload -Uri $assetUri -Destination $archivePath -Headers $assetHeaders
        }
    }

    $archiveItem = Get-Item -LiteralPath $archivePath
    if ($expectedBytes -gt 0 -and $archiveItem.Length -ne $expectedBytes) {
        throw "Darling archive size mismatch. Expected $expectedBytes bytes, received $($archiveItem.Length)."
    }
    $actualSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($expectedSha256) -and $actualSha256 -ne $expectedSha256) {
        throw "Darling archive SHA-256 mismatch. Expected $expectedSha256, received $actualSha256."
    }

    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
        try {
            $debEntries = @($zip.Entries | Where-Object { $_.FullName -match '(?i)\.deb$' -and $_.Length -gt 0 })
            if ($debEntries.Count -eq 0) { throw 'The archive contains no Debian packages.' }
            foreach ($entry in $zip.Entries) {
                $normalized = $entry.FullName.Replace('\', '/')
                if ($normalized.StartsWith('/') -or $normalized -match '(^|/)\.\.(/|$)') {
                    throw "Unsafe ZIP path: $($entry.FullName)"
                }
            }
        }
        finally {
            $zip.Dispose()
        }
    }
    catch {
        throw "Darling archive validation failed: $archivePath. $($_.Exception.Message)"
    }

    if ([string]::IsNullOrWhiteSpace($expectedSha256)) {
        Write-Warning 'The publisher did not provide a SHA-256 digest. The downloaded archive hash is recorded and enforced by the dependency lock.'
    }
    return [pscustomobject]@{
        Path = [IO.Path]::GetFullPath($archivePath)
        Bytes = $archiveItem.Length
        Sha256 = $actualSha256
        ReleaseUri = $releaseUri
        AssetUri = $assetUri
        PublisherDigest = $publisherDigest
    }
}

if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'Get-CompatibilityDependencies.ps1 must run on 64-bit Windows.'
}
if ([string]::IsNullOrWhiteSpace($AndroidRuntimeReference) -or
    $AndroidRuntimeReference -notmatch '^[0-9A-Za-z][0-9A-Za-z._/:@-]+$') {
    throw "Unsafe Android runtime reference: $AndroidRuntimeReference"
}
if ($DarlingRelease -notmatch '^v[0-9A-Za-z._-]+$') {
    throw "Unsafe Darling release tag: $DarlingRelease"
}
if ($DarlingAssetName -notmatch '^[0-9A-Za-z._-]+\.zip$') {
    throw "Unsafe Darling asset name: $DarlingAssetName"
}
if ($WslDistribution -notmatch '^[0-9A-Za-z._-]{1,64}$') {
    throw "Unsafe WSL distribution name: $WslDistribution"
}
if ($Offline -and $ForceDownload) {
    throw '-Offline cannot be combined with -ForceDownload.'
}
if ($Offline -and $ForceWslRebuild) {
    throw '-Offline cannot be combined with -ForceWslRebuild.'
}

if (-not ([Net.ServicePointManager]::SecurityProtocol -band [Net.SecurityProtocolType]::Tls12)) {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

New-Item -ItemType Directory -Force -Path $CacheDirectory, (Split-Path -Parent $OutputLockPath) | Out-Null
$androidOverride = Resolve-OptionalDirectory -Path $AndroidRuntimeRoot -Description 'Android x86-64 runtime-root override'
$darwinOverride = Resolve-OptionalDirectory -Path $DarwinRuntimeRoot -Description 'Darling x86-64 runtime-root override'
if (-not [string]::IsNullOrWhiteSpace($androidOverride)) {
    $standardRoot = $androidOverride
    if (-not (Test-Path -LiteralPath (Join-Path $standardRoot 'system\bin\init'))) {
        $standardRoot = Join-Path $androidOverride 'usr\lib\android'
    }
    Assert-RequiredPaths -Root $standardRoot -Description 'Android runtime-root override' -RelativePaths @(
        'system\bin\init', 'system\bin\servicemanager', 'system\bin\app_process64',
        'system\bin\cmd', 'system\bin\am'
    )
}
if (-not [string]::IsNullOrWhiteSpace($darwinOverride)) {
    Assert-RequiredPaths -Root $darwinOverride -Description 'Darling runtime-root override' -RelativePaths @(
        'usr\bin\darling'
    )
    $darlingServerCandidates = @(
        'usr\libexec\darling\darlingserver',
        'usr\libexec\darling\bin\darlingserver',
        'usr\bin\darlingserver',
        'usr\lib\darling\bin\darlingserver',
        'usr\libexec\darlingserver',
        'usr\local\bin\darlingserver',
        'usr\local\libexec\darling\darlingserver',
        'usr\local\libexec\darling\bin\darlingserver',
        'opt\darling\bin\darlingserver'
    )
    $serverFound = $false
    foreach ($relativePath in $darlingServerCandidates) {
        if (Test-Path -LiteralPath (Join-Path $darwinOverride $relativePath) -PathType Leaf) {
            $serverFound = $true
            break
        }
    }
    if (-not $serverFound) {
        foreach ($searchRoot in @('usr', 'opt')) {
            $candidateRoot = Join-Path $darwinOverride $searchRoot
            if (Test-Path -LiteralPath $candidateRoot -PathType Container) {
                $discoveredServer = Get-ChildItem -LiteralPath $candidateRoot -Filter 'darlingserver' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($null -ne $discoveredServer) {
                    $serverFound = $true
                    break
                }
            }
        }
    }
    if (-not $serverFound) {
        throw ("Darling runtime-root override does not contain a darlingserver executable. Checked known layouts and recursively searched usr/opt. Known layouts: {0}" -f
            ($darlingServerCandidates -join ', '))
    }
}

$wslInfo = Ensure-DefenderWslDistribution -Distribution $WslDistribution `
    -CacheDirectory $CacheDirectory -Offline:$Offline -ForceRebuild:$ForceWslRebuild
Write-Host ("WSL build environment: {0} ({1} {2}, WSL {3})" -f
    $wslInfo.Name, $wslInfo.OsId, $wslInfo.OsVersion, $wslInfo.Version) -ForegroundColor Green

$sourceRootWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $root
$bootstrapScriptWsl = $sourceRootWsl.TrimEnd('/') + '/build/Bootstrap-WSLBuildEnvironment.sh'
$bootstrapArguments = @('bash', (ConvertTo-DefenderBashLiteral -Value $bootstrapScriptWsl))
if ($Offline -or $SkipWslBootstrap) { $bootstrapArguments += '--offline' }
$bootstrapCommand = $bootstrapArguments -join ' '
$bootstrap = Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $bootstrapCommand -Description 'Prepare the Ubuntu WSL build toolchain' -StreamOutput

$darling = $null
if ([string]::IsNullOrWhiteSpace($darwinOverride)) {
    $darling = Get-VerifiedDarlingArchive -Release $DarlingRelease -AssetName $DarlingAssetName `
        -SuppliedSha256 $DarlingArchiveSha256 -CacheRoot $CacheDirectory `
        -UseCachedOnly:$Offline -Force:$ForceDownload
}
else {
    Write-Host ("Using supplied Darling runtime root without downloading a release archive: {0}" -f $darwinOverride) -ForegroundColor Cyan
}

$outputLockWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $OutputLockPath
$acquireScriptWsl = $sourceRootWsl.TrimEnd('/') + '/build/Acquire-CompatibilityDependencies-WSL.sh'
$arguments = @(
    'bash', (ConvertTo-DefenderBashLiteral -Value $acquireScriptWsl),
    '--source-root', (ConvertTo-DefenderBashLiteral -Value $sourceRootWsl),
    '--android-reference', (ConvertTo-DefenderBashLiteral -Value $AndroidRuntimeReference),
    '--darling-release', (ConvertTo-DefenderBashLiteral -Value $DarlingRelease),
    '--darling-asset', (ConvertTo-DefenderBashLiteral -Value $DarlingAssetName),
    '--lock-output', (ConvertTo-DefenderBashLiteral -Value $outputLockWsl)
)
if ($null -ne $darling) {
    $darlingArchiveWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $darling.Path
    $arguments += @(
        '--darling-archive', (ConvertTo-DefenderBashLiteral -Value $darlingArchiveWsl),
        '--darling-sha256', (ConvertTo-DefenderBashLiteral -Value $darling.Sha256)
    )
}
if ($Offline) { $arguments += '--offline' }
if ($ForceDownload) { $arguments += '--force' }
if (-not [string]::IsNullOrWhiteSpace($androidOverride)) {
    $arguments += @('--android-override', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $androidOverride)))
}
if (-not [string]::IsNullOrWhiteSpace($darwinOverride)) {
    $arguments += @('--darwin-override', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $darwinOverride)))
}
$acquire = Invoke-DefenderWslCapture -Distribution $WslDistribution -Command ($arguments -join ' ') -Description 'Acquire and materialize Android and Darling runtime roots' -StreamOutput

if (-not (Test-Path -LiteralPath $OutputLockPath -PathType Leaf)) {
    throw "Compatibility dependency lock was not produced: $OutputLockPath"
}
try {
    $lock = Get-Content -LiteralPath $OutputLockPath -Raw | ConvertFrom-Json
}
catch {
    throw "Compatibility dependency lock is invalid JSON: $OutputLockPath. $($_.Exception.Message)"
}
if ([string]$lock.schema -cne 'defenderos-compatibility-dependencies-wsl-v3') {
    throw "Compatibility dependency lock has an unsupported schema: $($lock.schema)"
}
if ($lock.build_environment.container_engine -ne $false) {
    throw 'Compatibility dependency lock does not assert a container-engine-free build.'
}
if ([string]$lock.android.requested_reference -cne $AndroidRuntimeReference -and
    [string]::IsNullOrWhiteSpace($androidOverride)) {
    throw "Android dependency lock mismatch. Requested '$AndroidRuntimeReference'; received '$($lock.android.requested_reference)'."
}
if ([string]::IsNullOrWhiteSpace($darwinOverride)) {
    if ([string]$lock.darling.release -cne $DarlingRelease -or
        [string]$lock.darling.asset -cne $DarlingAssetName -or
        ([string]$lock.darling.sha256).ToLowerInvariant() -ne $darling.Sha256) {
        throw 'Darling dependency lock does not match the verified release archive.'
    }
}
else {
    if ([string]$lock.darling.source -cne 'local-runtime-root') {
        throw 'Darling dependency lock does not identify the supplied local runtime root.'
    }
    if ([string]::IsNullOrWhiteSpace([string]$lock.darling.sha256) -or
        [string]$lock.darling.sha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Darling dependency lock did not record a valid local-root attestation.'
    }
}

Write-Host ''
Write-Host 'Compatibility dependencies are acquired, materialized, and locked without a container engine.' -ForegroundColor Green
Write-Host ("Android : {0}" -f $lock.android.resolved_reference)
Write-Host ("Darling : {0}" -f $lock.darling.runtime_root)
Write-Host ("Lock    : {0}" -f $OutputLockPath)

[IO.Path]::GetFullPath($OutputLockPath)
