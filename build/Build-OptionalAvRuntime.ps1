[CmdletBinding()]
param(
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$SourceLockPath = '',
    [string]$FFmpegSourceArchive = '',
    [string]$CacheDirectory = '',
    [ValidateRange(1,64)][int]$Jobs = 4,
    [switch]$Offline,
    [switch]$ForceRebuild,
    [switch]$ForceSourceDownload,
    [switch]$DownloadSourceOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')
. (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')

if ($WslDistribution -notmatch '^[0-9A-Za-z._-]{1,64}$') { throw "Unsafe WSL distribution name: $WslDistribution" }
if (-not (Test-DefenderWslDistributionExists -Distribution $WslDistribution)) {
    throw "The dedicated WSL build distribution '$WslDistribution' is not installed. Run Build-Everything.ps1 once without -SkipWslBootstrap."
}
$health = Get-DefenderWslDistributionHealth -Distribution $WslDistribution
if (-not $health.Healthy) { throw "The dedicated WSL build distribution '$WslDistribution' is unavailable.`n$($health.Capture.Output -join "`n")" }

if ([string]::IsNullOrWhiteSpace($SourceLockPath)) { $SourceLockPath = Join-Path $root 'CONFIG\av-runtime.lock.json' }
$SourceLockPath = [IO.Path]::GetFullPath($SourceLockPath)
if (-not (Test-Path -LiteralPath $SourceLockPath -PathType Leaf)) { throw "A/V source lock was not found: $SourceLockPath" }
if ([string]::IsNullOrWhiteSpace($CacheDirectory)) { $CacheDirectory = Join-Path $root '.cache\sources\ffmpeg' }
$CacheDirectory = [IO.Path]::GetFullPath($CacheDirectory)
New-Item -ItemType Directory -Force -Path $CacheDirectory | Out-Null

$scriptPath = Join-Path $root 'ports\scripts\Build-AvRuntimeFromLock.sh'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw "A/V build entrypoint is missing: $scriptPath" }
$scriptWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $scriptPath
$lockWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $SourceLockPath
$cacheWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $CacheDirectory
$arguments = @(
    'bash', (ConvertTo-DefenderBashLiteral -Value $scriptWsl),
    '--lock', (ConvertTo-DefenderBashLiteral -Value $lockWsl),
    '--cache', (ConvertTo-DefenderBashLiteral -Value $cacheWsl),
    '--jobs', $Jobs.ToString([Globalization.CultureInfo]::InvariantCulture)
)
if (-not [string]::IsNullOrWhiteSpace($FFmpegSourceArchive)) {
    $archive = [IO.Path]::GetFullPath($FFmpegSourceArchive)
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw "FFmpeg source archive was not found: $archive" }
    $archiveWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $archive
    $arguments += @('--archive', (ConvertTo-DefenderBashLiteral -Value $archiveWsl))
}
if ($Offline) { $arguments += '--offline' }
if ($ForceRebuild) { $arguments += '--force' }
if ($ForceSourceDownload) { $arguments += '--force-download' }
if ($DownloadSourceOnly) { $arguments += '--download-only' }

# DefenderOS A/V resume revision: synchronize-pins-before-wsl-reuse-v3
if (-not $ForceRebuild -and -not $DownloadSourceOnly) {
    $existingRuntimeDirectory = Join-Path $root 'ports\prebuilt\av-runtime'
    if (Test-Path -LiteralPath (Join-Path $existingRuntimeDirectory 'av-runtime.json') -PathType Leaf) {
        $existingPayload = $null
        try {
            $existingPayload = Get-DefenderAvRuntimeManifest -RuntimeDirectory $existingRuntimeDirectory
        } catch {
            Write-Verbose "Existing A/V runtime cannot be reused before WSL validation: $($_.Exception.Message)"
        }
        if ($null -ne $existingPayload) {
            [void](Sync-DefenderAvKernelPins `
                -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs') `
                -ProviderSha256 $existingPayload.ProviderSha256)
        }
    }
}

$operationTitle = if ($DownloadSourceOnly) { '==> Cache the hash-pinned FFmpeg source archive' } else { '==> Build or reuse the hash-pinned optional FFmpeg A/V runtime' }
$operationDescription = if ($DownloadSourceOnly) { 'Cache the optional Fusion OS A/V runtime source' } else { 'Build the optional Fusion OS A/V runtime' }
Write-Host $operationTitle -ForegroundColor Cyan
Invoke-DefenderWslCapture -Distribution $WslDistribution -Command ($arguments -join ' ') `
    -Description $operationDescription -StreamOutput | Out-Null

if ($DownloadSourceOnly) {
    return [IO.Path]::GetFullPath($CacheDirectory)
}

$payload = Get-DefenderAvRuntimeManifest `
    -RuntimeDirectory (Join-Path $root 'ports\prebuilt\av-runtime') `
    -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs') `
    -RepairKernelPins
$reports = Join-Path $root 'artifacts\reports'
New-Item -ItemType Directory -Force -Path $reports | Out-Null
$reportPath = Join-Path $reports 'av-runtime-build.json'
$report = [ordered]@{
    schema = 'defenderos-av-runtime-build-v1'
    completed_utc = [DateTime]::UtcNow.ToString('o')
    source_lock = $SourceLockPath
    source_lock_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $SourceLockPath).Hash.ToLowerInvariant()
    manifest = $payload.ManifestPath
    manifest_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $payload.ManifestPath).Hash.ToLowerInvariant()
    provider = $payload.ProviderPath
    provider_sha256 = $payload.ProviderSha256
    provider_bytes = $payload.ProviderBytes
    kernel_pins = [IO.Path]::GetFullPath((Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs'))
    result = 'VALIDATED'
}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
Write-Host "Validated optional A/V runtime: $($payload.ProviderSha256)" -ForegroundColor Green
Write-Host "A/V build report: $reportPath"
return $payload
