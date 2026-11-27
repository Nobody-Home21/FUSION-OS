[CmdletBinding()]
param(
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$CacheDirectory = '',
    [switch]$ForceRebuild,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')

$transportInfo = Get-DefenderWslTransportInfo
if ($transportInfo.Version -lt 7 -or $transportInfo.Mode -ne 'staged-script-utf8-lf-v7-self-healing-distro') {
    throw 'The installed WSL transport is not the Fusion OS v7 self-healing implementation.'
}
if ([string]::IsNullOrWhiteSpace($CacheDirectory)) {
    $CacheDirectory = Join-Path $root '.cache\dependencies'
}
$CacheDirectory = [IO.Path]::GetFullPath($CacheDirectory)

$info = Ensure-DefenderWslDistribution -Distribution $WslDistribution `
    -CacheDirectory $CacheDirectory -ForceRebuild:$ForceRebuild -Offline:$Offline

Write-Host 'Fusion OS WSL build environment is healthy.' -ForegroundColor Green
Write-Host ("Distribution : {0}" -f $info.Name)
Write-Host ("Ubuntu       : {0} {1}" -f $info.OsId, $info.OsVersion)
Write-Host ("Architecture : {0}" -f $info.Architecture)
Write-Host ("Backing disk : {0}" -f $info.BackingStore)
Write-Host ("Transport    : {0}" -f $transportInfo.Mode)
