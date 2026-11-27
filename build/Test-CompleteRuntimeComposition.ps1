[CmdletBinding()]
param(
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$AndroidRuntimeRoot = '/opt/defender/runtime-roots/android',
    [string]$DarwinRuntimeRoot = '/opt/defender/runtime-roots/darling',
    [string]$WindowsRuntimeRoot = '',
    [switch]$SourceOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot

if ($env:OS -ne 'Windows_NT') {
    throw 'Test-CompleteRuntimeComposition.ps1 must run on Windows.'
}

. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')
$transport = Get-DefenderWslTransportInfo
if ($transport.Version -lt 7) {
    throw "WSL transport v7 or later is required; found v$($transport.Version)."
}

$sourceRootWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $root
$sourceTest = $sourceRootWsl.TrimEnd('/') + '/build/Test-DefinitiveRuntimeCompositionSource.py'
Invoke-DefenderWslCapture -Distribution $WslDistribution `
    -Command ('python3 ' + (ConvertTo-DefenderBashLiteral -Value $sourceTest)) `
    -Description 'Validate definitive runtime-composition source contracts' `
    -StreamOutput | Out-Null

if ($SourceOnly) {
    Write-Host 'Fusion OS definitive runtime-composition source validation passed.' -ForegroundColor Green
    return
}

$preflight = $sourceRootWsl.TrimEnd('/') + '/build/Preflight-UniversalRuntimeComposition.sh'
$exports = @(
    ('export DEFENDER_RUNTIME_ROOTFS=/'),
    ('export DEFENDER_ANDROID_RUNTIME_ROOT=' + (ConvertTo-DefenderBashLiteral -Value $AndroidRuntimeRoot)),
    ('export DEFENDER_DARWIN_RUNTIME_ROOT=' + (ConvertTo-DefenderBashLiteral -Value $DarwinRuntimeRoot))
)
if (-not [string]::IsNullOrWhiteSpace($WindowsRuntimeRoot)) {
    $exports += ('export DEFENDER_WINDOWS_RUNTIME_ROOT=' + (ConvertTo-DefenderBashLiteral -Value $WindowsRuntimeRoot))
}
$exports += ('bash ' + (ConvertTo-DefenderBashLiteral -Value $preflight))
Invoke-DefenderWslCapture -Distribution $WslDistribution `
    -Command ($exports -join "`n") `
    -Description 'Run complete multi-root runtime-composition preflight' `
    -StreamOutput | Out-Null

$analysis = Join-Path $root 'artifacts\runtime-analysis'
$required = @(
    'all-elf-files.json', 'dependency-graph.json', 'unresolved-dependencies.json',
    'path-collisions.json', 'soname-collisions.json', 'interpreter-report.json',
    'symbol-version-report.json', 'symlink-report.json', 'plugin-report.json',
    'root-ownership.json', 'root-provenance.json', 'soname-providers.json', 'deduplications.json', 'staging-plan.json', 'kernel-contracts.json', 'runtime-smoke-self-test.json', 'runtime-transfer-self-test.json', 'portable-case-vault-self-test.json', 'portable-directory-self-test.json', 'windows-path-self-test.json', 'composition-self-test.json', 'runtime-analysis-publication-self-test.json'
)
$missing = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $analysis $_) -PathType Leaf) })
if ($missing.Count -gt 0) {
    throw ('Runtime preflight did not produce required reports: ' + ($missing -join ', '))
}
Write-Host 'Fusion OS complete runtime-composition preflight passed.' -ForegroundColor Green
Write-Host ("Reports: {0}" -f $analysis)
