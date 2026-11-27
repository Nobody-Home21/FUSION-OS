[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FirstBuildRoot,
    [Parameter(Mandatory)][string]$SecondBuildRoot,
    [string]$OutputPath = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-NormalizedJsonHash {
    param([Parameter(Mandatory)][string]$Path)
    $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    function Remove-VolatileFields([object]$Value) {
        if ($null -eq $Value) { return $null }
        if ($Value -is [Collections.IDictionary]) {
            $ordered = [ordered]@{}
            foreach ($key in @($Value.Keys | Sort-Object)) {
                if ($key -in @('generated_utc','completed_utc','started_utc','build_log','work_root','path')) { continue }
                $ordered[$key] = Remove-VolatileFields $Value[$key]
            }
            return $ordered
        }
        if ($Value -is [Management.Automation.PSCustomObject]) {
            $ordered = [ordered]@{}
            foreach ($property in @($Value.PSObject.Properties | Sort-Object Name)) {
                if ($property.Name -in @('generated_utc','completed_utc','started_utc','build_log','work_root')) { continue }
                $ordered[$property.Name] = Remove-VolatileFields $property.Value
            }
            return $ordered
        }
        if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) {
            return @($Value | ForEach-Object { Remove-VolatileFields $_ })
        }
        return $Value
    }
    $normalized = Remove-VolatileFields $data
    $json = $normalized | ConvertTo-Json -Depth 100 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

$first = [IO.Path]::GetFullPath($FirstBuildRoot)
$second = [IO.Path]::GetFullPath($SecondBuildRoot)
$comparisons = @(
    @{ Name='runtime-manifest'; Relative='artifacts\universal-runtime\image\SYSTEM\RUNTIME\runtime-manifest.json'; Normalize=$false },
    @{ Name='dependency-lock'; Relative='artifacts\reports\compatibility-dependency-lock.json'; Normalize=$true },
    @{ Name='runtime-graph'; Relative='artifacts\runtime-analysis\dependency-graph.json'; Normalize=$false },
    @{ Name='staging-plan'; Relative='artifacts\runtime-analysis\staging-plan.json'; Normalize=$false },
    @{ Name='root-ownership'; Relative='artifacts\runtime-analysis\root-ownership.json'; Normalize=$false },
    @{ Name='root-provenance'; Relative='artifacts\runtime-analysis\root-provenance.json'; Normalize=$false },
    @{ Name='soname-providers'; Relative='artifacts\runtime-analysis\soname-providers.json'; Normalize=$false },
    @{ Name='deduplications'; Relative='artifacts\runtime-analysis\deduplications.json'; Normalize=$false }
)
$results = @()
$failed = @()
foreach ($comparison in $comparisons) {
    $left = Join-Path $first $comparison.Relative
    $right = Join-Path $second $comparison.Relative
    if (-not (Test-Path -LiteralPath $left -PathType Leaf) -or -not (Test-Path -LiteralPath $right -PathType Leaf)) {
        $result = [ordered]@{ name=$comparison.Name; status='missing'; first=$left; second=$right }
        $results += $result; $failed += $result; continue
    }
    if ($comparison.Normalize) {
        $leftHash = Get-NormalizedJsonHash $left
        $rightHash = Get-NormalizedJsonHash $right
    } else {
        $leftHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $left).Hash.ToLowerInvariant()
        $rightHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $right).Hash.ToLowerInvariant()
    }
    $result = [ordered]@{ name=$comparison.Name; status=$(if ($leftHash -eq $rightHash) {'equivalent'} else {'different'}); first_sha256=$leftHash; second_sha256=$rightHash }
    $results += $result
    if ($leftHash -ne $rightHash) { $failed += $result }
}
$report = [ordered]@{
    schema='defenderos-runtime-reproducibility-v1'
    first_build=$first
    second_build=$second
    results=$results
    verdict=$(if ($failed.Count -eq 0) {'pass'} else {'fail'})
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $first 'artifacts\reports\runtime-reproducibility.json'
}
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputPath) | Out-Null
$report | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
if ($failed.Count -gt 0) { throw "Runtime build reproducibility failed. Report: $OutputPath" }
Write-Host "Runtime build reproducibility passed. Report: $OutputPath" -ForegroundColor Green
