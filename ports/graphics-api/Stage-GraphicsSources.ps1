[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$SourceRoot,
  [string]$OutputRoot = "",
  [switch]$AcceptLicenses
)
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
if (-not $AcceptLicenses) { throw 'Use -AcceptLicenses after reviewing all upstream component licenses.' }
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($OutputRoot)) { $OutputRoot=Join-Path $root 'artifacts\ports\graphics-api' }
$lock=Get-Content -Raw (Join-Path $PSScriptRoot 'GRAPHICS_SOURCE_LOCK.json') | ConvertFrom-Json
New-Item -ItemType Directory -Force $OutputRoot | Out-Null
$required=@('mesa-26.1.5','chromium\src\third_party\angle')
foreach($relative in $required){
  $candidate=Join-Path $SourceRoot $relative
  if(-not (Test-Path -LiteralPath $candidate)){ throw "Missing pinned graphics source: $candidate" }
}
$lock | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $OutputRoot 'source-lock.json')
@{
 schema=1; stagedUtc=[DateTime]::UtcNow.ToString('o'); sourceRoot=[IO.Path]::GetFullPath($SourceRoot)
 mesa='source-present-unbuilt'; angle='source-present-unbuilt'; activated=$false
} | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $OutputRoot 'stage-result.json')
Write-Host "Pinned graphics sources verified and staged at $OutputRoot"
