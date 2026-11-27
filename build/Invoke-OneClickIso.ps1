[CmdletBinding()]
param([switch]$Compact)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logDirectory = Join-Path $root 'artifacts\logs'
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
$log = Join-Path $logDirectory ('oneclick-iso-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$startedTranscript = $false
$exitCode = 0
try {
    Start-Transcript -Path $log -ErrorAction Stop | Out-Null
    $startedTranscript = $true
    Write-Host '[FUSION OS] One-click incremental signed installer ISO' -ForegroundColor Cyan
    if ($Compact) { Write-Warning 'Compact media is for extractor-provider integration testing; native installation requires a certified SquashFS extractor.' }
    $parameters = @{}
    if ($Compact) { $parameters.RuntimePayloadFormat = 'SquashFs' }
    & (Join-Path $PSScriptRoot 'Build-IsoFast.ps1') @parameters
    Write-Host ('[FUSION OS] ISO completed. Build log: ' + $log) -ForegroundColor Green
}
catch {
    Write-Host ('[FUSION OS] ISO build failed: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host ('[FUSION OS] Build log: ' + $log) -ForegroundColor Yellow
    $exitCode = 1
}
finally {
    if ($startedTranscript) { Stop-Transcript | Out-Null }
}
exit $exitCode
