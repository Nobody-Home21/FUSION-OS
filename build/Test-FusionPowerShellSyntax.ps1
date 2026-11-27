[CmdletBinding()]
param()

# Parse scripts only. Never invoke builds, restores, downloads, or cleanup.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$buildDirectory = Join-Path $root 'build'
if (-not (Test-Path -LiteralPath $buildDirectory -PathType Container)) {
    throw "FUSION OS build directory is missing: $buildDirectory"
}

$scripts = @(
    @(Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File)
    @(Get-ChildItem -LiteralPath $buildDirectory -Filter '*.ps1' -File -Recurse)
) | Sort-Object -Property FullName -Unique
$issues = New-Object 'System.Collections.Generic.List[string]'
foreach ($script in $scripts) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $script.FullName,
        [ref]$tokens,
        [ref]$parseErrors
    )
    if ($null -eq $parseErrors) { continue }
    foreach ($errorRecord in $parseErrors) {
        [void]$issues.Add(('{0}:{1}:{2}: {3}' -f
            $script.FullName,
            $errorRecord.Extent.StartLineNumber,
            $errorRecord.Extent.StartColumnNumber,
            $errorRecord.Message))
    }
}
if ($issues.Count -gt 0) {
    foreach ($issue in $issues) { Write-Host "[SYNTAX ERROR] $issue" -ForegroundColor Red }
    throw ("FUSION OS build preflight rejected {0} PowerShell parsing error(s). No build work started." -f $issues.Count)
}
Write-Host ("FUSION OS PowerShell syntax preflight passed: {0} script(s); no build outputs were touched." -f $scripts.Count) -ForegroundColor Green

# Catch kernel/global C# declaration collisions before NuGet restore or NativeAOT publish.
& (Join-Path $PSScriptRoot 'Test-FusionCSharpTypes.ps1')

