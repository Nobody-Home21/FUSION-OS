[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# DefenderOS SDK probe revision: process-v2
function Invoke-DefenderDotNetSdkProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory
    )

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.Arguments = '--version'
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw "The .NET SDK process could not be started: $Executable"
        }
        $standardOutput = $process.StandardOutput.ReadToEnd()
        $standardError = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        $exitCode = $process.ExitCode
    }
    finally {
        $process.Dispose()
    }

    $combinedOutput = (($standardOutput + [Environment]::NewLine + $standardError).Trim())
    $versionMatch = [Text.RegularExpressions.Regex]::Match(
        $combinedOutput,
        '(?m)^\s*(?<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\s*$'
    )
    $version = if ($versionMatch.Success) { $versionMatch.Groups['version'].Value } else { '' }

    return [pscustomobject][ordered]@{
        ExitCode = [int]$exitCode
        Version = [string]$version
        Output = [string]$combinedOutput
    }
}

$root = Split-Path -Parent $PSScriptRoot
$dotnetRoot = Join-Path $root ".dotnet"
$dotnet = Join-Path $dotnetRoot "dotnet.exe"
$installer = Join-Path $env:TEMP "dotnet-install.ps1"

$expectedSdkVersion = "7.0.410"

if (Test-Path $dotnet)
{
    $installedProbe = Invoke-DefenderDotNetSdkProbe -Executable $dotnet -WorkingDirectory $root
    if ($installedProbe.ExitCode -eq 0 -and [string]::Equals([string]$installedProbe.Version, $expectedSdkVersion, [StringComparison]::Ordinal))
    {
        Write-Host ".NET SDK $expectedSdkVersion is already installed locally (process-v2 probe)."
        exit 0
    }
}

Write-Host "Installing isolated .NET SDK $expectedSdkVersion..."
Invoke-WebRequest `
    -Uri "https://dot.net/v1/dotnet-install.ps1" `
    -OutFile $installer

& powershell.exe `
    -NoProfile `
    -ExecutionPolicy Bypass `
    -File $installer `
    -Version $expectedSdkVersion `
    -InstallDir $dotnetRoot `
    -NoPath

if (-not (Test-Path $dotnet))
{
    throw "Local .NET SDK installation failed."
}

$versionProbe = Invoke-DefenderDotNetSdkProbe -Executable $dotnet -WorkingDirectory $root
$version = [string]$versionProbe.Version
if ($versionProbe.ExitCode -ne 0)
{
    $diagnostic = if ([string]::IsNullOrWhiteSpace($versionProbe.Output)) { "No output was produced." } else { $versionProbe.Output }
    throw "Installed .NET SDK could not execute (exit code $($versionProbe.ExitCode)): $diagnostic"
}
if (-not [string]::Equals($version, $expectedSdkVersion, [StringComparison]::Ordinal))
{
    throw "Expected .NET SDK $expectedSdkVersion, found '$version' using process-v2 probe. Raw output: $($versionProbe.Output)"
}

Write-Host "Installed local .NET SDK $version at $dotnetRoot."
