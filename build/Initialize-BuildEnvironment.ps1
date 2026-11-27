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
$dotnet = Join-Path $root ".dotnet\dotnet.exe"

if (-not [Environment]::Is64BitOperatingSystem)
{
    throw "A 64-bit Windows operating system is required."
}

if (-not (Test-Path $dotnet))
{
    throw "Local .NET SDK is missing. Run Install-Toolchain.ps1."
}

$expectedSdkVersion = "7.0.410"
$sdkProbe = Invoke-DefenderDotNetSdkProbe -Executable $dotnet -WorkingDirectory $root
$version = [string]$sdkProbe.Version
if ($sdkProbe.ExitCode -ne 0)
{
    $diagnostic = if ([string]::IsNullOrWhiteSpace($sdkProbe.Output)) { "No output was produced." } else { $sdkProbe.Output }
    throw ("Local .NET SDK execution failed with exit code {0}: {1}" -f $sdkProbe.ExitCode, $diagnostic)
}
if (-not [string]::Equals($version, $expectedSdkVersion, [StringComparison]::Ordinal))
{
    throw "Expected local .NET SDK $expectedSdkVersion, found '$version' using process-v2 probe. Raw output: $($sdkProbe.Output)"
}

# Always reload the complete developer environment. Seeing link.exe on PATH
# alone does not prove that LIB, INCLUDE, and Windows SDK paths are initialized.
. (Join-Path $PSScriptRoot "Enter-DeveloperShell.ps1")

$link = (Get-Command link.exe).Source
$libTool = (Get-Command lib.exe).Source

$libraryDirectories = $env:LIB -split ";" |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

$kernel32 = $libraryDirectories |
    ForEach-Object { Join-Path $_ "kernel32.lib" } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1

$libcmt = $libraryDirectories |
    ForEach-Object { Join-Path $_ "libcmt.lib" } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1

if ($null -eq $kernel32)
{
    throw "Windows SDK library kernel32.lib was not found through LIB."
}

if ($null -eq $libcmt)
{
    throw "MSVC static runtime library libcmt.lib was not found through LIB."
}

Write-Host "Build environment initialized."
Write-Host "  OS           : Windows x64"
Write-Host "  .NET SDK     : $version"
Write-Host "  VSINSTALLDIR : $env:VSINSTALLDIR"
Write-Host "  Linker       : $link"
Write-Host "  Librarian    : $libTool"
Write-Host "  kernel32.lib : $kernel32"
Write-Host "  libcmt.lib   : $libcmt"
