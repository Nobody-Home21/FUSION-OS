[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')]
    [string]$Configuration = 'Release',
    [string]$ChromeHeadlessShellArchive = '',
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$ChromeHeadlessShellSha256 = '',
    [string]$ChromeHeadlessShellVersion = '151.0.7922.47',
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'HostBrowserRuntimeManifest.ps1')

$root = Split-Path -Parent $PSScriptRoot
& (Join-Path $PSScriptRoot 'Test-DefenderBuildPrerequisites.ps1') -RequireBrowser -ThrowOnFailure | Out-Null
$dotnet = Join-Path $root '.dotnet\dotnet.exe'
$project = Join-Path $root 'tools\Defender.BrowserBroker\Defender.BrowserBroker.csproj'
$projectDirectory = Split-Path -Parent $project
$hostRuntime = Join-Path $root 'ports\prebuilt\host-browser-runtime'
$output = Join-Path $root 'artifacts\browser-broker'
$publish = Join-Path $output 'publish'
$buildLog = Join-Path $output 'build.log'

if (-not (Test-Path -LiteralPath $dotnet -PathType Leaf)) { throw "Bundled .NET SDK is missing: $dotnet" }
if (-not (Test-Path -LiteralPath $project -PathType Leaf)) { throw "Browser broker project is missing: $project" }

New-Item -ItemType Directory -Force -Path $output | Out-Null
Set-Content -LiteralPath $buildLog -Value '' -Encoding UTF8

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

function Invoke-DotNetStep {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    "[$([DateTime]::UtcNow.ToString('o'))] $Name" | Tee-Object -FilePath $buildLog -Append | Write-Host
    "COMMAND: $dotnet $($Arguments -join ' ')" | Tee-Object -FilePath $buildLog -Append | Write-Host

    & $dotnet @Arguments 2>&1 | Tee-Object -FilePath $buildLog -Append | ForEach-Object { Write-Host $_ }
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $tail = @(Get-Content -LiteralPath $buildLog -Tail 80 -ErrorAction SilentlyContinue)
        $details = if ($tail.Count -gt 0) { $tail -join [Environment]::NewLine } else { 'No diagnostic output was captured.' }
        throw "$Name failed with exit code $exitCode.`nBuild log: $buildLog`n`nLast diagnostics:`n$details"
    }
}

$expectedSdkVersion = '7.0.410'
$sdkProbe = Invoke-DefenderDotNetSdkProbe -Executable $dotnet -WorkingDirectory $root
if ($sdkProbe.ExitCode -ne 0) {
    $diagnostic = if ([string]::IsNullOrWhiteSpace($sdkProbe.Output)) { 'No output was produced.' } else { $sdkProbe.Output }
    throw "Unable to execute the bundled .NET SDK (exit code $($sdkProbe.ExitCode)): $diagnostic"
}
if (-not [string]::Equals([string]$sdkProbe.Version, $expectedSdkVersion, [StringComparison]::Ordinal)) {
    throw "Defender.BrowserBroker requires the bundled .NET SDK $expectedSdkVersion, but found '$($sdkProbe.Version)' using process-v2 probe. Raw output: $($sdkProbe.Output)"
}

$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'

$import = @{
    Version = $ChromeHeadlessShellVersion
    OutputDirectory = $hostRuntime
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellArchive)) {
    $import.RuntimeArchive = $ChromeHeadlessShellArchive
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellSha256)) {
    $import.ExpectedArchiveSha256 = $ChromeHeadlessShellSha256
}
& (Join-Path $PSScriptRoot 'Import-HostBrowserRuntime.ps1') @import

$runtimeManifestPath = Join-Path $hostRuntime 'host-browser-runtime.json'
if (-not (Test-Path -LiteralPath $runtimeManifestPath -PathType Leaf)) {
    throw 'Host browser runtime manifest was not produced.'
}
$runtimeManifest = Get-Content -LiteralPath $runtimeManifestPath -Raw | ConvertFrom-Json
$runtimeManifest = Assert-DefenderHostBrowserRuntimeManifest `
    -Manifest $runtimeManifest `
    -ExpectedVersion $ChromeHeadlessShellVersion `
    -RuntimeRoot $hostRuntime `
    -VerifyFiles
$chrome = Join-Path $hostRuntime ([string]$runtimeManifest.executable)
if (-not (Test-Path -LiteralPath $chrome -PathType Leaf)) { throw "Host Chrome executable is missing: $chrome" }

Remove-Item -LiteralPath $publish -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $publish | Out-Null

Invoke-DotNetStep -Name 'Defender.BrowserBroker restore' -Arguments @(
    'restore', $project,
    '--runtime', 'win-x64',
    '--ignore-failed-sources',
    '--disable-parallel'
)

Invoke-DotNetStep -Name 'Defender.BrowserBroker publish' -Arguments @(
    'publish', $project,
    '--configuration', $Configuration,
    '--runtime', 'win-x64',
    '--self-contained', 'true',
    '--output', $publish,
    '--no-restore',
    '-p:PublishSingleFile=true',
    '-p:DebugType=None',
    '-p:DebugSymbols=false'
)

$broker = Join-Path $publish 'Defender.BrowserBroker.exe'
if (-not (Test-Path -LiteralPath $broker -PathType Leaf)) { throw "Browser broker executable was not produced: $broker" }

$manifest = [ordered]@{
    schema = 'defenderos-browser-broker-build-v1'
    generated_utc = [DateTime]::UtcNow.ToString('o')
    build_log = [IO.Path]::GetFullPath($buildLog)
    sdk_version = [string]$sdkProbe.Version
    broker = [ordered]@{
        path = [IO.Path]::GetFullPath($broker)
        bytes = (Get-Item -LiteralPath $broker).Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $broker).Hash.ToLowerInvariant()
    }
    chrome = [ordered]@{
        path = [IO.Path]::GetFullPath($chrome)
        version = [string]$runtimeManifest.version
        bytes = (Get-Item -LiteralPath $chrome).Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $chrome).Hash.ToLowerInvariant()
        runtime_manifest = [IO.Path]::GetFullPath($runtimeManifestPath)
        runtime_manifest_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $runtimeManifestPath).Hash.ToLowerInvariant()
    }
}
$manifestPath = Join-Path $output 'browser-broker-build.json'
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
# Persist verified broker outputs for the ISO resume path.
. (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')
Save-DefenderBuildStamp -Root $root -Component BrowserBroker -Configuration $Configuration `
    -StampPath (Join-Path $output 'browser-broker-build.stamp.json') `
    -OutputPaths @($broker)
Write-Host "Browser broker built: $broker" -ForegroundColor Green
Write-Host "Host Chrome runtime : $chrome" -ForegroundColor Green
Write-Host "Build diagnostics   : $buildLog" -ForegroundColor Green
Write-Output $manifestPath
