[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')]
    [string]$Configuration = 'Release',
    [string]$WslDistribution = 'DefenderOS-Build',
    [switch]$SkipHostTools,
    [switch]$SkipNativeTools,
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $root 'artifacts\defender-basic'
$hostOutput = Join-Path $artifacts 'host'
$nativeOutput = Join-Path $artifacts 'native'
$imageOutput = Join-Path $artifacts 'image'
$reportPath = Join-Path $artifacts 'defender-basic-build.json'
$dotnet = Join-Path $root '.dotnet\dotnet.exe'

. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')

function Invoke-DefenderDotNet {
    param([Parameter(Mandatory)][string[]]$Arguments,[Parameter(Mandatory)][string]$Description)
    Write-Host ("==> {0}" -f $Description) -ForegroundColor Cyan
    & $dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Description failed with exit code $LASTEXITCODE." }
}

function Get-RelativeForwardPath {
    param([Parameter(Mandatory)][string]$Base,[Parameter(Mandatory)][string]$Path)
    $baseFull = [IO.Path]::GetFullPath($Base).TrimEnd('\') + '\'
    $pathFull = [IO.Path]::GetFullPath($Path)
    $baseUri = [Uri]::new($baseFull)
    $pathUri = [Uri]::new($pathFull)
    if (-not $baseUri.IsBaseOf($pathUri)) { throw "Path is outside the expected root: $pathFull" }
    return [Uri]::UnescapeDataString($baseUri.MakeRelativeUri($pathUri).ToString()).Replace('\','/')
}

function Write-JsonUtf8NoBom {
    param([Parameter(Mandatory)]$InputObject,[Parameter(Mandatory)][string]$Path,[int]$Depth = 8)
    $json = $InputObject | ConvertTo-Json -Depth $Depth
    [IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}

function Resolve-DefenderHostPython3 {
    $candidates = @(
        [pscustomobject]@{ Name = 'python3.exe'; PrefixArguments = [string[]]@() },
        [pscustomobject]@{ Name = 'python.exe'; PrefixArguments = [string[]]@() },
        [pscustomobject]@{ Name = 'py.exe'; PrefixArguments = [string[]]@('-3') }
    )

    foreach ($candidate in $candidates) {
        $command = Get-Command -Name $candidate.Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $command -or [string]::IsNullOrWhiteSpace($command.Source)) { continue }

        try {
            $probeArguments = @($candidate.PrefixArguments) + @(
                '-c',
                'import sys; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)'
            )
            $probe = Invoke-DefenderNativeCapture -FilePath $command.Source -Arguments $probeArguments `
                -Description ("Probe Python 3 interpreter: {0}" -f $command.Source) -AllowFailure
            if ($probe.ExitCode -eq 0) {
                return [pscustomobject]@{
                    Executable = [string]$command.Source
                    PrefixArguments = [string[]]@($candidate.PrefixArguments)
                }
            }
        }
        catch {
            # Windows Store execution aliases and broken PATH entries are not
            # valid interpreters. Continue to the next candidate, then WSL.
        }
    }

    return $null
}

function Invoke-DefenderPython {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Description
    )

    $hostPython = Resolve-DefenderHostPython3
    if ($null -ne $hostPython) {
        $nativeArguments = @($hostPython.PrefixArguments) + $Arguments
        Invoke-DefenderNativeCapture -FilePath $hostPython.Executable -Arguments $nativeArguments `
            -Description $Description -StreamOutput | Out-Null
        return
    }

    # The complete DefenderOS build already provisions and validates Python in
    # its dedicated WSL distribution. Do not require a duplicate host Python
    # installation solely for this source-contract gate.
    $wslArguments = @()
    foreach ($argument in $Arguments) {
        $value = [string]$argument
        if ([IO.Path]::IsPathRooted($value)) {
            $value = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $value
        }
        $wslArguments += ConvertTo-DefenderBashLiteral -Value $value
    }

    $pythonProbe = "python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)'"
    $pythonFailure = "echo 'Python 3.7 or later is unavailable in the Fusion OS WSL build distribution.' >&2; exit 126"
    $command = "{0} || {{ {1}; }}`nexec python3 {2}" -f `
        $pythonProbe, $pythonFailure, ($wslArguments -join ' ')

    Write-Host ("No supported Windows Python was found; using Python from WSL distribution '{0}'." -f $WslDistribution) -ForegroundColor DarkGray
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $command `
        -Description $Description -StreamOutput | Out-Null
}

if ($Clean) { Remove-Item -LiteralPath $artifacts -Recurse -Force -ErrorAction SilentlyContinue }
else { Remove-Item -LiteralPath $imageOutput -Recurse -Force -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Force -Path $artifacts,$hostOutput,$nativeOutput,$imageOutput | Out-Null
Invoke-DefenderPython -Description 'Validate Fusion Basic source contracts' -Arguments @((Join-Path $PSScriptRoot 'Validate-DefenderBasic.py'),$root)

if (-not $SkipHostTools) {
    if (-not (Test-Path -LiteralPath $dotnet -PathType Leaf)) {
        throw "Pinned Fusion OS .NET SDK was not found: $dotnet. Run build\Install-Toolchain.ps1 first."
    }
    $compilerProject = Join-Path $root 'tools\Defender.Basic.Compiler\Defender.Basic.Compiler.csproj'
    $studioProject = Join-Path $root 'tools\Defender.Basic.Studio\Defender.Basic.Studio.csproj'
    $compilerOut = Join-Path $hostOutput 'compiler'
    $studioOut = Join-Path $hostOutput 'studio'
    Remove-Item -LiteralPath $compilerOut,$studioOut -Recurse -Force -ErrorAction SilentlyContinue
    Invoke-DefenderDotNet -Description 'Compile Fusion Basic language core and compiler' -Arguments @(
        'publish',$compilerProject,'-c',$Configuration,'-r','win-x64','--self-contained','false','-o',$compilerOut,
        '-p:PublishSingleFile=false','-p:ContinuousIntegrationBuild=true','-p:Deterministic=true'
    )
    Invoke-DefenderDotNet -Description 'Compile Fusion Basic Studio' -Arguments @(
        'publish',$studioProject,'-c',$Configuration,'-r','win-x64','--self-contained','false','-o',$studioOut,
        '-p:PublishSingleFile=false','-p:ContinuousIntegrationBuild=true','-p:Deterministic=true'
    )
    $compilerDll = Join-Path $compilerOut 'Defender.Basic.Compiler.dll'
    if (-not (Test-Path -LiteralPath $compilerDll -PathType Leaf)) { throw "Compiler output is missing: $compilerDll" }
    Invoke-DefenderDotNet -Description 'Run Fusion Basic compiler qualification' -Arguments @($compilerDll,'selftest')
}


if (-not $SkipNativeTools) {
    $transport = Get-DefenderWslTransportInfo
    if ($transport.Version -lt 7) { throw 'The Fusion OS WSL transport is obsolete.' }
    $sourceWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $root
    $outputWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $nativeOutput
    $script = $sourceWsl.TrimEnd('/') + '/build/Build-DefenderBasicNative.sh'
    $command = 'bash {0} {1}' -f (ConvertTo-DefenderBashLiteral -Value $script),(ConvertTo-DefenderBashLiteral -Value $outputWsl)
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $command `
        -Description 'Build Fusion Basic native Studio and sample applications' -StreamOutput | Out-Null
}

$payloadRoot = Join-Path $imageOutput 'PROGRAMS\DEVELOPMENT\DEFENDERBASIC'
$sdkRoot = Join-Path $imageOutput 'SYSTEM\SDK\DEFENDERBASIC'
New-Item -ItemType Directory -Force -Path $payloadRoot,(Join-Path $payloadRoot 'SAMPLES'),(Join-Path $payloadRoot 'TEMPLATES'),(Join-Path $sdkRoot 'INCLUDE') | Out-Null
if (-not $SkipNativeTools) {
    Copy-Item -LiteralPath (Join-Path $nativeOutput 'BASIC_STUDIO.DEXE') -Destination (Join-Path $payloadRoot 'STUDIO.DEXE') -Force
    Copy-Item -LiteralPath (Join-Path $nativeOutput 'HELLO_DEFENDER_BASIC.DEXE') -Destination (Join-Path $payloadRoot 'SAMPLES\HELLO.DEXE') -Force
    Copy-Item -LiteralPath (Join-Path $nativeOutput 'defender-basic-native.json') -Destination (Join-Path $payloadRoot 'NATIVE.JSON') -Force
}
Copy-Item -LiteralPath (Join-Path $root 'templates\DefenderBasic\HelloApp') -Destination (Join-Path $payloadRoot 'TEMPLATES\HelloApp') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $root 'templates\DefenderBasic\BlankApp') -Destination (Join-Path $payloadRoot 'TEMPLATES\BlankApp') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $root 'ports\defender-basic-runtime\include\defender_basic_runtime.h') -Destination (Join-Path $sdkRoot 'INCLUDE\DEFENDER_BASIC_RUNTIME.H') -Force
Copy-Item -LiteralPath (Join-Path $root 'ports\native-runtime\include\defenderos_compat.h') -Destination (Join-Path $sdkRoot 'INCLUDE\DEFENDEROS_COMPAT.H') -Force
Copy-Item -LiteralPath (Join-Path $root 'DEFENDER-BASIC-STUDIO.md') -Destination (Join-Path $sdkRoot 'README.TXT') -Force

$files = @()
foreach ($file in Get-ChildItem -LiteralPath $imageOutput -File -Recurse | Sort-Object FullName) {
    $files += [ordered]@{
        path = Get-RelativeForwardPath -Base $imageOutput -Path $file.FullName
        bytes = $file.Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
    }
}
$payloadManifest = [ordered]@{
    schema = 'defender-basic-payload-v1'
    target = 'Fusion OS ELF64 x86-64 OSABI 0xDF ABI 1'
    runtime = 'defender-basic-native-v1'
    files = $files
}
Write-JsonUtf8NoBom -InputObject $payloadManifest -Path (Join-Path $imageOutput 'defender-basic-payload.json') -Depth 6

$report = [ordered]@{
    schema = 'defender-basic-build-v1'
    configuration = $Configuration
    host_tools_built = -not $SkipHostTools
    native_tools_built = -not $SkipNativeTools
    source_root = [IO.Path]::GetFullPath($root)
    host_output = [IO.Path]::GetFullPath($hostOutput)
    native_output = [IO.Path]::GetFullPath($nativeOutput)
    image_output = [IO.Path]::GetFullPath($imageOutput)
    payload_files = $files.Count
}
Write-JsonUtf8NoBom -InputObject $report -Path $reportPath -Depth 5
# Only a complete, fully qualified payload may be cached by the main build.
. (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')
$basicStampPath = Join-Path $artifacts 'defender-basic-build.stamp.json'
if (-not $SkipHostTools -and -not $SkipNativeTools) {
    Save-DefenderBuildStamp -Root $root -Component DefenderBasic -Configuration $Configuration `
        -StampPath $basicStampPath `
        -OutputPaths @((Join-Path $imageOutput 'defender-basic-payload.json'), $reportPath)
} else {
    Remove-Item -LiteralPath $basicStampPath -Force -ErrorAction SilentlyContinue
}
Write-Host ("Fusion Basic build complete: {0}" -f $artifacts) -ForegroundColor Green
