[CmdletBinding()]
param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",

    [switch]$BuildVhdx,

    [switch]$RecreateVhdx,

    [switch]$UpdateInstalledVhdx,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Leaf) })]
    [string]$TrustKeyPath,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$UniversalRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$DefenderBasicDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$AvRuntimeDirectory,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$FirmwareDirectory,

    [string]$ChromeHeadlessShellArchive,

    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$ChromeHeadlessShellSha256 = '',

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeHeadlessShellDirectory,

    [string]$ChromeHeadlessShellVersion = '151.0.7922.47',

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeLinuxSysroot,

    [ValidateScript({ -not $_ -or (Test-Path -LiteralPath $_ -PathType Container) })]
    [string]$ChromeFontDirectory,

    [switch]$DownloadChromeHeadlessShell,
    [switch]$EnableExperimentalPreemption,
    [switch]$EnableNativeUserThreads,
    [switch]$EnableClassicRecoveryShell,
    [switch]$ReuseBrowserBroker
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "TlsPayloadIntegrity.ps1")
. (Join-Path $PSScriptRoot "UniversalRuntimeIntegrity.ps1")
. (Join-Path $PSScriptRoot "DefenderBasicPayloadIntegrity.ps1")
. (Join-Path $PSScriptRoot "AvRuntimeIntegrity.ps1")
. (Join-Path $PSScriptRoot "FirmwarePayloadIntegrity.ps1")

if ($RecreateVhdx -and -not $BuildVhdx) {
    throw "-RecreateVhdx requires -BuildVhdx because disk recreation is an explicit destructive build operation."
}

Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
# Fail fast on duplicate file-scope C# types without touching compiled outputs.
& (Join-Path $PSScriptRoot 'Test-FusionCSharpTypes.ps1')
$dotnet = Join-Path $root ".dotnet\dotnet.exe"
$bootProject = Join-Path $root `
    "src\Defender.Boot\Defender.Boot.csproj"
$kernelProject = Join-Path $root `
    "src\Defender.Kernel\Defender.Kernel.csproj"
$packerProject = Join-Path $root `
    "tools\Defender.KernelPacker\Defender.KernelPacker.csproj"
$validatorProject = Join-Path $root `
    "tools\Defender.PEValidator\Defender.PEValidator.csproj"

$artifacts = Join-Path $root "artifacts"
$publish = Join-Path $artifacts "publish"
$reports = Join-Path $artifacts "reports"
$espBoot = Join-Path $artifacts "esp\EFI\BOOT"
$espDefender = Join-Path $artifacts "esp\EFI\DEFENDER"
$kernelPublish = Join-Path $artifacts "kernel-publish"
$kernelPackage = Join-Path $espDefender "DefenderKernel.dki"
$splashSource = Join-Path $root "assets\boot\FusionSplash.dfs"
$splashHashSource = Join-Path $root "assets\boot\FusionSplash.dfs.sha256"
$splashImage = Join-Path $espDefender "FusionSplash.dfs"
$efi = Join-Path $espBoot "BOOTX64.EFI"
$peReport = Join-Path $reports "pe-validation.json"
$dependencyReport = Join-Path $reports "dependency-manifest.json"
$universalRuntimeStage = if (-not [string]::IsNullOrWhiteSpace($UniversalRuntimeDirectory)) {
    [IO.Path]::GetFullPath($UniversalRuntimeDirectory)
} else {
    Join-Path $artifacts 'universal-runtime\image'
}
$universalRuntimePayload = $null
$defenderBasicStage = if (-not [string]::IsNullOrWhiteSpace($DefenderBasicDirectory)) {
    [IO.Path]::GetFullPath($DefenderBasicDirectory)
} else {
    Join-Path $artifacts 'defender-basic\image'
}
$defenderBasicPayload = if (Test-Path -LiteralPath $defenderBasicStage -PathType Container) {
    Get-DefenderBasicPayloadManifest -PayloadDirectory $defenderBasicStage
} else { $null }
$avRuntimeStage = if (-not [string]::IsNullOrWhiteSpace($AvRuntimeDirectory)) {
    [IO.Path]::GetFullPath($AvRuntimeDirectory)
} else {
    Join-Path $root 'ports\prebuilt\av-runtime'
}
$avPinsPath = Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs'
$avRuntimePayload = if (Test-Path -LiteralPath (Join-Path $avRuntimeStage 'av-runtime.json') -PathType Leaf) {
    Get-DefenderAvRuntimeManifest -RuntimeDirectory $avRuntimeStage -KernelPinsPath $avPinsPath -RepairKernelPins
} else { $null }
if ($null -eq $avRuntimePayload -and (Test-Path -LiteralPath $avPinsPath -PathType Leaf) -and
    (Get-Content -LiteralPath $avPinsPath -Raw) -match 'AvProviderConfigured\s*=\s*true') {
    throw 'Kernel A/V provider pins are enabled, but no validated A/V runtime payload is available for staging.'
}
$firmwareStage = if (-not [string]::IsNullOrWhiteSpace($FirmwareDirectory)) {
    [IO.Path]::GetFullPath($FirmwareDirectory)
} else {
    Join-Path $root 'ports\prebuilt\firmware'
}
$firmwarePayload = if (Test-Path -LiteralPath (Join-Path $firmwareStage 'FIRMWARE-CATALOG.json') -PathType Leaf) {
    Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $firmwareStage `
        -BootPinsPath (Join-Path $root 'src\Defender.Boot\FirmwareTrustPins.Generated.cs') `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\FirmwarePayloadPins.Generated.cs')
} else { $null }
$defenderVhdxSizeMiB = 2048
if (Test-Path -LiteralPath $universalRuntimeStage -PathType Container) {
    $universalRuntimePayload = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $universalRuntimeStage
    [int64]$runtimeBytes = 0
    foreach ($record in $universalRuntimePayload.Files) { $runtimeBytes += [int64]$record.Bytes }
    $requiredMiB = [int][Math]::Ceiling(($runtimeBytes * 1.30) / 1MB) + 768
    $requiredMiB = [int]([Math]::Ceiling($requiredMiB / 256.0) * 256)
    if ($requiredMiB -gt 32768) {
        throw "The universal runtime payload requires approximately $requiredMiB MiB, exceeding the supported 32 GiB FAT32 system image."
    }
    if ($requiredMiB -gt $defenderVhdxSizeMiB) { $defenderVhdxSizeMiB = $requiredMiB }
}
if ($null -ne $defenderBasicPayload) {
    $basicMiB = [int][Math]::Ceiling(($defenderBasicPayload.TotalBytes * 1.20) / 1MB) + 64
    $combinedMiB = [int]([Math]::Ceiling(($defenderVhdxSizeMiB + $basicMiB) / 256.0) * 256)
    if ($combinedMiB -gt 32768) { throw 'The combined universal runtime and Fusion Basic payload exceed the supported 32 GiB system image.' }
    $defenderVhdxSizeMiB = $combinedMiB
}
[int64]$optionalPayloadBytes = 0
if ($null -ne $avRuntimePayload) { foreach ($path in $avRuntimePayload.Files) { $optionalPayloadBytes += (Get-Item -LiteralPath $path).Length } }
if ($null -ne $firmwarePayload) {
    foreach ($record in @($firmwarePayload.RuntimeFiles)) { $optionalPayloadBytes += [int64]$record.Bytes + 65 }
    foreach ($record in @($firmwarePayload.EarlyFiles)) { $optionalPayloadBytes += [int64]$record.Bytes }
    $optionalPayloadBytes += (Get-Item -LiteralPath $firmwarePayload.ManifestPath).Length
}
if ($optionalPayloadBytes -gt 0) {
    $optionalMiB = [int][Math]::Ceiling(($optionalPayloadBytes * 1.25) / 1MB) + 32
    $defenderVhdxSizeMiB = [int]([Math]::Ceiling(($defenderVhdxSizeMiB + $optionalMiB) / 256.0) * 256)
    if ($defenderVhdxSizeMiB -gt 32768) { throw 'The combined system, A/V, and firmware payloads exceed the supported 32 GiB system image.' }
}

# DefenderOS transactional VHDX sizing revision: actual-free-space-headroom-v1
# A persistent update retains the previous universal runtime on the mounted
# volume until the replacement has been copied and validated. The final-image
# size calculation above is therefore insufficient by itself: the update needs
# temporary free space for one additional cluster-rounded runtime payload.
[int64]$transactionalUpdateFreeBytes = 0
if ($null -ne $universalRuntimePayload) {
    $transactionalUpdateFreeBytes = Get-DefenderUniversalRuntimeStagingRequirement -Payload $universalRuntimePayload
}

$providedTrustKey = $null
if ($TrustKeyPath) {
    $providedTrustKey = [IO.File]::ReadAllBytes([IO.Path]::GetFullPath($TrustKeyPath))
    if ($providedTrustKey.Length -ne 32) { throw 'The supplied Fusion OS trust key must be exactly 32 bytes.' }
}

# Build output is ephemeral, but the VHDX and package trust key are mutable
# machine state. Never erase them as a side effect of compiling the boot image.
New-Item -ItemType Directory -Force -Path $artifacts | Out-Null
$ephemeralArtifactPaths = @(
    $publish,
    (Join-Path $artifacts "esp"),
    $kernelPublish
)
foreach ($ephemeralPath in $ephemeralArtifactPaths) {
    Remove-Item -LiteralPath $ephemeralPath -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $publish | Out-Null
New-Item -ItemType Directory -Force -Path $reports | Out-Null
New-Item -ItemType Directory -Force -Path $espBoot | Out-Null
New-Item -ItemType Directory -Force -Path $espDefender | Out-Null
New-Item -ItemType Directory -Force -Path $kernelPublish | Out-Null

$prerequisiteParameters = @{
    RequireNativeAot = $true
    RequireBrowser = $true
    RequireVhdx = [bool]$BuildVhdx
    ThrowOnFailure = $true
}
& (Join-Path $PSScriptRoot 'Test-DefenderBuildPrerequisites.ps1') @prerequisiteParameters | Out-Null

. (Join-Path $PSScriptRoot "Initialize-BuildEnvironment.ps1")

if (-not (Test-Path -LiteralPath $splashSource -PathType Leaf)) {
    throw "Defender splash asset is missing: $splashSource"
}
if (-not (Test-Path -LiteralPath $splashHashSource -PathType Leaf)) {
    throw "Defender splash checksum is missing: $splashHashSource"
}

$expectedSplashHash = ((Get-Content -LiteralPath $splashHashSource -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
if ($expectedSplashHash -notmatch '^[0-9a-f]{64}$') {
    throw "Defender splash checksum is malformed: $splashHashSource"
}
$actualSplashHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $splashSource).Hash.ToLowerInvariant()
if ($actualSplashHash -ne $expectedSplashHash) {
    throw "Defender splash checksum mismatch. Expected $expectedSplashHash but found $actualSplashHash."
}

$splashBytes = [IO.File]::ReadAllBytes($splashSource)
if ($splashBytes.Length -lt 32) { throw 'Defender splash asset is truncated.' }
$splashSignature = [BitConverter]::ToUInt64($splashBytes, 0)
$splashVersion = [BitConverter]::ToUInt32($splashBytes, 8)
$splashHeaderSize = [BitConverter]::ToUInt32($splashBytes, 12)
$splashWidth = [BitConverter]::ToUInt32($splashBytes, 16)
$splashHeight = [BitConverter]::ToUInt32($splashBytes, 20)
$splashPixelFormat = [BitConverter]::ToUInt32($splashBytes, 24)
$splashPixelBytes = [BitConverter]::ToUInt32($splashBytes, 28)
$requiredSplashBytes = [uint64]$splashWidth * [uint64]$splashHeight * 2
if ($splashSignature -ne [uint64]0x3130474D49534644 -or
    $splashVersion -ne 1 -or
    $splashHeaderSize -ne 32 -or
    $splashWidth -ne 1024 -or
    $splashHeight -ne 768 -or
    $splashPixelFormat -ne 1 -or
    $splashPixelBytes -ne $requiredSplashBytes -or
    $splashBytes.Length -ne (32 + $requiredSplashBytes)) {
    throw 'Defender splash asset failed DFSIMG01 format, geometry, or payload validation.'
}
Copy-Item -LiteralPath $splashSource -Destination $splashImage -Force


# Build the supervised Windows host browser broker and stage only its
# authenticated guest configuration into DefenderOS. The previous in-guest
# glibc/Chromium payload is intentionally excluded from the production image.
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellDirectory)) {
    Write-Warning '-ChromeHeadlessShellDirectory is ignored by the host-broker architecture. Supply a Windows Headless Shell ZIP or allow the pinned download.'
}
if (-not [string]::IsNullOrWhiteSpace($ChromeLinuxSysroot) -or
    -not [string]::IsNullOrWhiteSpace($ChromeFontDirectory)) {
    Write-Warning 'Linux sysroot and Linux font parameters are no longer required. Chromium executes under the Windows host sandbox.'
}
$brokerBuildParameters = @{
    Configuration = $Configuration
    ChromeHeadlessShellVersion = $ChromeHeadlessShellVersion
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellArchive)) {
    $brokerBuildParameters.ChromeHeadlessShellArchive = $ChromeHeadlessShellArchive
}
if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellSha256)) {
    $brokerBuildParameters.ChromeHeadlessShellSha256 = $ChromeHeadlessShellSha256
}
$browserBrokerManifestPath = Join-Path $artifacts 'browser-broker\browser-broker-build.json'
$reuseBroker = $false
if ($ReuseBrowserBroker) {
    . (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')
    $browserStamp = Join-Path $artifacts 'browser-broker\browser-broker-build.stamp.json'
    if (Test-DefenderBuildStamp -Root $root -StampPath $browserStamp -Component BrowserBroker -Configuration $Configuration) {
        try {
            $cachedBroker = Get-Content -LiteralPath $browserBrokerManifestPath -Raw | ConvertFrom-Json
            $cachedBrokerPath = [string]$cachedBroker.broker.path
            $cachedChromePath = [string]$cachedBroker.chrome.path
            $reuseBroker = (Test-Path -LiteralPath $cachedBrokerPath -PathType Leaf) -and
                (Test-Path -LiteralPath $cachedChromePath -PathType Leaf) -and
                ([string]$cachedBroker.chrome.version -ceq $ChromeHeadlessShellVersion) -and
                ((Get-FileHash -Algorithm SHA256 -LiteralPath $cachedBrokerPath).Hash.ToLowerInvariant() -ceq [string]$cachedBroker.broker.sha256) -and
                ((Get-FileHash -Algorithm SHA256 -LiteralPath $cachedChromePath).Hash.ToLowerInvariant() -ceq [string]$cachedBroker.chrome.sha256)
        } catch { Write-Verbose "Cannot reuse browser broker: $($_.Exception.Message)" }
    }
}
if ($reuseBroker) {
    Write-Host 'Reusing hash-verified browser broker; no re-download or broker compilation required.'
} else {
    $browserBrokerManifestPath = (& (Join-Path $PSScriptRoot 'Build-BrowserBroker.ps1') @brokerBuildParameters | Select-Object -Last 1)
}
if ([string]::IsNullOrWhiteSpace($browserBrokerManifestPath) -or
    -not (Test-Path -LiteralPath $browserBrokerManifestPath -PathType Leaf)) {
    throw 'The supervised host browser broker build manifest was not produced.'
}
$browserBrokerManifestPath = [IO.Path]::GetFullPath($browserBrokerManifestPath)
$browserBrokerManifest = Get-Content -LiteralPath $browserBrokerManifestPath -Raw | ConvertFrom-Json

$brokerTokenBytes = New-Object byte[] 32
$brokerRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $brokerRandom.GetBytes($brokerTokenBytes) } finally { $brokerRandom.Dispose() }
$browserBrokerToken = ([BitConverter]::ToString($brokerTokenBytes)).Replace('-','').ToLowerInvariant()
$browserBrokerPort = 7331
$browserBrokerGuestAddress = '10.0.2.100'
$espBrowserDirectory = Join-Path $artifacts 'esp\SYSTEM\BROWSER'
New-Item -ItemType Directory -Force -Path $espBrowserDirectory | Out-Null
$browserBrokerConfigPath = Join-Path $espBrowserDirectory 'BROKER.CFG'
@(
    'DEFENDER-BROWSER-BROKER-V1'
    "HOST=$browserBrokerGuestAddress"
    "PORT=$browserBrokerPort"
    "TOKEN=$browserBrokerToken"
    'MAX_FRAME_BYTES=8388608'
    'NAVIGATION_TIMEOUT_TICKS=4500'
    ''
) -join "`r`n" | Set-Content -LiteralPath $browserBrokerConfigPath -Encoding ASCII
Write-Host 'Supervised host-browser configuration staged into the Fusion OS ESP.' -ForegroundColor Green

# The development ESP is itself the mounted FAT32 system volume when QEMU is
# started in Development mode. Stage the same sealed TLS provider and trusted
# root bundle used by the installed VHDX so HTTPS does not depend on a separate
# data disk merely being present.
$tlsRuntimeSource = Join-Path $root 'ports\prebuilt\tls-runtime'
if (-not (Test-Path -LiteralPath $tlsRuntimeSource -PathType Container)) {
    throw "Required Fusion OS TLS runtime directory is missing: $tlsRuntimeSource"
}
$espTlsCodecDirectory = Join-Path $artifacts 'esp\SYSTEM\CODECS'
$espTlsCertificateDirectory = Join-Path $artifacts 'esp\CONFIG\CERTS'
New-Item -ItemType Directory -Force -Path $espTlsCodecDirectory, $espTlsCertificateDirectory | Out-Null
$developmentTlsMap = [ordered]@{
    'tls_fetchd.elf' = (Join-Path $espTlsCodecDirectory 'TLSFETCH.ELF')
    'tls-runtime.json' = (Join-Path $espTlsCodecDirectory 'TLS.JSN')
    'roots.pem' = (Join-Path $espTlsCertificateDirectory 'ROOTS.PEM')
    'roots.manifest.json' = (Join-Path $espTlsCertificateDirectory 'ROOTS.JSN')
}
foreach ($entry in $developmentTlsMap.GetEnumerator()) {
    $source = Join-Path $tlsRuntimeSource $entry.Key
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Required development TLS payload file is missing: $source"
    }
    Copy-Item -LiteralPath $source -Destination $entry.Value -Force
}
$tlsPayloadIntegrity = Assert-DefenderTlsPayloadIntegrity `
    -RuntimeDirectory $tlsRuntimeSource `
    -StagedProviderPath (Join-Path $espTlsCodecDirectory 'TLSFETCH.ELF') `
    -StagedRootsPath (Join-Path $espTlsCertificateDirectory 'ROOTS.PEM') `
    -StagedManifestPath (Join-Path $espTlsCodecDirectory 'TLS.JSN')
$tlsProviderHash = $tlsPayloadIntegrity.ProviderSha256
$tlsRootsHash = $tlsPayloadIntegrity.RootsSha256
Write-Host 'Sealed TLS provider, manifest, and trusted root store staged into the development ESP.'

Write-Host "Restoring and publishing Defender.Kernel..."
& $dotnet restore $kernelProject --runtime win-x64
if ($LASTEXITCODE -ne 0) { throw "Defender.Kernel restore failed." }

# Compile the freestanding NativeAOT ABI shim explicitly. Keeping this in the
# primary build pipeline avoids relying on NativeAOT-internal MSBuild target
# ordering, which can change between SDK/ILCompiler revisions.
$nativeShimSource = Join-Path (Split-Path -Parent $kernelProject) "KernelNativeRuntime.c"
$nativeStackProbeSource = Join-Path (Split-Path -Parent $kernelProject) "KernelStackProbe.asm"
$nativeShimDirectory = Join-Path (Split-Path -Parent $kernelProject) "obj\native"
$nativeShimObject = Join-Path $nativeShimDirectory "KernelNativeRuntime.obj"
$nativeStackProbeObject = Join-Path $nativeShimDirectory "KernelStackProbe.obj"

if (-not (Test-Path $nativeShimSource))
{
    throw "Kernel native runtime shim source is missing: $nativeShimSource"
}
if (-not (Test-Path $nativeStackProbeSource))
{
    throw "Kernel NativeAOT stack-probe source is missing: $nativeStackProbeSource"
}

$cl = Get-Command cl.exe -ErrorAction SilentlyContinue
if ($null -eq $cl)
{
    throw "cl.exe was not found after toolchain initialization. Install the Visual Studio C++ x64 build tools."
}
$ml64 = Get-Command ml64.exe -ErrorAction SilentlyContinue
if ($null -eq $ml64)
{
    throw "ml64.exe was not found after toolchain initialization. Install the Visual Studio C++ x64 build tools."
}

New-Item -ItemType Directory -Force -Path $nativeShimDirectory | Out-Null
# Keep native .obj outputs when the sources and build recipe are unchanged.
$nativeShimStamp = $nativeShimObject + '.sha256'
$nativeProbeStamp = $nativeStackProbeObject + '.sha256'
$nativeShimSignature = ((Get-FileHash -Algorithm SHA256 -LiteralPath $nativeShimSource).Hash.ToLowerInvariant() + '|msvc-freestanding-v1')
$nativeProbeSignature = ((Get-FileHash -Algorithm SHA256 -LiteralPath $nativeStackProbeSource).Hash.ToLowerInvariant() + '|ml64-freestanding-v1')
$nativeShimNeedsCompile = -not (Test-Path -LiteralPath $nativeShimObject -PathType Leaf) -or
    -not (Test-Path -LiteralPath $nativeShimStamp -PathType Leaf) -or
    ((Get-Content -LiteralPath $nativeShimStamp -ErrorAction SilentlyContinue) -cne $nativeShimSignature)
$nativeProbeNeedsCompile = -not (Test-Path -LiteralPath $nativeStackProbeObject -PathType Leaf) -or
    -not (Test-Path -LiteralPath $nativeProbeStamp -PathType Leaf) -or
    ((Get-Content -LiteralPath $nativeProbeStamp -ErrorAction SilentlyContinue) -cne $nativeProbeSignature)

$clArguments = @(
    "/nologo",
    "/c",
    "/TC",
    "/O2",
    "/Oi-",
    "/GS-",
    "/GR-",
    "/EHsc-",
    "/Zl",
    "/W4",
    "/WX",
    "/Fo$nativeShimObject",
    $nativeShimSource
)

if ($nativeShimNeedsCompile) {
    Write-Host "Compiling freestanding NativeAOT kernel shim..."
    & $cl.Source @clArguments
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $nativeShimObject)) {
        throw "Kernel native runtime shim compilation failed."
    }
    Set-Content -LiteralPath $nativeShimStamp -Value $nativeShimSignature -Encoding ASCII
} else { Write-Host 'Reusing unchanged freestanding NativeAOT kernel shim.' }

$ml64Arguments = @(
    "/nologo",
    "/c",
    "/Fo$nativeStackProbeObject",
    $nativeStackProbeSource
)

if ($nativeProbeNeedsCompile) {
    Write-Host "Compiling freestanding NativeAOT x64 stack probe..."
    & $ml64.Source @ml64Arguments
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $nativeStackProbeObject)) {
        throw "Kernel NativeAOT x64 stack-probe compilation failed."
    }
    Set-Content -LiteralPath $nativeProbeStamp -Value $nativeProbeSignature -Encoding ASCII
} else { Write-Host 'Reusing unchanged NativeAOT x64 stack-probe object.' }

$nativeAotLog = Join-Path $reports "DefenderKernel.NativeAOT.log"
$nativeAotOutput = & $dotnet publish $kernelProject -c $Configuration -r win-x64 `
    --self-contained true --no-restore -p:IlcUseEnvironmentalTools=true -v:detailed `
    -o $kernelPublish 2>&1
$nativeAotExitCode = $LASTEXITCODE
$nativeAotOutput | Tee-Object -FilePath $nativeAotLog | Out-Host
if ($nativeAotExitCode -ne 0)
{
    $ilcResponse = Join-Path (Split-Path -Parent $kernelProject) `
        "obj\$Configuration\net7.0\win-x64\native\DefenderKernel.ilc.rsp"
    if (Test-Path -LiteralPath $ilcResponse -PathType Leaf)
    {
        Copy-Item -LiteralPath $ilcResponse `
            -Destination (Join-Path $reports "DefenderKernel.ilc.rsp") -Force
    }
    throw "Defender.Kernel NativeAOT publish failed. Full compiler output: $nativeAotLog"
}
$kernelNative = Join-Path $kernelPublish "DefenderKernel.exe"
if (-not (Test-Path $kernelNative)) { throw "DefenderKernel.exe was not produced." }
Write-Host "Packaging flat Defender kernel image..."
$kernelFlagValue = 0x00000011
if ($EnableExperimentalPreemption) { $kernelFlagValue = $kernelFlagValue -bor 0x00000002 }
if ($EnableClassicRecoveryShell) { $kernelFlagValue = $kernelFlagValue -bor 0x00000004 }
$kernelPackageFlags = ('0x{0:X8}' -f $kernelFlagValue)
Write-Host "Always-on networking and TLS are enabled in the kernel package."
Write-Host "The timer starts in stable clock-only mode and upgrades to isolated user-thread scheduling after early boot."
if ($EnableExperimentalPreemption)
{
    Write-Warning "Early experimental preemption was requested, but the always-on connectivity profile still defers the scheduler gate transition until the protected desktop boundary."
}
if ($EnableNativeUserThreads)
{
    Write-Host "Native user-thread execution is already mandatory in the always-on TLS profile; no additional switch is required."
}
if ($EnableClassicRecoveryShell)
{
    Write-Warning "Classic recovery shell is enabled; Fusion workspaces and transient panels remain available only after a normal boot."
}
& $dotnet run --project $packerProject -c $Configuration -- `
    $kernelNative $kernelPackage "0x02000000" $kernelPackageFlags
if ($LASTEXITCODE -ne 0) { throw "Defender kernel packaging failed." }

Write-Host "Restoring pinned NativeAOT dependencies..."
& $dotnet restore $bootProject `
    --runtime win-x64

if ($LASTEXITCODE -ne 0)
{
    throw "NativeAOT restore failed."
}

if (-not (Test-Path $nativeShimObject))
{
    throw "Freestanding NativeAOT ABI shim disappeared before Defender.Boot publish: $nativeShimObject"
}

Write-Host "Publishing Defender.Boot with the CRT-free NativeAOT ABI shim..."
& $dotnet publish $bootProject `
    -c $Configuration `
    -r win-x64 `
    --self-contained true `
    --no-restore `
    -p:IlcUseEnvironmentalTools=true `
    -o $publish

if ($LASTEXITCODE -ne 0)
{
    throw "Defender.Boot NativeAOT publish failed."
}

$nativeImage = Join-Path $publish "DefenderBoot.exe"
if (-not (Test-Path $nativeImage))
{
    throw "Expected NativeAOT image was not produced: $nativeImage"
}

Write-Host "Validating firmware PE/COFF image..."
& $dotnet run `
    --project $validatorProject `
    -c $Configuration `
    -- $nativeImage $peReport

if ($LASTEXITCODE -ne 0)
{
    $validationDetail = "Validator did not produce a structured failure reason."
    if (Test-Path $peReport)
    {
        try
        {
            $failedReport = Get-Content $peReport -Raw | ConvertFrom-Json
            if ($null -ne $failedReport.Error -and
                -not [string]::IsNullOrWhiteSpace([string]$failedReport.Error))
            {
                $validationDetail = [string]$failedReport.Error
            }
        }
        catch
        {
            $validationDetail = "The validator failed and its JSON report could not be parsed: $($_.Exception.Message)"
        }
    }

    $dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($null -ne $dumpbin)
    {
        $peDump = Join-Path $reports "DefenderBoot-pe-dump.txt"
        & $dumpbin.Source /headers /imports /relocations $nativeImage 2>&1 |
            Out-File -FilePath $peDump -Encoding utf8
    }

    throw "Firmware PE/COFF validation failed: $validationDetail Report: $peReport Image retained at: $nativeImage"
}

Copy-Item $nativeImage $efi -Force

$assetsPath = Join-Path $root `
    "src\Defender.Boot\obj\project.assets.json"

$ilCompilerVersion = "not resolved"

if (Test-Path $assetsPath)
{
    $assets = Get-Content $assetsPath -Raw | ConvertFrom-Json

    $ilcLibrary = $assets.libraries.PSObject.Properties |
        Where-Object {
            $_.Name -like "Microsoft.DotNet.ILCompiler/*"
        } |
        Select-Object -First 1

    if ($null -ne $ilcLibrary)
    {
        $ilCompilerVersion = ($ilcLibrary.Name -split "/", 2)[1]
    }
}

$manifest = [ordered]@{
    GeneratedUtc = [DateTime]::UtcNow.ToString("o")
    DotNetSdk = (& $dotnet --version)
    TargetFramework = "net7.0"
    RuntimeIdentifier = "win-x64"
    NativeAot = $true
    IlcSystemModule = "DefenderBoot"
    EntryPointSymbol = "EfiMain"
    LinkerSubsystem = "EFI_APPLICATION"
    IlCompilerPackage = $ilCompilerVersion
    EfiImage = $efi
    KernelPackage = $kernelPackage
    SplashImage = $splashImage
    SplashImageSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $splashImage).Hash.ToLowerInvariant()
    DevelopmentTlsProvider = (Join-Path $espTlsCodecDirectory 'TLSFETCH.ELF')
    DevelopmentTlsProviderSha256 = $tlsProviderHash
    DevelopmentTrustedRoots = (Join-Path $espTlsCertificateDirectory 'ROOTS.PEM')
    DevelopmentTrustedRootsSha256 = $tlsRootsHash
    AvRuntimeManifest = $(if ($null -ne $avRuntimePayload) { $avRuntimePayload.ManifestPath } else { '' })
    AvRuntimeProviderSha256 = $(if ($null -ne $avRuntimePayload) { $avRuntimePayload.ProviderSha256 } else { '' })
    FirmwareProfile = $(if ($null -ne $firmwarePayload) { $firmwarePayload.Profile } else { '' })
    FirmwareManifest = $(if ($null -ne $firmwarePayload) { $firmwarePayload.ManifestPath } else { '' })
    FirmwareManifestSha256 = $(if ($null -ne $firmwarePayload) { $firmwarePayload.ManifestSha256 } else { '' })
    BrowserBrokerManifest = $browserBrokerManifestPath
    BrowserBrokerExecutable = [string]$browserBrokerManifest.broker.path
    BrowserBrokerExecutableSha256 = [string]$browserBrokerManifest.broker.sha256
    HostChromeExecutable = [string]$browserBrokerManifest.chrome.path
    HostChromeExecutableSha256 = [string]$browserBrokerManifest.chrome.sha256
    BrowserBrokerGuestConfiguration = $browserBrokerConfigPath
    BrowserBrokerGuestConfigurationSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $browserBrokerConfigPath).Hash.ToLowerInvariant()
    PeValidationReport = $peReport
}

$manifest |
    ConvertTo-Json -Depth 4 |
    Set-Content $dependencyReport -Encoding UTF8

Write-Host ""
Write-Host "Fusion OS First Boot completed successfully."
Write-Host "  EFI image : $efi"
Write-Host "  Kernel    : $kernelPackage"
Write-Host "  PE report : $peReport"
Write-Host "  Manifest  : $dependencyReport"

# Stamp only successfully validated EFI/kernel outputs; a later VHDX update
# failure must not force recompilation of already verified native binaries.
. (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')
Save-DefenderBuildStamp -Root $root -Component BootKernel -Configuration $Configuration `
    -StampPath (Join-Path $artifacts 'boot-kernel-build.stamp.json') `
    -BuildVariant ('preemption={0};classic={1}' -f [int]$EnableExperimentalPreemption.IsPresent, [int]$EnableClassicRecoveryShell.IsPresent) `
    -OutputPaths @($efi, $kernelPackage)

$installedSystemUpdated = $false

if ($BuildVhdx)
{
    $vhdxPath = Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx'
    if ((Test-Path -LiteralPath $vhdxPath -PathType Leaf) -and -not $RecreateVhdx)
    {
        Write-Host ''
        Write-Host 'Persistent Fusion OS VHDX preserved (non-destructive build default)'
        Write-Host 'Refreshing the persistent Fusion OS VHDX transactionally:'
        Write-Host "  $vhdxPath"
        $expandArguments = @{
            Disk = $vhdxPath
            SizeMiB = $defenderVhdxSizeMiB
            Force = $true
        }
        if ($transactionalUpdateFreeBytes -gt 0) {
            $expandArguments['RequiredFreeBytes'] = $transactionalUpdateFreeBytes
            Write-Host ("Transactional universal-runtime staging requires at least {0:N0} MiB of free VHDX space." -f ([Math]::Ceiling($transactionalUpdateFreeBytes / 1MB)))
        }
        & (Join-Path $PSScriptRoot 'Expand-DefenderDisk.ps1') @expandArguments
        $updateArguments = @{
            Disk = $vhdxPath
            EfiPath = $efi
            KernelPath = $kernelPackage
            SplashImagePath = $splashImage
            BrowserBrokerConfigPath = $browserBrokerConfigPath
            Force = $true
        }
        if ($null -ne $universalRuntimePayload) { $updateArguments['UniversalRuntimeDirectory'] = $universalRuntimeStage }
        if ($null -ne $defenderBasicPayload) { $updateArguments['DefenderBasicDirectory'] = $defenderBasicStage }
        $tlsStage = Join-Path $root 'ports\prebuilt\tls-runtime'
        if (Test-Path -LiteralPath $tlsStage -PathType Container) { $updateArguments['TlsRuntimeDirectory'] = $tlsStage }
        if ($null -ne $avRuntimePayload) { $updateArguments['AvRuntimeDirectory'] = $avRuntimeStage }
        if ($null -ne $firmwarePayload) { $updateArguments['FirmwareDirectory'] = $firmwareStage }
        & (Join-Path $PSScriptRoot 'Update-InstalledSystem.ps1') @updateArguments
        $installedSystemUpdated = $true
        Write-Host 'Kernel, boot assets, TLS provider, and trust store were refreshed without recreating user data.'
        Write-Host 'Use -BuildVhdx -RecreateVhdx only when an intentional clean disk is required.'
    }
    else
    {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)

        if (-not $principal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator))
        {
            throw "VHDX creation requires an elevated PowerShell session."
        }

        $stagedTrustKeyPath = $null
        if ($null -ne $providedTrustKey) {
            $stagedTrustKeyPath = Join-Path $reports 'Provided-TrustKey.bin'
            [IO.File]::WriteAllBytes($stagedTrustKeyPath, $providedTrustKey)
        }
        elseif (Test-Path -LiteralPath (Join-Path $artifacts 'DefenderOS-TrustKey.bin') -PathType Leaf) {
            $stagedTrustKeyPath = Join-Path $artifacts 'DefenderOS-TrustKey.bin'
            Write-Host 'Reusing the preserved Fusion OS package trust key for the new disk.'
        }
        try {
            $createVhdxArguments = @{
                EfiPath = $efi
                KernelPath = $kernelPackage
                SplashImagePath = $splashImage
                OutputPath = $vhdxPath
                SizeMiB = $defenderVhdxSizeMiB
                BrowserBrokerConfigPath = $browserBrokerConfigPath
                ForceRecreate = $RecreateVhdx.IsPresent
            }
            if ($stagedTrustKeyPath) {
                $createVhdxArguments['TrustKeyPath'] = $stagedTrustKeyPath
            }
            if ($null -ne $universalRuntimePayload) {
                $createVhdxArguments['UniversalRuntimeDirectory'] = $universalRuntimeStage
            }

            # Runtime providers are optional, fail-closed components. Pass only
            # directories that actually exist so parameter validation remains strict
            # for explicit callers without blocking a base VHDX build.
            $optionalVhdxDirectories = [ordered]@{
                NativeApplicationsDirectory = (Join-Path $root 'ports\prebuilt\network-tools')
                DefenderBasicDirectory = $defenderBasicStage
                MediaRuntimeDirectory = (Join-Path $root 'ports\prebuilt\media-runtime')
                TlsRuntimeDirectory = (Join-Path $root 'ports\prebuilt\tls-runtime')
                AvRuntimeDirectory = $avRuntimeStage
                FirmwareDirectory = $firmwareStage
            }
            foreach ($entry in $optionalVhdxDirectories.GetEnumerator()) {
                if (Test-Path -LiteralPath $entry.Value -PathType Container) {
                    $createVhdxArguments[$entry.Key] = $entry.Value
                }
                elseif ($entry.Key -eq 'AvRuntimeDirectory') {
                    Write-Warning 'No validated A/V runtime is available; Ogg/WebM/MP4 decoding remains fail closed.'
                }
                elseif ($entry.Key -eq 'FirmwareDirectory') {
                    Write-Warning 'No validated firmware profile is available; device firmware remains fail closed.'
                }
                else {
                    Write-Warning ("Optional VHDX staging directory is absent and will be skipped: {0}" -f $entry.Value)
                }
            }

            & (Join-Path $PSScriptRoot "Create-Vhdx.ps1") @createVhdxArguments
            $installedSystemUpdated = $true
        }
        finally {
            if ($null -ne $providedTrustKey -and $stagedTrustKeyPath) {
                Remove-Item -LiteralPath $stagedTrustKeyPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}


if ($UpdateInstalledVhdx -and -not $installedSystemUpdated)
{
    $updateArguments = @{
        Disk = (Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx')
        EfiPath = $efi
        KernelPath = $kernelPackage
        SplashImagePath = $splashImage
        BrowserBrokerConfigPath = $browserBrokerConfigPath
        Force = $true
    }
    if ($null -ne $universalRuntimePayload) { $updateArguments['UniversalRuntimeDirectory'] = $universalRuntimeStage }
    $tlsStage = Join-Path $root 'ports\prebuilt\tls-runtime'
    if (Test-Path -LiteralPath $tlsStage -PathType Container) { $updateArguments['TlsRuntimeDirectory'] = $tlsStage }
    if ($null -ne $avRuntimePayload) { $updateArguments['AvRuntimeDirectory'] = $avRuntimeStage }
    if ($null -ne $firmwarePayload) { $updateArguments['FirmwareDirectory'] = $firmwareStage }
    & (Join-Path $PSScriptRoot 'Update-InstalledSystem.ps1') @updateArguments
}

if (($BuildVhdx -or $UpdateInstalledVhdx) -and (Test-Path -LiteralPath (Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx') -PathType Leaf)) {
    $attestationArguments = @{
        Disk = (Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx')
        BrokerBuildManifest = $browserBrokerManifestPath
        BrokerConfigPath = $browserBrokerConfigPath
        Token = $browserBrokerToken
        Port = $browserBrokerPort
        GuestAddress = $browserBrokerGuestAddress
    }
    if ($null -ne $avRuntimePayload) { $attestationArguments.AvRuntimeDirectory = $avRuntimeStage }
    if ($null -ne $firmwarePayload) { $attestationArguments.FirmwareDirectory = $firmwareStage }
    & (Join-Path $PSScriptRoot 'Write-InstalledImageAttestation.ps1') @attestationArguments
}

