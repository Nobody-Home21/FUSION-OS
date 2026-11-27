[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')][string]$Configuration = 'Release',
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$OutputIso = '',
    [string]$PayloadDirectory = '',
    [string]$FirmwareDirectory = '',
    [string]$PayloadSigningCert = '',
    [string]$PayloadSigningKey = '',
    [string]$ChromeHeadlessShellArchive = '',
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')][string]$ChromeHeadlessShellSha256 = '',
    [string]$ChromeHeadlessShellVersion = '151.0.7922.47',
    [switch]$RebuildBinaries,
    [switch]$KernelOnlyIso,
    [ValidateSet('Directory','SquashFs')][string]$RuntimePayloadFormat = 'Directory',
    [switch]$KeepStage
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
# Reject duplicate file-scope C# types before any restore, download, or compilation.
& (Join-Path $PSScriptRoot 'Test-FusionCSharpTypes.ps1')
. (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')

if ($env:OS -ne 'Windows_NT') { throw 'Build-IsoFast.ps1 must run on Windows with the existing WSL build distribution.' }
if ($WslDistribution -notmatch '^[0-9A-Za-z._-]{1,64}$') { throw 'Unsafe WSL distribution name.' }
if ([string]::IsNullOrWhiteSpace($OutputIso)) {
    $defaultName = if ($RuntimePayloadFormat -eq 'SquashFs') { 'FUSION-OS-v062-COMPACT-extractor-required.iso' } else { 'FUSION-OS-v062-installer.iso' }
    $OutputIso = Join-Path (Join-Path $root 'artifacts') $defaultName
}
$OutputIso = [IO.Path]::GetFullPath($OutputIso)
if ([IO.Path]::GetExtension($OutputIso) -ine '.iso') { throw 'OutputIso must name an .iso file.' }

# Never compile a kernel and only then discover an absent signing key.
if ([string]::IsNullOrWhiteSpace($PayloadSigningCert) -ne [string]::IsNullOrWhiteSpace($PayloadSigningKey)) {
    throw 'Supply both -PayloadSigningCert and -PayloadSigningKey, or neither when an already signed payload tree is supplied.'
}
if ($PayloadSigningCert) {
    $PayloadSigningCert = [IO.Path]::GetFullPath($PayloadSigningCert)
    $PayloadSigningKey = [IO.Path]::GetFullPath($PayloadSigningKey)
    if (-not (Test-Path -LiteralPath $PayloadSigningCert -PathType Leaf) -or
        -not (Test-Path -LiteralPath $PayloadSigningKey -PathType Leaf)) { throw 'Signing certificate or private key was not found.' }
}

# Full installer needs a staged INSTALL tree. Reuse the verified universal
# runtime from previous builds rather than invoking expensive WSL engine builds.
if ($PayloadDirectory) {
    $PayloadDirectory = [IO.Path]::GetFullPath($PayloadDirectory)
} elseif (-not $KernelOnlyIso) {
    $PayloadDirectory = Join-Path $root 'artifacts\universal-runtime\image'
}
if ($PayloadDirectory -and -not (Test-Path -LiteralPath $PayloadDirectory -PathType Container)) {
    throw "Installer payload is missing: $PayloadDirectory. Build the universal runtime once, specify -PayloadDirectory, or explicitly request -KernelOnlyIso for diagnostics."
}
if (-not $PayloadDirectory -and -not $KernelOnlyIso) { throw 'A full installer requires a previously staged runtime payload.' }
if ($KernelOnlyIso -and $RuntimePayloadFormat -eq 'SquashFs') {
    throw 'Compact runtime mode requires a verified runtime payload; KernelOnlyIso is incompatible.'
}
if ($PayloadDirectory -and -not $KernelOnlyIso -and
    ([IO.Path]::GetFullPath($PayloadDirectory).TrimEnd('\') -ieq
     [IO.Path]::GetFullPath((Join-Path $root 'artifacts\universal-runtime\image')).TrimEnd('\'))) {
    . (Join-Path $PSScriptRoot 'UniversalRuntimeIntegrity.ps1')
    $runtimeManifest = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $PayloadDirectory
    Write-Host "Reusing verified universal runtime: $($runtimeManifest.ManifestSha256)" -ForegroundColor Green
}
if (-not $PayloadSigningCert) {
    # No arguments required on subsequent builds; never distribute this private key.
    $identity = & (Join-Path $PSScriptRoot 'Ensure-DefenderIsoSigner.ps1') -Root $root -WslDistribution $WslDistribution
    $PayloadSigningCert = $identity.Certificate
    $PayloadSigningKey = $identity.PrivateKey
    Write-Host 'Using local auto-managed ISO payload signing identity (not UEFI Secure Boot).' -ForegroundColor Cyan
}
if (-not $FirmwareDirectory) {
    $defaultFirmware = Join-Path $root 'ports\prebuilt\firmware'
    if (Test-Path -LiteralPath (Join-Path $defaultFirmware 'FIRMWARE-CATALOG.json') -PathType Leaf) {
        $FirmwareDirectory = $defaultFirmware
    }
}
if ($FirmwareDirectory) {
    $FirmwareDirectory = [IO.Path]::GetFullPath($FirmwareDirectory)
    if (-not (Test-Path -LiteralPath $FirmwareDirectory -PathType Container)) { throw "Firmware directory missing: $FirmwareDirectory" }
}

# Installer EFI carries a verified TLS service and trust anchor even before
# FUSION OS discovers any installed-system volume or optical controller.
. (Join-Path $PSScriptRoot 'TlsPayloadIntegrity.ps1')
$tlsPayload = Assert-DefenderTlsPayloadIntegrity -RuntimeDirectory (Join-Path $root 'ports\prebuilt\tls-runtime')
$efi = Join-Path $root 'artifacts\esp\EFI\BOOT\BOOTX64.EFI'
$kernel = Join-Path $root 'artifacts\esp\EFI\DEFENDER\DefenderKernel.dki'
$stamp = Join-Path $root 'artifacts\boot-kernel-build.stamp.json'
# The artwork is an independently staged resource. Always verify and refresh it,
# even on a NativeAOT cache hit; do not force a kernel recompile for PNG/DFS changes.
$splashStagePath = Join-Path $root 'artifacts\esp\EFI\DEFENDER\FusionSplash.dfs'
$splashInfo = & (Join-Path $PSScriptRoot 'Verify-FusionSplash.ps1') -Root $root -StagePath $splashStagePath
if ($splashInfo.StagedUpdated) {
    Write-Host 'FUSION OS splash refreshed without rebuilding cached NativeAOT binaries.' -ForegroundColor Cyan
}
$cacheValid = Test-DefenderBuildStamp -Root $root -StampPath $stamp -Component BootKernel -Configuration $Configuration -BuildVariant 'preemption=0;classic=0'
if ($cacheValid) {
    # The stamp must include both expected outputs, not merely arbitrary files.
    $stampData = Get-Content -LiteralPath $stamp -Raw | ConvertFrom-Json
    $paths = @($stampData.outputs | ForEach-Object { [string]$_.path })
    if ($paths -notcontains $efi -or $paths -notcontains $kernel) { $cacheValid = $false }
}
if ($RebuildBinaries -or -not $cacheValid) {
    Write-Host 'EFI/kernel inputs changed or prior outputs are missing; compiling only the required host/boot components.' -ForegroundColor Cyan
    $buildArgs = @{
        Configuration = $Configuration
        ReuseBrowserBroker = $true
        ChromeHeadlessShellVersion = $ChromeHeadlessShellVersion
    }
    if ($ChromeHeadlessShellArchive) { $buildArgs.ChromeHeadlessShellArchive = $ChromeHeadlessShellArchive }
    if ($ChromeHeadlessShellSha256) { $buildArgs.ChromeHeadlessShellSha256 = $ChromeHeadlessShellSha256 }
    & (Join-Path $PSScriptRoot 'Build-FirstBoot.ps1') @buildArgs
    if (-not (Test-DefenderBuildStamp -Root $root -StampPath $stamp -Component BootKernel -Configuration $Configuration -BuildVariant 'preemption=0;classic=0')) {
        throw 'Boot/kernel compilation did not produce a matching verified build stamp.'
    }
} else {
    Write-Host 'CACHE HIT: EFI application and kernel package hashes match the current source. Skipping NativeAOT, compiler, and downloads.' -ForegroundColor Green
}
if (-not (Test-Path -LiteralPath $efi -PathType Leaf) -or -not (Test-Path -LiteralPath $kernel -PathType Leaf)) {
    throw 'Validated BOOTX64.EFI or DefenderKernel.dki is missing.'
}
# Tooling is provisioned only when absent; existing WSL packages are retained.
# No container image or precompiled native runtime needs rebuilding.
$wslToolProbe = 'for name in xorriso mkfs.fat mcopy mmd openssl python3; do command -v "$name" >/dev/null 2>&1 || exit 42; done'
$isoToolsReady = $false
try {
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $wslToolProbe `
        -Description 'Check installed WSL ISO authoring tools' | Out-Null
    $isoToolsReady = $true
} catch {
    Write-Host 'ISO authoring dependencies are missing from WSL; installing only the missing ISO tooling packages.' -ForegroundColor Yellow
}
if (-not $isoToolsReady) {
    $installTools = 'test "$(id -u)" = 0 && export DEBIAN_FRONTEND=noninteractive && apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y xorriso dosfstools mtools'
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $installTools `
        -Description 'One-time install of missing ISO authoring packages' -StreamOutput | Out-Null
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $wslToolProbe `
        -Description 'Verify installed ISO authoring packages' | Out-Null
}
# Compact payloads are explicitly selected. The freestanding kernel does not
# yet have a certified SquashFS file-tree extractor, so the default remains a
# directory payload until the guest provider is installed and attested.
$compactImage = ''
$compactCatalog = ''
if ($RuntimePayloadFormat -eq 'SquashFs') {
    $toolProbe = 'command -v mksquashfs >/dev/null 2>&1 && command -v unsquashfs >/dev/null 2>&1'
    try {
        Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $toolProbe `
            -Description 'Check SquashFS/Zstandard authoring and verification tools' | Out-Null
    }
    catch {
        Write-Host 'Installing missing SquashFS authoring tools into the existing WSL distribution.' -ForegroundColor Yellow
        Invoke-DefenderWslCapture -Distribution $WslDistribution -Command `
            'test "$(id -u)" = 0 && export DEBIAN_FRONTEND=noninteractive && apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y squashfs-tools' `
            -Description 'Install missing squashfs-tools' -StreamOutput | Out-Null
        Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $toolProbe `
            -Description 'Verify SquashFS tooling' | Out-Null
    }
    $compactRoot = Join-Path $root 'artifacts\compact-runtime'
    New-Item -ItemType Directory -Force -Path $compactRoot | Out-Null
    $compactImage = Join-Path $compactRoot 'COMPAT-RUNTIME.SQFS'
    $compactCatalog = Join-Path $compactRoot 'COMPAT-RUNTIME.CATALOG.json'
    $compactBuilder = Join-Path $PSScriptRoot 'FusionCompactPayload.py'
    $compactArgs = @(
        'python3', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $compactBuilder)),
        'build', '--source', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $PayloadDirectory)),
        '--image', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $compactImage)),
        '--catalog', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $compactCatalog))
    )
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command ($compactArgs -join ' ') `
        -Description 'Build or reuse verified SquashFS/Zstandard runtime' -StreamOutput | Out-Null
    if (-not (Test-Path -LiteralPath $compactImage -PathType Leaf) -or
        -not (Test-Path -LiteralPath $compactCatalog -PathType Leaf)) {
        throw 'Compressed payload builder did not publish a complete image and signed-catalog source.'
    }
    Write-Warning 'COMPACT ISO: the current FUSION OS guest installer does not yet have a registered, attested SquashFS extraction provider. This ISO may boot, but installation is blocked until that provider is available. Use the ordinary one-click ISO for the legacy layout.'
}
$isoBuilder = Join-Path $root 'build\New-DefenderBootableIso.sh'
if (-not (Test-Path -LiteralPath $isoBuilder -PathType Leaf)) { throw "ISO builder missing: $isoBuilder" }
$arguments = @(
    'bash', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $isoBuilder)),
    '--boot-efi', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $efi)),
    '--kernel', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $kernel)),
    '--output', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $OutputIso)),
    '--volume-label', (ConvertTo-DefenderBashLiteral -Value 'FUSIONOS062'),
    '--splash', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $splashInfo.Source)),
    '--splash-checksum', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $splashInfo.Sidecar)),
    '--tls-provider', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $tlsPayload.ProviderPath)),
    '--tls-roots', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $tlsPayload.RootsPath)),
    '--tls-provider-sha256', (ConvertTo-DefenderBashLiteral -Value $tlsPayload.ProviderSha256),
    '--tls-roots-sha256', (ConvertTo-DefenderBashLiteral -Value $tlsPayload.RootsSha256)
)
if ($PayloadDirectory -and $RuntimePayloadFormat -eq 'Directory') {
    $arguments += @('--payload-dir', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $PayloadDirectory)))
}
if ($FirmwareDirectory) {
    $arguments += @('--firmware-dir', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $FirmwareDirectory)))
}
if ($compactImage) {
    $arguments += @('--runtime-squashfs', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $compactImage)))
    $arguments += @('--runtime-catalog', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $compactCatalog)))
}
if ($PayloadSigningCert) {
    $arguments += @('--payload-signing-cert', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $PayloadSigningCert)))
    $arguments += @('--payload-signing-key', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $PayloadSigningKey)))
}
if ($KeepStage) {
    $stage = Join-Path $root 'artifacts\iso-stage'
    $arguments += @('--keep-stage', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $stage)))
}
$parent = Split-Path -Parent $OutputIso
New-Item -ItemType Directory -Force -Path $parent | Out-Null
Write-Host 'Assembling signed UEFI ISO from existing verified binaries and payloads...' -ForegroundColor Cyan
Invoke-DefenderWslCapture -Distribution $WslDistribution -Command ($arguments -join ' ') `
    -Description 'Assemble and sign incremental FUSION OS UEFI installer ISO' -StreamOutput | Out-Null
if (-not (Test-Path -LiteralPath $OutputIso -PathType Leaf) -or (Get-Item -LiteralPath $OutputIso).Length -eq 0) {
    throw 'ISO builder did not produce a nonempty ISO image.'
}
$checksumPath = $OutputIso + '.sha256'
if (-not (Test-Path -LiteralPath $checksumPath -PathType Leaf)) { throw 'ISO builder did not produce the .sha256 integrity sidecar.' }
$expected = ((Get-Content -LiteralPath $checksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $OutputIso).Hash.ToLowerInvariant()
if ($expected -cne $actual) { throw 'The ISO SHA-256 sidecar does not match the resulting ISO.' }
Write-Host "ISO ready : $OutputIso" -ForegroundColor Green
Write-Host "SHA-256   : $actual" -ForegroundColor Green
if ($compactCatalog) {
    $metadata = Get-Content -LiteralPath $compactCatalog -Raw | ConvertFrom-Json
    $fraction = if ([double]$metadata.sourceBytes -gt 0) { [Math]::Round(100.0 * (1.0 - [double]$metadata.archiveBytes / [double]$metadata.sourceBytes), 1) } else { 0 }
    Write-Host ('Compact runtime: {0:N2} GiB from {1:N2} GiB (source reduction {2}%)' -f `
        ([double]$metadata.archiveBytes / 1GB), ([double]$metadata.sourceBytes / 1GB), $fraction) -ForegroundColor Green
    Write-Warning 'Compact runtime extraction in the FUSION OS guest still requires the certified provider extension.'
}
Write-Host 'Compiled and downloaded caches were preserved.' -ForegroundColor Green
