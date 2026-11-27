[CmdletBinding()]
param(
    [string]$Profile = 'qemu',
    [string]$ProfilePath = '',
    [string]$FirmwareSourceDirectory = '',
    [string]$FirmwareSignerCertificate = '',
    [string]$FirmwareSignerKey = '',
    [string]$WslDistribution = 'DefenderOS-Build',
    [switch]$ForceRebuild
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')
. (Join-Path $PSScriptRoot 'FirmwarePayloadIntegrity.ps1')

if ($Profile -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw "Unsafe firmware profile name: $Profile" }
$profilePathWasExplicit = -not [string]::IsNullOrWhiteSpace($ProfilePath)
if (-not $profilePathWasExplicit) {
    $ProfilePath = Join-Path $root ("CONFIG\firmware-profiles\{0}.json" -f $Profile)
}
$ProfilePath = [IO.Path]::GetFullPath($ProfilePath)
if (-not (Test-Path -LiteralPath $ProfilePath -PathType Leaf)) { throw "Firmware profile was not found: $ProfilePath" }
try { $profileDocument = Get-Content -LiteralPath $ProfilePath -Raw | ConvertFrom-Json }
catch { throw "Firmware profile is invalid JSON: $($_.Exception.Message)" }
if ([string]$profileDocument.schema -cne 'defenderos-firmware-profile-v1') { throw "Unsupported firmware profile schema: $($profileDocument.schema)" }
if ([string]$profileDocument.name -cne $Profile -and -not $profilePathWasExplicit) {
    throw "Built-in firmware profile name '$($profileDocument.name)' does not match requested profile '$Profile'."
}

$hasSignerCertificate = -not [string]::IsNullOrWhiteSpace($FirmwareSignerCertificate)
$hasSignerKey = -not [string]::IsNullOrWhiteSpace($FirmwareSignerKey)
if ($hasSignerCertificate -xor $hasSignerKey) {
    throw 'Firmware signing requires both -FirmwareSignerCertificate and -FirmwareSignerKey.'
}
$profileSelectsPayload = @($profileDocument.files).Count -gt 0 -or [bool]$profileDocument.earlyMicrocode.enabled
if ($profileSelectsPayload -and [string]::IsNullOrWhiteSpace($FirmwareSourceDirectory)) {
    throw "Firmware profile '$([string]$profileDocument.name)' selects payloads and requires -FirmwareSourceDirectory."
}
if ([bool]$profileDocument.earlyMicrocode.enabled -and -not ($hasSignerCertificate -and $hasSignerKey)) {
    throw "Firmware profile '$([string]$profileDocument.name)' enables early microcode and requires an offline signing certificate and private key."
}
$profileHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ProfilePath).Hash.ToLowerInvariant()
$destination = Join-Path $root 'ports\prebuilt\firmware'
$bootPinPath = Join-Path $root 'src\Defender.Boot\FirmwareTrustPins.Generated.cs'
$kernelPinPath = Join-Path $root 'src\Defender.Kernel\FirmwarePayloadPins.Generated.cs'
if (-not $ForceRebuild -and (Test-Path -LiteralPath (Join-Path $destination 'FIRMWARE-CATALOG.json') -PathType Leaf)) {
    try {
        $current = Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $destination -BootPinsPath $bootPinPath -KernelPinsPath $kernelPinPath
        if ([string]$current.Manifest.profileSha256 -eq $profileHash) {
            Write-Host "Reusing validated firmware profile '$($current.Profile)'." -ForegroundColor Green
            return $current
        }
    } catch { Write-Verbose "Existing firmware payload will be rebuilt: $($_.Exception.Message)" }
}

if (-not (Test-DefenderWslDistributionExists -Distribution $WslDistribution)) {
    throw "The dedicated WSL build distribution '$WslDistribution' is not installed."
}
$health = Get-DefenderWslDistributionHealth -Distribution $WslDistribution
if (-not $health.Healthy) { throw "The dedicated WSL build distribution '$WslDistribution' is unavailable.`n$($health.Capture.Output -join "`n")" }

$builder = Join-Path $root 'tools\build_firmware_profile.py'
$builderWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $builder
$profileWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $ProfilePath
$destinationParent = Split-Path -Parent $destination
New-Item -ItemType Directory -Force -Path $destinationParent | Out-Null
$destinationWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $destination
$bootPinWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $bootPinPath
$kernelPinWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $kernelPinPath
$arguments = @(
    'python3', (ConvertTo-DefenderBashLiteral -Value $builderWsl),
    '--profile', (ConvertTo-DefenderBashLiteral -Value $profileWsl),
    '--destination', (ConvertTo-DefenderBashLiteral -Value $destinationWsl),
    '--boot-pin-source', (ConvertTo-DefenderBashLiteral -Value $bootPinWsl),
    '--kernel-pin-source', (ConvertTo-DefenderBashLiteral -Value $kernelPinWsl)
)
if (-not [string]::IsNullOrWhiteSpace($FirmwareSourceDirectory)) {
    $source = [IO.Path]::GetFullPath($FirmwareSourceDirectory)
    if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "Firmware source directory was not found: $source" }
    $arguments += @('--source-root', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $source)))
}
if (-not [string]::IsNullOrWhiteSpace($FirmwareSignerCertificate)) {
    $certificate = [IO.Path]::GetFullPath($FirmwareSignerCertificate)
    if (-not (Test-Path -LiteralPath $certificate -PathType Leaf)) { throw "Firmware signing certificate was not found: $certificate" }
    $arguments += @('--certificate', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $certificate)))
}
if (-not [string]::IsNullOrWhiteSpace($FirmwareSignerKey)) {
    $key = [IO.Path]::GetFullPath($FirmwareSignerKey)
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) { throw "Firmware signing key was not found: $key" }
    $arguments += @('--private-key', (ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $key)))
}

Write-Host "==> Build firmware profile '$([string]$profileDocument.name)'" -ForegroundColor Cyan
Invoke-DefenderWslCapture -Distribution $WslDistribution -Command ($arguments -join ' ') `
    -Description "Build Fusion OS firmware profile $([string]$profileDocument.name)" -StreamOutput | Out-Null
$payload = Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $destination -BootPinsPath $bootPinPath -KernelPinsPath $kernelPinPath
if ([string]$payload.Manifest.profileSha256 -ne $profileHash) { throw 'Built firmware payload does not match the selected profile hash.' }
$reports = Join-Path $root 'artifacts\reports'
New-Item -ItemType Directory -Force -Path $reports | Out-Null
$reportPath = Join-Path $reports 'firmware-profile-build.json'
[ordered]@{
    schema = 'defenderos-firmware-profile-build-v1'
    completed_utc = [DateTime]::UtcNow.ToString('o')
    profile = $payload.Profile
    platform = [string]$payload.Manifest.platform
    requires_external_firmware = $payload.RequiresExternalFirmware
    profile_path = $ProfilePath
    profile_sha256 = $profileHash
    manifest_path = $payload.ManifestPath
    manifest_sha256 = $payload.ManifestSha256
    runtime_files = @($payload.RuntimeFiles).Count
    early_files = @($payload.EarlyFiles).Count
    early_microcode_enabled = [bool]$payload.Manifest.earlyMicrocode.enabled
    boot_pins = $bootPinPath
    kernel_pins = $kernelPinPath
    result = 'VALIDATED'
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
if ($payload.RequiresExternalFirmware) {
    Write-Host "Validated firmware profile '$($payload.Profile)': $(@($payload.RuntimeFiles).Count) runtime file(s), $(@($payload.EarlyFiles).Count) early artifact(s)." -ForegroundColor Green
} else {
    Write-Host "Validated firmware profile '$($payload.Profile)': no external firmware required for this platform." -ForegroundColor Green
}
return $payload
