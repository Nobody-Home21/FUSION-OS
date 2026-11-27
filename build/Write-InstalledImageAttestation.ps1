[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Disk,
    [Parameter(Mandatory)][string]$BrokerBuildManifest,
    [Parameter(Mandatory)][string]$BrokerConfigPath,
    [Parameter(Mandatory)][string]$Token,
    [int]$Port = 7331,
    [string]$GuestAddress = '10.0.2.100',
    [string]$AvRuntimeDirectory = '',
    [string]$FirmwareDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installed-image attestation requires an elevated 64-bit PowerShell session.'
    }
}

Assert-Administrator
$Disk = [IO.Path]::GetFullPath($Disk)
$BrokerBuildManifest = [IO.Path]::GetFullPath($BrokerBuildManifest)
$BrokerConfigPath = [IO.Path]::GetFullPath($BrokerConfigPath)
foreach ($path in @($Disk,$BrokerBuildManifest,$BrokerConfigPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required attestation input is missing: $path" }
}
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')
. (Join-Path $PSScriptRoot 'FirmwarePayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'BrowserCutoverIntegrity.ps1')
$expectedAv = $null
if (-not [string]::IsNullOrWhiteSpace($AvRuntimeDirectory)) {
    $AvRuntimeDirectory = [IO.Path]::GetFullPath($AvRuntimeDirectory)
    $expectedAv = Get-DefenderAvRuntimeManifest -RuntimeDirectory $AvRuntimeDirectory `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs')
}
$expectedFirmware = $null
if (-not [string]::IsNullOrWhiteSpace($FirmwareDirectory)) {
    $FirmwareDirectory = [IO.Path]::GetFullPath($FirmwareDirectory)
    $expectedFirmware = Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $FirmwareDirectory `
        -BootPinsPath (Join-Path $root 'src\Defender.Boot\FirmwareTrustPins.Generated.cs') `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\FirmwarePayloadPins.Generated.cs')
}

$reports = Join-Path $root 'artifacts\reports'
New-Item -ItemType Directory -Force -Path $reports | Out-Null
$attestationPath = Join-Path $reports 'DefenderOS-FirstBoot.browser-attestation.json'
$launchPath = Join-Path (Join-Path $root 'artifacts') 'DefenderOS-FirstBoot.launch.json'
$brokerManifest = Get-Content -LiteralPath $BrokerBuildManifest -Raw | ConvertFrom-Json

$usedLetters = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
$letter = @('Z','Y','W','V','U','T','S','R') | Where-Object { $_ -notin $usedLetters } | Select-Object -First 1
if (-not $letter) { throw 'No temporary drive letter is available for installed-image attestation.' }
$mounted = $false
$accessPathAdded = $false
$diskObject = $null
$partition = $null
$virtualBytes = [int64]0
$installedConfigHash = ''
$installedEfiHash = ''
$installedKernelHash = ''
$installedAvEvidence = $null
$installedFirmwareEvidence = $null
$installedUniversalLinuxRuntimePresent = $false
try {
    Mount-DiskImage -ImagePath $Disk -Access ReadOnly -NoDriveLetter -ErrorAction Stop | Out-Null
    $mounted = $true
    $diskObject = Get-DiskImage -ImagePath $Disk | Get-Disk
    if (-not $diskObject) { throw 'The mounted VHDX did not resolve to a disk object.' }
    $virtualBytes = [int64]$diskObject.Size
    if ($virtualBytes -lt 2GB) { throw "The installed VHDX virtual capacity is below 2 GiB: $virtualBytes bytes." }
    $partition = $diskObject | Get-Partition | Where-Object { $_.Size -gt 64MB } | Sort-Object Size -Descending | Select-Object -First 1
    if (-not $partition) { throw 'The Fusion OS system partition was not found.' }
    Add-PartitionAccessPath -DiskNumber $diskObject.Number -PartitionNumber $partition.PartitionNumber -AccessPath "$letter`:\" -ErrorAction Stop
    $accessPathAdded = $true
    $volume = "$letter`:\"
    for ($attempt=0; $attempt -lt 40 -and -not (Test-Path -LiteralPath $volume); $attempt++) { Start-Sleep -Milliseconds 250 }
    if (-not (Test-Path -LiteralPath $volume)) { throw 'The read-only Fusion OS volume did not become accessible.' }

    $installedConfig = Join-Path $volume 'SYSTEM\BROWSER\BROKER.CFG'
    $efi = Join-Path $volume 'EFI\BOOT\BOOTX64.EFI'
    $kernel = Join-Path $volume 'EFI\DEFENDER\DefenderKernel.dki'
    foreach ($path in @($installedConfig,$efi,$kernel)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installed-image attestation file is missing: $path" }
    }
    $expectedConfigHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $BrokerConfigPath).Hash.ToLowerInvariant()
    $installedConfigHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedConfig).Hash.ToLowerInvariant()
    $installedEfiHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $efi).Hash.ToLowerInvariant()
    $installedKernelHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $kernel).Hash.ToLowerInvariant()
    if ($expectedConfigHash -ne $installedConfigHash) { throw 'Installed browser broker configuration hash mismatch.' }
    $installedText = Get-Content -LiteralPath $installedConfig -Raw
    if ($installedText -notmatch '(?m)^DEFENDER-BROWSER-BROKER-V1\s*$' -or
        $installedText -notmatch "(?m)^HOST=$([regex]::Escape($GuestAddress))\s*$" -or
        $installedText -notmatch "(?m)^PORT=$Port\s*$" -or
        $installedText -notmatch "(?m)^TOKEN=$([regex]::Escape($Token))\s*$" -or
        $installedText -notmatch '(?m)^MAX_FRAME_BYTES=8388608\s*$' -or
        $installedText -notmatch '(?m)^NAVIGATION_TIMEOUT_TICKS=4500\s*$') {
        throw 'Installed browser broker configuration content is invalid.'
    }

    # DefenderOS installed browser cutover revision: universal-linux-root-aware-v1
    # SYSTEM\RUNTIME\LINUX is the supported universal compatibility root. Its
    # presence is expected and must not be confused with the retired in-guest
    # Chromium payload formerly installed below opt\defenderos\chromium.
    $installedUniversalLinuxRuntimePresent = Test-Path -LiteralPath (Join-Path $volume 'SYSTEM\RUNTIME\LINUX') -PathType Container
    Assert-DefenderHostBrowserCutover -ImageRoot $volume

    if ($null -ne $expectedAv) {
        $codecDirectory = Join-Path $volume 'SYSTEM\CODECS'
        $installedProvider = Join-Path $codecDirectory 'AVCODEC.ELF'
        $installedSidecar = Join-Path $codecDirectory 'AVCODEC.SHA'
        $installedManifest = Join-Path $codecDirectory 'AVCODEC.JSN'
        $installedLicense = Join-Path $codecDirectory 'AVCODEC.LIC'
        $installedNotice = Join-Path $codecDirectory 'AVCODEC.NOT'
        foreach ($path in @($installedProvider,$installedSidecar,$installedManifest,$installedLicense,$installedNotice)) {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installed A/V runtime file is missing: $path" }
        }
        $providerHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedProvider).Hash.ToLowerInvariant()
        $sidecarHash = (Get-Content -LiteralPath $installedSidecar -Raw).Trim().ToLowerInvariant()
        $manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedManifest).Hash.ToLowerInvariant()
        $expectedManifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $expectedAv.ManifestPath).Hash.ToLowerInvariant()
        $licenseHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedLicense).Hash.ToLowerInvariant()
        $noticeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedNotice).Hash.ToLowerInvariant()
        $expectedLicenseHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $expectedAv.LicensePath).Hash.ToLowerInvariant()
        $expectedNoticeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $expectedAv.NoticePath).Hash.ToLowerInvariant()
        if ($providerHash -ne $expectedAv.ProviderSha256 -or $sidecarHash -ne $expectedAv.ProviderSha256 -or
            $manifestHash -ne $expectedManifestHash -or $licenseHash -ne $expectedLicenseHash -or
            $noticeHash -ne $expectedNoticeHash) {
            throw 'Installed A/V runtime identity does not match the kernel-pinned build payload.'
        }
        $installedAvEvidence = [ordered]@{
            provider = 'SYSTEM/CODECS/AVCODEC.ELF'
            provider_sha256 = $providerHash
            provider_bytes = (Get-Item -LiteralPath $installedProvider).Length
            manifest = 'SYSTEM/CODECS/AVCODEC.JSN'
            manifest_sha256 = $manifestHash
            license_sha256 = $licenseHash
            notice_sha256 = $noticeHash
            source_version = [string]$expectedAv.Manifest.source.version
            result = 'VERIFIED'
        }
    }

    if ($null -ne $expectedFirmware) {
        $installedFirmwareDirectory = Join-Path $volume 'SYSTEM\FIRMWARE'
        $installedCatalog = Join-Path $installedFirmwareDirectory 'FIRMWARE-CATALOG.json'
        if (-not (Test-Path -LiteralPath $installedCatalog -PathType Leaf)) {
            throw 'Installed firmware profile catalog is missing.'
        }
        $catalogHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedCatalog).Hash.ToLowerInvariant()
        if ($catalogHash -ne $expectedFirmware.ManifestSha256) {
            throw 'Installed firmware profile catalog does not match the selected profile.'
        }
        foreach ($record in @($expectedFirmware.RuntimeFiles)) {
            $installed = Join-Path $installedFirmwareDirectory $record.RelativePath
            $sidecar = "$installed.SHA"
            foreach ($path in @($installed,$sidecar)) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installed firmware file is missing: $path" }
            }
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash.ToLowerInvariant() -ne $record.Sha256 -or
                (Get-Content -LiteralPath $sidecar -Raw).Trim().ToLowerInvariant() -ne $record.Sha256) {
                throw "Installed firmware identity mismatch: $($record.RelativePath)"
            }
        }
        foreach ($record in @($expectedFirmware.EarlyFiles)) {
            $installed = Join-Path $volume ($record.Destination.Replace('/', [IO.Path]::DirectorySeparatorChar))
            if (-not (Test-Path -LiteralPath $installed -PathType Leaf) -or
                (Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash.ToLowerInvariant() -ne $record.Sha256) {
                throw "Installed early-firmware identity mismatch: $($record.Destination)"
            }
        }
        $installedFirmwareEvidence = [ordered]@{
            profile = $expectedFirmware.Profile
            platform = [string]$expectedFirmware.Manifest.platform
            requires_external_firmware = $expectedFirmware.RequiresExternalFirmware
            manifest = 'SYSTEM/FIRMWARE/FIRMWARE-CATALOG.json'
            manifest_sha256 = $catalogHash
            runtime_files = @($expectedFirmware.RuntimeFiles).Count
            early_files = @($expectedFirmware.EarlyFiles).Count
            early_microcode_enabled = $expectedFirmware.EarlyMicrocodeEnabled
            root_certificate_sha256 = $expectedFirmware.RootCertificateSha256
            result = 'VERIFIED'
        }
    }
}
finally {
    if ($accessPathAdded -and $null -ne $diskObject -and $null -ne $partition) {
        try { Remove-PartitionAccessPath -DiskNumber $diskObject.Number -PartitionNumber $partition.PartitionNumber -AccessPath "$letter`:\" -ErrorAction SilentlyContinue } catch { }
    }
    if ($mounted) { Dismount-DiskImage -ImagePath $Disk -ErrorAction SilentlyContinue | Out-Null }
}

if ($virtualBytes -lt 2GB -or $installedConfigHash -notmatch '^[0-9a-f]{64}$' -or
    $installedEfiHash -notmatch '^[0-9a-f]{64}$' -or
    $installedKernelHash -notmatch '^[0-9a-f]{64}$') {
    throw 'Installed-image attestation did not capture all required verified values.'
}
$diskItem = Get-Item -LiteralPath $Disk
$diskHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Disk).Hash.ToLowerInvariant()
$attestation = [ordered]@{
    schema = 'defenderos-installed-browser-attestation-v4'
    generated_utc = [DateTime]::UtcNow.ToString('o')
    disk = [ordered]@{
        path = $Disk
        file_bytes = $diskItem.Length
        virtual_bytes = $virtualBytes
        sha256 = $diskHash
        baseline_sha256 = $diskHash
        mutable = $true
        integrity_mode = 'installed-anchor-sha256-v1'
    }
    installed = [ordered]@{
        broker_config = 'SYSTEM/BROWSER/BROKER.CFG'
        broker_config_sha256 = $installedConfigHash
        efi_sha256 = $installedEfiHash
        kernel_sha256 = $installedKernelHash
        legacy_browser_artifacts_present = $false
        universal_linux_runtime_present = $installedUniversalLinuxRuntimePresent
        av_runtime = $installedAvEvidence
        firmware = $installedFirmwareEvidence
    }
    broker = $brokerManifest.broker
    chrome = $brokerManifest.chrome
    result = 'VERIFIED'
}
$attestation | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $attestationPath -Encoding UTF8

$launch = [ordered]@{
    schema = 'defenderos-browser-launch-v2'
    generated_utc = [DateTime]::UtcNow.ToString('o')
    disk = [ordered]@{
        path = $attestation.disk.path
        virtual_bytes = $attestation.disk.virtual_bytes
        baseline_sha256 = $attestation.disk.baseline_sha256
        mutable = $true
        integrity_mode = 'installed-anchor-sha256-v1'
    }
    attestation_path = [IO.Path]::GetFullPath($attestationPath)
    attestation_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $attestationPath).Hash.ToLowerInvariant()
    broker = $brokerManifest.broker
    chrome = $brokerManifest.chrome
    network = [ordered]@{
        listen_address = '127.0.0.1'
        listen_port = $Port
        guest_address = $GuestAddress
        guest_port = $Port
    }
    authentication_token = $Token
}
$launch | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $launchPath -Encoding UTF8
Write-Host "Installed browser/A-V/firmware attestation verified: $attestationPath" -ForegroundColor Green
Write-Host "Canonical QEMU launch manifest                : $launchPath" -ForegroundColor Green
