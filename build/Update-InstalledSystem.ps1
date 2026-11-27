[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$Disk = "",
    [string]$EfiPath = "",
    [string]$KernelPath = "",
    [string]$SplashImagePath = "",
    [string]$FirmwareDirectory = "",
    [string]$AvRuntimeDirectory = "",
    [string]$TlsRuntimeDirectory = "",
    [string]$UniversalRuntimeDirectory = "",
    [string]$DefenderBasicDirectory = "",
    [string]$BrowserBrokerConfigPath = "",
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'TlsPayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'UniversalRuntimeIntegrity.ps1')
. (Join-Path $PSScriptRoot 'DefenderBasicPayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')
. (Join-Path $PSScriptRoot 'FirmwarePayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'BrowserCutoverIntegrity.ps1')

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installed-system update requires an elevated 64-bit PowerShell session.'
    }
}

# DefenderOS installed-system rollback revision: normalized-path-nonmasking-v1
function Remove-DefenderInstalledPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [object[]]$LiteralPath,

        [switch]$Recurse,
        [switch]$BestEffort,
        [string]$Context = 'installed-system cleanup'
    )

    foreach ($candidate in @($LiteralPath)) {
        if ($null -eq $candidate) { continue }

        $pathText = [string]$candidate
        if ([string]::IsNullOrWhiteSpace($pathText)) { continue }

        try {
            $normalizedPath = [IO.Path]::GetFullPath($pathText)
        }
        catch {
            if ($BestEffort) {
                Write-Warning ("Skipped invalid path during {0}: {1}. {2}" -f $Context, $pathText, $_.Exception.Message)
                continue
            }
            throw ("Invalid path during {0}: {1}. {2}" -f $Context, $pathText, $_.Exception.Message)
        }

        try {
            if (Test-Path -LiteralPath $normalizedPath) {
                if ($Recurse) {
                    Remove-Item -LiteralPath $normalizedPath -Recurse -Force -ErrorAction Stop
                }
                else {
                    Remove-Item -LiteralPath $normalizedPath -Force -ErrorAction Stop
                }
            }
        }
        catch {
            if ($BestEffort) {
                Write-Warning ("Could not remove path during {0}: {1}. {2}" -f $Context, $normalizedPath, $_.Exception.Message)
                continue
            }
            throw
        }
    }
}

function Invoke-DefenderInstalledRollbackStep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Action
    )

    try {
        & $Action
    }
    catch {
        Write-Warning ("Rollback step '{0}' failed: {1}" -f $Name, $_.Exception.Message)
    }
}

Assert-Administrator
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell.' }
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Disk)) { $Disk = Join-Path $root 'artifacts\DefenderOS-FirstBoot.vhdx' }
if ([string]::IsNullOrWhiteSpace($EfiPath)) { $EfiPath = Join-Path $root 'artifacts\esp\EFI\BOOT\BOOTX64.EFI' }
if ([string]::IsNullOrWhiteSpace($KernelPath)) { $KernelPath = Join-Path $root 'artifacts\esp\EFI\DEFENDER\DefenderKernel.dki' }
if ([string]::IsNullOrWhiteSpace($SplashImagePath)) { $SplashImagePath = Join-Path $root 'artifacts\esp\EFI\DEFENDER\FusionSplash.dfs' }
$Disk = [IO.Path]::GetFullPath($Disk)
$EfiPath = [IO.Path]::GetFullPath($EfiPath)
$KernelPath = [IO.Path]::GetFullPath($KernelPath)
$SplashImagePath = [IO.Path]::GetFullPath($SplashImagePath)
foreach ($path in @($Disk, $EfiPath, $KernelPath, $SplashImagePath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required file not found: $path" }
}
if (-not [string]::IsNullOrWhiteSpace($FirmwareDirectory)) {
    $FirmwareDirectory = [IO.Path]::GetFullPath($FirmwareDirectory)
    if (-not (Test-Path -LiteralPath $FirmwareDirectory -PathType Container)) { throw "Firmware directory not found: $FirmwareDirectory" }
    $firmwarePayload = Get-DefenderFirmwarePayloadManifest -FirmwareDirectory $FirmwareDirectory `
        -BootPinsPath (Join-Path $root 'src\Defender.Boot\FirmwareTrustPins.Generated.cs') `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\FirmwarePayloadPins.Generated.cs')
} else { $firmwarePayload = $null }
if (-not [string]::IsNullOrWhiteSpace($AvRuntimeDirectory)) {
    $AvRuntimeDirectory = [IO.Path]::GetFullPath($AvRuntimeDirectory)
    if (-not (Test-Path -LiteralPath $AvRuntimeDirectory -PathType Container)) { throw "A/V runtime directory not found: $AvRuntimeDirectory" }
    $avRuntimePayload = Get-DefenderAvRuntimeManifest -RuntimeDirectory $AvRuntimeDirectory -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs')
} else { $avRuntimePayload = $null }
if (-not [string]::IsNullOrWhiteSpace($TlsRuntimeDirectory)) {
    $TlsRuntimeDirectory = [IO.Path]::GetFullPath($TlsRuntimeDirectory)
    if (-not (Test-Path -LiteralPath $TlsRuntimeDirectory -PathType Container)) { throw "TLS runtime directory not found: $TlsRuntimeDirectory" }
}
if (-not [string]::IsNullOrWhiteSpace($UniversalRuntimeDirectory)) {
    $UniversalRuntimeDirectory = [IO.Path]::GetFullPath($UniversalRuntimeDirectory)
    if (-not (Test-Path -LiteralPath $UniversalRuntimeDirectory -PathType Container)) {
        throw "Universal runtime directory not found: $UniversalRuntimeDirectory"
    }
    $universalRuntimePayload = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $UniversalRuntimeDirectory
} else {
    $universalRuntimePayload = $null
}
if (-not [string]::IsNullOrWhiteSpace($DefenderBasicDirectory)) {
    $DefenderBasicDirectory = [IO.Path]::GetFullPath($DefenderBasicDirectory)
    $defenderBasicPayload = Get-DefenderBasicPayloadManifest -PayloadDirectory $DefenderBasicDirectory
    $defenderBasicManifestPath = $defenderBasicPayload.ManifestPath
} else {
    $defenderBasicPayload = $null
    $defenderBasicManifestPath = $null
}

if (-not [string]::IsNullOrWhiteSpace($BrowserBrokerConfigPath)) {
    $BrowserBrokerConfigPath = [IO.Path]::GetFullPath($BrowserBrokerConfigPath)
    if (-not (Test-Path -LiteralPath $BrowserBrokerConfigPath -PathType Leaf)) { throw "Browser broker configuration not found: $BrowserBrokerConfigPath" }
    $brokerConfigText = Get-Content -LiteralPath $BrowserBrokerConfigPath -Raw
    if ($brokerConfigText -notmatch '(?m)^DEFENDER-BROWSER-BROKER-V1\s*$' -or
        $brokerConfigText -notmatch '(?m)^HOST=10\.0\.2\.100\s*$' -or
        $brokerConfigText -notmatch '(?m)^PORT=7331\s*$' -or
        $brokerConfigText -notmatch '(?m)^TOKEN=[0-9a-f]{64}\s*$' -or
        $brokerConfigText -notmatch '(?m)^MAX_FRAME_BYTES=8388608\s*$' -or
        $brokerConfigText -notmatch '(?m)^NAVIGATION_TIMEOUT_TICKS=4500\s*$') {
        throw 'Browser broker configuration is invalid.'
    }
}

try {
    $exclusive = [IO.File]::Open($Disk, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $exclusive.Dispose()
} catch { throw "Installed disk is locked or already mounted: $Disk. $($_.Exception.Message)" }

if (-not ($Force -or $PSCmdlet.ShouldProcess($Disk, 'Transactionally refresh installed EFI loader, Defender kernel, and validated runtime payloads'))) { return }
$mounted = $false
$driveLetter = $null
$universalBackupRoot = $null
$defenderBasicBackupRoot = $null
$avBackupRoot = $null
$firmwareBackupRoot = $null
$firmwareHadSystemDirectory = $false
$firmwareHadEarlyDirectory = $false
try {
    Mount-DiskImage -ImagePath $Disk -Access ReadWrite -NoDriveLetter | Out-Null
    $mounted = $true
    $diskObject = Get-DiskImage -ImagePath $Disk | Get-Disk
    if ($diskObject.IsOffline) { Set-Disk -Number $diskObject.Number -IsOffline $false | Out-Null }
    if ($diskObject.IsReadOnly) { Set-Disk -Number $diskObject.Number -IsReadOnly $false | Out-Null }
    $partition = Get-Partition -DiskNumber $diskObject.Number | Where-Object GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' | Select-Object -First 1
    if (-not $partition) { throw 'Installed VHDX does not contain an EFI system partition.' }
    $used = @(Get-Volume | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
    $driveLetter = [string](@('Z','Y','W','V','U','T','S','R') | Where-Object { $_ -notin $used } | Select-Object -First 1)
    if ([string]::IsNullOrWhiteSpace($driveLetter)) { throw 'No temporary drive letter is available.' }
    if ($driveLetter -notmatch '^[A-Z]$') { throw "Temporary drive-letter resolution returned an invalid value: $driveLetter" }
    Set-Partition -DiskNumber $diskObject.Number -PartitionNumber $partition.PartitionNumber -NewDriveLetter $driveLetter | Out-Null
    $volume = "$driveLetter`:\"
    if (-not (Test-Path -LiteralPath $volume -PathType Container)) {
        throw "Mounted EFI volume is not accessible at $volume"
    }
    $bootDir = Join-Path $volume 'EFI\BOOT'
    $defenderDir = Join-Path $volume 'EFI\DEFENDER'
    $slotA = Join-Path $defenderDir 'SLOT-A'
    $slotB = Join-Path $defenderDir 'SLOT-B'
    $updateDir = Join-Path $defenderDir 'UPDATE'
    $configDir = Join-Path $volume 'CONFIG'
    $earlyFirmwareDir = Join-Path $defenderDir 'FIRMWARE'
    $systemDir = Join-Path $volume 'SYSTEM'
    $systemFirmwareDir = Join-Path $systemDir 'FIRMWARE'
    $systemCodecDir = Join-Path $systemDir 'CODECS'
    $systemRuntimeDir = Join-Path $systemDir 'RUNTIME'
    $systemServiceDir = Join-Path $systemDir 'SVC'
    $defenderBasicProgramDir = Join-Path $volume 'PROGRAMS\DEVELOPMENT\DEFENDERBASIC'
    $defenderBasicSdkDir = Join-Path $systemDir 'SDK\DEFENDERBASIC'
    $certificateDir = Join-Path $configDir 'CERTS'
    $systemBrowserDir = Join-Path $systemDir 'BROWSER'
    $chromiumDir = Join-Path $systemBrowserDir 'CHROMIUM'
    New-Item -ItemType Directory -Force -Path $bootDir, $defenderDir, $slotA, $slotB, $updateDir, $configDir, $earlyFirmwareDir, $systemDir, $systemFirmwareDir, $systemCodecDir, $systemRuntimeDir, $certificateDir, $systemBrowserDir | Out-Null

    # DefenderOS installed-update capacity preflight revision: before-mutation-v1
    if ($null -ne $universalRuntimePayload) {
        [int64]$requiredFreeBytes = Get-DefenderUniversalRuntimeStagingRequirement -Payload $universalRuntimePayload
        $volumeRecords = @(Get-Volume -DriveLetter $driveLetter -ErrorAction Stop)
        if ($volumeRecords.Count -ne 1) {
            throw "Expected exactly one mounted Fusion OS volume for drive $driveLetter; found $($volumeRecords.Count)."
        }
        [int64]$availableFreeBytes = [int64]$volumeRecords[0].SizeRemaining
        if ($availableFreeBytes -lt $requiredFreeBytes) {
            [int64]$deficitBytes = $requiredFreeBytes - $availableFreeBytes
            throw ("The installed Fusion OS VHDX does not have enough temporary free space for a transactional universal-runtime refresh. Required: {0:N0} MiB; available: {1:N0} MiB; deficit: {2:N0} MiB. Run Build-FirstBoot.ps1 -BuildVhdx so Expand-DefenderDisk.ps1 can enlarge the disk before retrying." -f
                ([Math]::Ceiling($requiredFreeBytes / 1MB)),
                ([Math]::Floor($availableFreeBytes / 1MB)),
                ([Math]::Ceiling($deficitBytes / 1MB)))
        }
        Write-Host ("Validated transactional VHDX headroom: {0:N0} MiB available; {1:N0} MiB required." -f
            ([Math]::Floor($availableFreeBytes / 1MB)),
            ([Math]::Ceiling($requiredFreeBytes / 1MB))) -ForegroundColor Green
    }

    # Migrate only the untouched legacy 0.0.0.0 DHCP template. User-authored
    # network settings are preserved. This is required because normal connected
    # builds refresh an existing VHDX instead of recreating it, and older images
    # otherwise retain the broken VirtIO/DHCP-only profile indefinitely.
    $networkTarget = Join-Path $configDir 'NETWORK.CFG'
    $networkStage = Join-Path $updateDir 'NETWORK.NEW'
    $networkBackup = Join-Path $updateDir 'NETWORK.BAK'
    $networkHadTarget = Test-Path -LiteralPath $networkTarget -PathType Leaf
    $networkUpdateRequired = -not $networkHadTarget
    if ($networkHadTarget) {
        $existingNetwork = Get-Content -LiteralPath $networkTarget -Raw
        $legacyDefaultNetwork =
            $existingNetwork -match '(?im)^MODE=DHCP\s*$' -and
            $existingNetwork -match '(?im)^ADDRESS=0\.0\.0\.0\s*$' -and
            $existingNetwork -match '(?im)^NETMASK=0\.0\.0\.0\s*$' -and
            $existingNetwork -match '(?im)^GATEWAY=0\.0\.0\.0\s*$' -and
            $existingNetwork -match '(?im)^DNS=0\.0\.0\.0\s*$' -and
            $existingNetwork -notmatch '(?im)^PROFILE='
        $networkUpdateRequired = $legacyDefaultNetwork
    }
    if ($networkUpdateRequired) {
        Remove-DefenderInstalledPath -LiteralPath @($networkStage, $networkBackup) -Context 'network staging cleanup'
        if ($networkHadTarget) { Copy-Item -LiteralPath $networkTarget -Destination $networkBackup -Force }
        @(
            'DEFENDER-NETWORK-V2'
            'PROFILE=QEMU-USERNET-V1'
            'MODE=STATIC'
            'ADDRESS=10.0.2.15'
            'NETMASK=255.255.255.0'
            'GATEWAY=10.0.2.2'
            'DNS=10.0.2.3'
            'FALLBACK_ADDRESS=10.0.2.15'
            'FALLBACK_NETMASK=255.255.255.0'
            'FALLBACK_GATEWAY=10.0.2.2'
            'FALLBACK_DNS=10.0.2.3'
            'HOSTNAME=FUSION OS'
            ''
        ) -join "`r`n" | Set-Content -LiteralPath $networkStage -Encoding ASCII
    }

    $tlsUpdateRecords = @()
    if (-not [string]::IsNullOrWhiteSpace($TlsRuntimeDirectory)) {
        $tlsLayout = @(
            @{ Source = 'tls_fetchd.elf'; Target = (Join-Path $systemCodecDir 'TLSFETCH.ELF'); Stage = (Join-Path $updateDir 'TLSFETCH.NEW'); Backup = (Join-Path $updateDir 'TLSFETCH.BAK') },
            @{ Source = 'tls-runtime.json'; Target = (Join-Path $systemCodecDir 'TLS.JSN'); Stage = (Join-Path $updateDir 'TLSJSON.NEW'); Backup = (Join-Path $updateDir 'TLSJSON.BAK') },
            @{ Source = 'roots.pem'; Target = (Join-Path $certificateDir 'ROOTS.PEM'); Stage = (Join-Path $updateDir 'ROOTS.NEW'); Backup = (Join-Path $updateDir 'ROOTS.BAK') },
            @{ Source = 'roots.manifest.json'; Target = (Join-Path $certificateDir 'ROOTS.JSN'); Stage = (Join-Path $updateDir 'ROOTSJSN.NEW'); Backup = (Join-Path $updateDir 'ROOTSJSN.BAK') }
        )
        foreach ($record in $tlsLayout) {
            $source = Join-Path $TlsRuntimeDirectory $record.Source
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Required TLS runtime file is missing: $source" }
            Remove-DefenderInstalledPath -LiteralPath @($record.Stage, $record.Backup) -Context 'TLS staging cleanup'
            Copy-Item -LiteralPath $source -Destination $record.Stage -Force
            $hadTarget = Test-Path -LiteralPath $record.Target -PathType Leaf
            if ($hadTarget) { Copy-Item -LiteralPath $record.Target -Destination $record.Backup -Force }
            $tlsUpdateRecords += [pscustomobject]@{
                Source = $source
                Target = $record.Target
                Stage = $record.Stage
                Backup = $record.Backup
                HadTarget = $hadTarget
            }
        }

        $null = Assert-DefenderTlsPayloadIntegrity `
            -RuntimeDirectory $TlsRuntimeDirectory `
            -StagedProviderPath (Join-Path $updateDir 'TLSFETCH.NEW') `
            -StagedRootsPath (Join-Path $updateDir 'ROOTS.NEW') `
            -StagedManifestPath (Join-Path $updateDir 'TLSJSON.NEW')
    }

    $brokerUpdateRequired = -not [string]::IsNullOrWhiteSpace($BrowserBrokerConfigPath)
    $brokerTarget = Join-Path $systemBrowserDir 'BROKER.CFG'
    $brokerStage = Join-Path $updateDir 'BROKER.NEW'
    $brokerBackup = Join-Path $updateDir 'BROKER.BAK'
    $brokerHadTarget = Test-Path -LiteralPath $brokerTarget -PathType Leaf
    if ($brokerUpdateRequired) {
        Remove-DefenderInstalledPath -LiteralPath @($brokerStage, $brokerBackup) -Context 'browser broker staging cleanup'
        Copy-Item -LiteralPath $BrowserBrokerConfigPath -Destination $brokerStage -Force
        if ($brokerHadTarget) { Copy-Item -LiteralPath $brokerTarget -Destination $brokerBackup -Force }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $brokerStage).Hash -ne
            (Get-FileHash -Algorithm SHA256 -LiteralPath $BrowserBrokerConfigPath).Hash) {
            throw 'Browser broker configuration staging hash validation failed.'
        }
    }

    $stagedEfi = Join-Path $updateDir 'BOOTX64.NEW'
    $stagedKernel = Join-Path $updateDir 'KERNEL.NEW'
    $stagedSplash = Join-Path $updateDir 'SPLASH.NEW'
    Copy-Item -LiteralPath $EfiPath -Destination $stagedEfi -Force
    Copy-Item -LiteralPath $KernelPath -Destination $stagedKernel -Force
    Copy-Item -LiteralPath $SplashImagePath -Destination $stagedSplash -Force
    $expectedEfi = (Get-FileHash -Algorithm SHA256 -LiteralPath $EfiPath).Hash
    $expectedKernel = (Get-FileHash -Algorithm SHA256 -LiteralPath $KernelPath).Hash
    $expectedSplash = (Get-FileHash -Algorithm SHA256 -LiteralPath $SplashImagePath).Hash
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $stagedEfi).Hash -ne $expectedEfi -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedKernel).Hash -ne $expectedKernel -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedSplash).Hash -ne $expectedSplash) {
        throw 'Installed update staging hash validation failed.'
    }

    $activeEfi = Join-Path $bootDir 'BOOTX64.EFI'
    $activeKernel = Join-Path $defenderDir 'DefenderKernel.dki'
    $activeSplash = Join-Path $defenderDir 'FusionSplash.dfs'
    $backupEfi = Join-Path $bootDir 'BOOTX64.BAK'
    $backupKernel = Join-Path $slotB 'DefenderKernel.dki'
    $backupSplash = Join-Path $updateDir 'SPLASH.BAK'
    $hadActiveEfi = Test-Path -LiteralPath $activeEfi -PathType Leaf
    $hadActiveKernel = Test-Path -LiteralPath $activeKernel -PathType Leaf
    $hadActiveSplash = Test-Path -LiteralPath $activeSplash -PathType Leaf
    if ($hadActiveEfi) { Copy-Item -LiteralPath $activeEfi -Destination $backupEfi -Force }
    if ($hadActiveKernel) { Copy-Item -LiteralPath $activeKernel -Destination $backupKernel -Force }
    if ($hadActiveSplash) { Copy-Item -LiteralPath $activeSplash -Destination $backupSplash -Force }

    $activationStarted = $false
    try {
        $activationStarted = $true
        Move-Item -LiteralPath $stagedEfi -Destination $activeEfi -Force
        Move-Item -LiteralPath $stagedKernel -Destination $activeKernel -Force
        Move-Item -LiteralPath $stagedSplash -Destination $activeSplash -Force
        Copy-Item -LiteralPath $KernelPath -Destination (Join-Path $slotA 'DefenderKernel.dki') -Force
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $activeEfi).Hash -ne $expectedEfi -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $activeKernel).Hash -ne $expectedKernel -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $activeSplash).Hash -ne $expectedSplash) {
            throw 'Installed update activation hash validation failed.'
        }

        foreach ($record in $tlsUpdateRecords) {
            Move-Item -LiteralPath $record.Stage -Destination $record.Target -Force
            $expected = (Get-FileHash -Algorithm SHA256 -LiteralPath $record.Source).Hash
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $record.Target).Hash
            if ($actual -ne $expected) { throw "TLS runtime activation hash validation failed: $($record.Target)" }
        }

        if ($networkUpdateRequired) {
            Move-Item -LiteralPath $networkStage -Destination $networkTarget -Force
            $activeNetwork = Get-Content -LiteralPath $networkTarget -Raw
            if ($activeNetwork -notmatch '(?im)^PROFILE=QEMU-USERNET-V1\s*$' -or
                $activeNetwork -notmatch '(?im)^ADDRESS=10\.0\.2\.15\s*$') {
                throw 'Installed network profile activation validation failed.'
            }
        }

        if ($brokerUpdateRequired) {
            Move-Item -LiteralPath $brokerStage -Destination $brokerTarget -Force
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $brokerTarget).Hash -ne
                (Get-FileHash -Algorithm SHA256 -LiteralPath $BrowserBrokerConfigPath).Hash) {
                throw 'Installed browser broker configuration activation hash validation failed.'
            }
            $activeBroker = Get-Content -LiteralPath $brokerTarget -Raw
            if ($activeBroker -notmatch '(?m)^DEFENDER-BROWSER-BROKER-V1\s*$') {
                throw 'Installed browser broker configuration activation validation failed.'
            }
        }

        $universalHadServiceDirectory = Test-Path -LiteralPath $systemServiceDir -PathType Container
        $universalHadRuntimeDirectory = Test-Path -LiteralPath $systemRuntimeDir -PathType Container
        if ($null -ne $universalRuntimePayload) {
            # DefenderOS universal-runtime update revision: same-volume-rename-backup-v1
            # Do not recursively copy the installed compatibility root through the
            # Windows PowerShell provider. Large Linux directory trees can expose
            # provider-specific path conversion failures while traversing otherwise
            # valid FAT32 names (for example beneath usr\share\fonts). A rename on
            # the mounted volume is atomic at the directory-entry level, preserves the
            # original tree byte-for-byte for rollback, and avoids enumerating it.
            $universalBackupRoot = Join-Path $updateDir ("UNIV-{0}" -f [Guid]::NewGuid().ToString('N').Substring(0, 12).ToUpperInvariant())
            New-Item -ItemType Directory -Force -Path $universalBackupRoot | Out-Null
            if ($universalHadServiceDirectory) {
                Move-Item -LiteralPath $systemServiceDir -Destination (Join-Path $universalBackupRoot 'SVC') -Force
            }
            if ($universalHadRuntimeDirectory) {
                Move-Item -LiteralPath $systemRuntimeDir -Destination (Join-Path $universalBackupRoot 'RUNTIME') -Force
            }

            $activatedPayload = Copy-DefenderUniversalRuntimePayload `
                -RuntimeDirectory $UniversalRuntimeDirectory `
                -DestinationRoot $volume
            if ($activatedPayload.ManifestSha256 -ne $universalRuntimePayload.ManifestSha256) {
                throw 'Universal runtime activation manifest identity changed during update.'
            }

            # Preserve only mutable engine state. The complete previous runtime remains
            # in the same-volume backup until every update step succeeds, so rollback
            # can restore it without data loss. Only these bounded mutable trees are
            # copied into the newly validated immutable runtime.
            foreach ($mutableRelative in @('LINUX\var\lib', 'LINUX\var\spool', 'LINUX\var\log')) {
                $mutableBackup = Join-Path (Join-Path $universalBackupRoot 'RUNTIME') $mutableRelative
                $mutableTarget = Join-Path $systemRuntimeDir $mutableRelative
                if (Test-Path -LiteralPath $mutableBackup -PathType Container) {
                    Remove-DefenderInstalledPath `
                        -LiteralPath @($mutableTarget) `
                        -Recurse `
                        -Context ("mutable universal runtime replacement: {0}" -f $mutableRelative)
                    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $mutableTarget) | Out-Null
                    Copy-Item -LiteralPath ([string]$mutableBackup) -Destination ([string]$mutableTarget) -Recurse -Force
                }
            }
        }

        if ($null -ne $defenderBasicPayload) {
            $defenderBasicBackupRoot = Join-Path $env:TEMP ("DefenderOS-BasicBackup-{0}" -f [Guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $defenderBasicBackupRoot | Out-Null
            if (Test-Path -LiteralPath $defenderBasicProgramDir -PathType Container) {
                Copy-Item -LiteralPath $defenderBasicProgramDir -Destination (Join-Path $defenderBasicBackupRoot 'PROGRAM') -Recurse -Force
            }
            if (Test-Path -LiteralPath $defenderBasicSdkDir -PathType Container) {
                Copy-Item -LiteralPath $defenderBasicSdkDir -Destination (Join-Path $defenderBasicBackupRoot 'SDK') -Recurse -Force
            }
            Remove-DefenderInstalledPath -LiteralPath @($defenderBasicProgramDir, $defenderBasicSdkDir) -Recurse -Context 'Fusion Basic activation cleanup'
            $activatedBasic = Copy-DefenderBasicPayload -PayloadDirectory $DefenderBasicDirectory -DestinationRoot $volume
            if ($activatedBasic.ManifestSha256 -ne $defenderBasicPayload.ManifestSha256) {
                throw 'Fusion Basic payload identity changed during installed-system activation.'
            }
        }

        if ($null -ne $avRuntimePayload) {
            $avBackupRoot = Join-Path $env:TEMP ("DefenderOS-AvBackup-{0}" -f [Guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $avBackupRoot | Out-Null
            $avLayout = [ordered]@{
                'av_codecd.elf' = 'AVCODEC.ELF'
                'av_codecd.elf.sha256' = 'AVCODEC.SHA'
                'av-runtime.json' = 'AVCODEC.JSN'
                'FFMPEG-LICENSE.txt' = 'AVCODEC.LIC'
                'THIRD-PARTY-NOTICES.txt' = 'AVCODEC.NOT'
            }
            foreach ($entry in $avLayout.GetEnumerator()) {
                $target = Join-Path $systemCodecDir $entry.Value
                if (Test-Path -LiteralPath $target -PathType Leaf) {
                    Copy-Item -LiteralPath $target -Destination (Join-Path $avBackupRoot $entry.Value) -Force
                }
                Copy-Item -LiteralPath (Join-Path $AvRuntimeDirectory $entry.Key) -Destination $target -Force
            }
            $installedAvHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $systemCodecDir 'AVCODEC.ELF')).Hash.ToLowerInvariant()
            $installedAvSidecar = (Get-Content -LiteralPath (Join-Path $systemCodecDir 'AVCODEC.SHA') -Raw).Trim().ToLowerInvariant()
            if ($installedAvHash -ne $avRuntimePayload.ProviderSha256 -or $installedAvSidecar -ne $avRuntimePayload.ProviderSha256) {
                throw 'A/V runtime identity changed during installed-system activation.'
            }
        }

        if ($null -ne $firmwarePayload) {
            $firmwareBackupRoot = Join-Path $env:TEMP ("DefenderOS-FirmwareBackup-{0}" -f [Guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $firmwareBackupRoot | Out-Null
            $firmwareHadSystemDirectory = Test-Path -LiteralPath $systemFirmwareDir -PathType Container
            $firmwareHadEarlyDirectory = Test-Path -LiteralPath $earlyFirmwareDir -PathType Container
            if ($firmwareHadSystemDirectory) {
                Copy-Item -LiteralPath $systemFirmwareDir -Destination (Join-Path $firmwareBackupRoot 'SYSTEM') -Recurse -Force
            }
            if ($firmwareHadEarlyDirectory) {
                Copy-Item -LiteralPath $earlyFirmwareDir -Destination (Join-Path $firmwareBackupRoot 'EARLY') -Recurse -Force
            }
            Remove-DefenderInstalledPath -LiteralPath @($systemFirmwareDir, $earlyFirmwareDir) -Recurse -Context 'firmware activation cleanup'
            New-Item -ItemType Directory -Force -Path $systemFirmwareDir,$earlyFirmwareDir | Out-Null
            foreach ($record in @($firmwarePayload.RuntimeFiles)) {
                $destination = Join-Path $systemFirmwareDir $record.RelativePath
                Copy-Item -LiteralPath $record.SourcePath -Destination $destination -Force
                Copy-Item -LiteralPath $record.SidecarPath -Destination "$destination.SHA" -Force
                if ((Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash.ToLowerInvariant() -ne $record.Sha256) {
                    throw "Firmware identity changed during installed-system activation: $($record.RelativePath)"
                }
            }
            foreach ($record in @($firmwarePayload.EarlyFiles)) {
                $destination = Join-Path $volume ($record.Destination.Replace('/', [IO.Path]::DirectorySeparatorChar))
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
                Copy-Item -LiteralPath $record.SourcePath -Destination $destination -Force
                if ((Get-FileHash -Algorithm SHA256 -LiteralPath $destination).Hash.ToLowerInvariant() -ne $record.Sha256) {
                    throw "Early firmware identity changed during installed-system activation: $($record.Destination)"
                }
            }
            Copy-Item -LiteralPath $firmwarePayload.ManifestPath -Destination (Join-Path $systemFirmwareDir 'FIRMWARE-CATALOG.json') -Force
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $systemFirmwareDir 'FIRMWARE-CATALOG.json')).Hash.ToLowerInvariant() -ne $firmwarePayload.ManifestSha256) {
                throw 'Firmware catalog identity changed during installed-system activation.'
            }
        }

        $manifest = @(
            'DEFENDER-INSTALLED-UPDATE-V1',
            "UTC=$([DateTime]::UtcNow.ToString('o'))",
            "EFI-SHA256=$expectedEfi",
            "KERNEL-SHA256=$expectedKernel",
            "SPLASH-SHA256=$expectedSplash",
            "TLS-RUNTIME=$([int]($tlsUpdateRecords.Count -gt 0))",
            "NETWORK-PROFILE=$([int]$networkUpdateRequired)",
            "BROWSER-BROKER=$([int]$brokerUpdateRequired)",
            "UNIVERSAL-RUNTIME=$([int]($null -ne $universalRuntimePayload))",
            "DEFENDER-BASIC=$([int]($null -ne $defenderBasicPayload))",
            "AV-RUNTIME=$([int]($null -ne $avRuntimePayload))",
            "AV-RUNTIME-SHA256=$(if ($null -ne $avRuntimePayload) { $avRuntimePayload.ProviderSha256 } else { 'UNCHANGED' })",
            "FIRMWARE-PROFILE=$(if ($null -ne $firmwarePayload) { $firmwarePayload.Profile } else { 'UNCHANGED' })",
            "FIRMWARE-MANIFEST=$(if ($null -ne $firmwarePayload) { $firmwarePayload.ManifestSha256 } else { 'UNCHANGED' })",
            "UNIVERSAL-RUNTIME-MANIFEST=$(if ($null -ne $universalRuntimePayload) { $universalRuntimePayload.ManifestSha256 } else { 'UNCHANGED' })",
            'ACTIVE-SLOT=A',
            'ROLLBACK-SLOT=B',
            'ACTIVATION=VERIFIED'
        ) -join "`r`n"
        $manifestStage = Join-Path $updateDir 'UPDATE.NEW'
        $manifest | Set-Content -LiteralPath $manifestStage -Encoding ASCII
        Move-Item -LiteralPath $manifestStage -Destination (Join-Path $configDir 'UPDATE.CFG') -Force



        # The production browser uses the authenticated Windows host broker.
        # SYSTEM\RUNTIME\LINUX is the current dependency-closed universal
        # compatibility root and must remain installed. Remove only the retired
        # in-guest browser artifacts enumerated by the shared cutover contract.
        $removedLegacyBrowserPayloads = @(
            Remove-DefenderLegacyBrowserPayload -ImageRoot $volume
        )
        if ($removedLegacyBrowserPayloads.Length -gt 0) {
            Write-Host ("Removed legacy in-guest browser payloads: {0}" -f ($removedLegacyBrowserPayloads -join ', ')) -ForegroundColor Green
        }
    }
    catch {
        $originalError = $_

        if ($null -ne $universalRuntimePayload) {
            Invoke-DefenderInstalledRollbackStep -Name 'universal runtime' -Action {
                Remove-DefenderInstalledPath `
                    -LiteralPath @($systemServiceDir, $systemRuntimeDir) `
                    -Recurse `
                    -BestEffort `
                    -Context 'universal runtime rollback'
                if ($universalBackupRoot -and (Test-Path -LiteralPath (Join-Path $universalBackupRoot 'SVC') -PathType Container)) {
                    Move-Item -LiteralPath (Join-Path $universalBackupRoot 'SVC') -Destination $systemServiceDir -Force
                }
                if ($universalBackupRoot -and (Test-Path -LiteralPath (Join-Path $universalBackupRoot 'RUNTIME') -PathType Container)) {
                    Move-Item -LiteralPath (Join-Path $universalBackupRoot 'RUNTIME') -Destination $systemRuntimeDir -Force
                }
            }
        }

        if ($null -ne $defenderBasicPayload) {
            Invoke-DefenderInstalledRollbackStep -Name 'Fusion Basic' -Action {
                Remove-DefenderInstalledPath `
                    -LiteralPath @($defenderBasicProgramDir, $defenderBasicSdkDir) `
                    -Recurse `
                    -BestEffort `
                    -Context 'Fusion Basic rollback'
                if ($defenderBasicBackupRoot -and (Test-Path -LiteralPath (Join-Path $defenderBasicBackupRoot 'PROGRAM') -PathType Container)) {
                    Copy-Item -LiteralPath (Join-Path $defenderBasicBackupRoot 'PROGRAM') -Destination $defenderBasicProgramDir -Recurse -Force
                }
                if ($defenderBasicBackupRoot -and (Test-Path -LiteralPath (Join-Path $defenderBasicBackupRoot 'SDK') -PathType Container)) {
                    Copy-Item -LiteralPath (Join-Path $defenderBasicBackupRoot 'SDK') -Destination $defenderBasicSdkDir -Recurse -Force
                }
            }
        }

        if ($null -ne $avRuntimePayload) {
            Invoke-DefenderInstalledRollbackStep -Name 'A/V runtime' -Action {
                foreach ($name in @('AVCODEC.ELF','AVCODEC.SHA','AVCODEC.JSN','AVCODEC.LIC','AVCODEC.NOT')) {
                    $target = Join-Path $systemCodecDir $name
                    $backup = if ($avBackupRoot) { Join-Path $avBackupRoot $name } else { '' }
                    if ($backup -and (Test-Path -LiteralPath $backup -PathType Leaf)) {
                        Copy-Item -LiteralPath $backup -Destination $target -Force
                    }
                    else {
                        Remove-DefenderInstalledPath `
                            -LiteralPath @($target) `
                            -BestEffort `
                            -Context 'A/V runtime rollback'
                    }
                }
            }
        }

        if ($null -ne $firmwarePayload) {
            Invoke-DefenderInstalledRollbackStep -Name 'firmware' -Action {
                Remove-DefenderInstalledPath `
                    -LiteralPath @($systemFirmwareDir, $earlyFirmwareDir) `
                    -Recurse `
                    -BestEffort `
                    -Context 'firmware rollback'
                if ($firmwareHadSystemDirectory -and $firmwareBackupRoot -and (Test-Path -LiteralPath (Join-Path $firmwareBackupRoot 'SYSTEM') -PathType Container)) {
                    Copy-Item -LiteralPath (Join-Path $firmwareBackupRoot 'SYSTEM') -Destination $systemFirmwareDir -Recurse -Force
                }
                if ($firmwareHadEarlyDirectory -and $firmwareBackupRoot -and (Test-Path -LiteralPath (Join-Path $firmwareBackupRoot 'EARLY') -PathType Container)) {
                    Copy-Item -LiteralPath (Join-Path $firmwareBackupRoot 'EARLY') -Destination $earlyFirmwareDir -Recurse -Force
                }
            }
        }

        if ($brokerUpdateRequired) {
            Invoke-DefenderInstalledRollbackStep -Name 'browser broker configuration' -Action {
                if ($brokerHadTarget -and (Test-Path -LiteralPath $brokerBackup -PathType Leaf)) {
                    Copy-Item -LiteralPath $brokerBackup -Destination $brokerTarget -Force
                }
                elseif (-not $brokerHadTarget) {
                    Remove-DefenderInstalledPath -LiteralPath @($brokerTarget) -BestEffort -Context 'browser broker rollback'
                }
            }
        }

        if ($networkUpdateRequired) {
            Invoke-DefenderInstalledRollbackStep -Name 'network configuration' -Action {
                if ($networkHadTarget -and (Test-Path -LiteralPath $networkBackup -PathType Leaf)) {
                    Copy-Item -LiteralPath $networkBackup -Destination $networkTarget -Force
                }
                elseif (-not $networkHadTarget) {
                    Remove-DefenderInstalledPath -LiteralPath @($networkTarget) -BestEffort -Context 'network rollback'
                }
            }
        }

        Invoke-DefenderInstalledRollbackStep -Name 'TLS payload' -Action {
            foreach ($record in $tlsUpdateRecords) {
                if ($record.HadTarget -and (Test-Path -LiteralPath $record.Backup -PathType Leaf)) {
                    Copy-Item -LiteralPath $record.Backup -Destination $record.Target -Force
                }
                elseif (-not $record.HadTarget) {
                    Remove-DefenderInstalledPath -LiteralPath @($record.Target) -BestEffort -Context 'TLS rollback'
                }
            }
        }

        if ($activationStarted) {
            Invoke-DefenderInstalledRollbackStep -Name 'boot activation' -Action {
                if ($hadActiveEfi -and (Test-Path -LiteralPath $backupEfi -PathType Leaf)) {
                    Copy-Item -LiteralPath $backupEfi -Destination $activeEfi -Force
                }
                elseif (-not $hadActiveEfi) {
                    Remove-DefenderInstalledPath -LiteralPath @($activeEfi) -BestEffort -Context 'EFI rollback'
                }
                if ($hadActiveKernel -and (Test-Path -LiteralPath $backupKernel -PathType Leaf)) {
                    Copy-Item -LiteralPath $backupKernel -Destination $activeKernel -Force
                }
                elseif (-not $hadActiveKernel) {
                    Remove-DefenderInstalledPath -LiteralPath @($activeKernel) -BestEffort -Context 'kernel rollback'
                }
                if ($hadActiveSplash -and (Test-Path -LiteralPath $backupSplash -PathType Leaf)) {
                    Copy-Item -LiteralPath $backupSplash -Destination $activeSplash -Force
                }
                elseif (-not $hadActiveSplash) {
                    Remove-DefenderInstalledPath -LiteralPath @($activeSplash) -BestEffort -Context 'splash rollback'
                }
            }
        }

        $PSCmdlet.ThrowTerminatingError($originalError)
    }
    if ($networkUpdateRequired) { Write-Host 'Legacy DHCP-only network profile migrated to deterministic QEMU user networking.' }
    Write-Host "Installed Fusion OS system refreshed transactionally: $Disk"
} finally {
    if ($universalBackupRoot) {
        Remove-DefenderInstalledPath -LiteralPath @($universalBackupRoot) -Recurse -BestEffort -Context 'universal backup cleanup'
    }
    if ($defenderBasicBackupRoot) {
        Remove-DefenderInstalledPath -LiteralPath @($defenderBasicBackupRoot) -Recurse -BestEffort -Context 'Fusion Basic backup cleanup'
    }
    if ($avBackupRoot) {
        Remove-DefenderInstalledPath -LiteralPath @($avBackupRoot) -Recurse -BestEffort -Context 'A/V backup cleanup'
    }
    if ($firmwareBackupRoot) {
        Remove-DefenderInstalledPath -LiteralPath @($firmwareBackupRoot) -Recurse -BestEffort -Context 'firmware backup cleanup'
    }
    if ($mounted) {
        try {
            if ($driveLetter) {
                $diskObject = Get-DiskImage -ImagePath $Disk | Get-Disk
                $partition = Get-Partition -DiskNumber $diskObject.Number | Where-Object DriveLetter -eq $driveLetter | Select-Object -First 1
                if ($partition) { Remove-PartitionAccessPath -DiskNumber $diskObject.Number -PartitionNumber $partition.PartitionNumber -AccessPath "$driveLetter`:\" -ErrorAction SilentlyContinue }
            }
        } finally { Dismount-DiskImage -ImagePath $Disk -ErrorAction SilentlyContinue }
    }
}
