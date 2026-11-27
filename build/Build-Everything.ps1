[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')]
    [string]$Configuration = 'Release',

    # Optional expert overrides. When omitted, Android and Darling are
    # acquired, SHA-256 locked, and materialized inside the dedicated WSL 2
    # build distribution.
    [string]$AndroidRuntimeRoot = '',
    [string]$DarwinRuntimeRoot = '',
    [string]$WindowsRuntimeRoot = '',

    [Alias('AndroidRuntimeImage')]
    [string]$AndroidRuntimeReference = 'redroid/redroid:16.0.0_64only-latest',
    [string]$DarlingRelease = 'v0.1.20260608',
    [string]$DarlingAssetName = 'debs_20260608.zip',
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$DarlingArchiveSha256 = '',

    [string]$ChromeHeadlessShellArchive = '',
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')]
    [string]$ChromeHeadlessShellSha256 = '',
    [string]$ChromeHeadlessShellVersion = '151.0.7922.47',

    # Reproducible optional media provider. The complete build enables it by
    # default from CONFIG\av-runtime.lock.json; use -SkipAvRuntimeBuild only
    # when intentionally retaining a previously validated provider.
    [string]$AvRuntimeSourceLock = '',
    [string]$FFmpegSourceArchive = '',
    [switch]$SkipAvRuntimeBuild,
    [switch]$ForceAvRuntimeRebuild,

    # Firmware is profile-driven. The built-in qemu profile deliberately
    # stages an attested no-external-firmware catalog rather than a warning.
    [string]$FirmwareProfile = 'qemu',
    [string]$FirmwareProfilePath = '',
    [string]$FirmwareSourceDirectory = '',
    [string]$FirmwareSignerCertificate = '',
    [string]$FirmwareSignerKey = '',
    [switch]$ForceFirmwareRebuild,

    [string]$WslDistribution = 'DefenderOS-Build',
    [ValidateRange(1,64)]
    [int]$Jobs = 4,

    # Resume intentionally reuses validated runtime outputs from a previous
    # complete build. It never deletes the persistent VHDX or dependency cache.
    [switch]$Resume,
    [switch]$ForceBasicRebuild,
    [switch]$Clean,
    [switch]$RecreateVhdx,
    [switch]$SkipWslBootstrap,
    [switch]$ForceWslRebuild,
    [switch]$SkipUniversalRuntimeBuild,
    [switch]$SkipToolchainInstall,
    [switch]$BuildCertifiedProviderPackages,
    [switch]$RequireCertifiedProviderPackages,
    [switch]$Offline,
    [switch]$ForceDependencyDownload,
    [switch]$DownloadDependenciesOnly,
    [switch]$RequireRuntimeCertification,
    [string]$CertificationResultsPath = '',
    [switch]$NoRunQemu
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSScriptRoot
# Reject duplicate file-scope C# types before any restore, download, or compilation.
& (Join-Path $PSScriptRoot 'Test-FusionCSharpTypes.ps1')
$artifacts = Join-Path $root 'artifacts'
$reports = Join-Path $artifacts 'reports'
$logs = Join-Path $artifacts 'logs'
$runtimeImage = Join-Path $artifacts 'universal-runtime\image'
$defenderBasicImage = Join-Path $artifacts 'defender-basic\image'
$vhdx = Join-Path $artifacts 'DefenderOS-FirstBoot.vhdx'
$dependencyCache = Join-Path $root '.cache\dependencies'
$dependencyLockPath = Join-Path $dependencyCache 'dependency-lock.json'
$dependencyReportPath = Join-Path $reports 'compatibility-dependency-lock.json'
$toolchainReportPath = Join-Path $reports 'wsl-toolchain-lock.json'
$wslRuntimeReportPath = Join-Path $reports 'wsl-runtime-build.json'
$runtimeTransferReportPath = Join-Path $reports 'universal-runtime-transfer.json'
$runtimeAnalysis = Join-Path $artifacts 'runtime-analysis'
$timestamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$logPath = Join-Path $logs ("build-everything-{0}.log" -f $timestamp)
$summaryPath = Join-Path $reports 'build-everything.json'
$transcriptStarted = $false
$startedUtc = [DateTime]::UtcNow
$dependencyLock = $null
$wslInfo = $null

. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')
. (Join-Path $PSScriptRoot 'BuildCacheFingerprint.ps1')

$transportInfo = if (Get-Command 'Get-DefenderWslTransportInfo' -ErrorAction SilentlyContinue) {
    Get-DefenderWslTransportInfo
}
else {
    $null
}
if ($null -eq $transportInfo -or $transportInfo.Version -lt 7 -or $transportInfo.Mode -ne 'staged-script-utf8-lf-v7-self-healing-distro') {
    throw @'
The installed build\WSLBuildCommon.ps1 is obsolete or incomplete.
Required transport: staged-script-utf8-lf-v7-self-healing-distro

Apply the DefenderOS 0.61 WSL process-result transport hotfix over C:\DefenderOS, then run:
  .\build\Test-WSLScriptTransport.ps1

The build has stopped before invoking WSL so Bash source cannot be corrupted by
Windows PowerShell 5.1 native-command quoting.
'@
}

function Assert-WindowsBuildHost {
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
        throw 'Build-Everything.ps1 must run on 64-bit Windows.'
    }
    if (-not (Test-DefenderAdministrator)) {
        throw 'The complete build must run from an elevated PowerShell session. Use Run as administrator.'
    }
}

function Resolve-RequiredDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Description
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Description was not supplied."
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "$Description was not found: $full"
    }
    return $full
}

function Assert-RequiredFiles {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string[]]$RelativePaths,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $missing = @()
    foreach ($relative in $RelativePaths) {
        $candidate = Join-Path $Root $relative
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            $missing += $candidate
        }
    }
    if ($missing.Count -gt 0) {
        throw ("{0} is incomplete. Missing required files:`n  {1}" -f $Description, ($missing -join "`n  "))
    }
}

function Get-Sha256OrEmpty {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Copy-DependencyLockToReports {
    if (-not (Test-Path -LiteralPath $dependencyLockPath -PathType Leaf)) {
        throw "Compatibility dependency lock was not produced: $dependencyLockPath"
    }
    New-Item -ItemType Directory -Force -Path $reports | Out-Null
    Copy-Item -LiteralPath $dependencyLockPath -Destination $dependencyReportPath -Force
}

function Copy-WslFileToWindows {
    param(
        [Parameter(Mandatory = $true)][string]$Distribution,
        [Parameter(Mandatory = $true)][string]$WslSource,
        [Parameter(Mandatory = $true)][string]$WindowsDestination,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $destinationParent = Split-Path -Parent $WindowsDestination
    New-Item -ItemType Directory -Force -Path $destinationParent | Out-Null
    $destinationWsl = ConvertTo-DefenderWslPath -Distribution $Distribution -WindowsPath $WindowsDestination
    $command = "install -D -m 0644 -- {0} {1}" -f `
        (ConvertTo-DefenderBashLiteral -Value $WslSource), `
        (ConvertTo-DefenderBashLiteral -Value $destinationWsl)
    Invoke-DefenderWslCapture -Distribution $Distribution -Command $command -Description $Description | Out-Null
    if (-not (Test-Path -LiteralPath $WindowsDestination -PathType Leaf)) {
        throw "$Description did not produce: $WindowsDestination"
    }
}

function Write-DependencyOnlySummary {
    param(
        [Parameter(Mandatory = $true)][object]$Lock,
        [Parameter(Mandatory = $true)][object]$DistributionInfo
    )
    $summary = [ordered]@{
        schema = 'defenderos-build-everything-v4'
        mode = 'download-dependencies-only'
        started_utc = $startedUtc.ToString('o')
        completed_utc = [DateTime]::UtcNow.ToString('o')
        source_root = [IO.Path]::GetFullPath($root)
        build_environment = [ordered]@{
            kind = 'wsl2'
            distribution_name = $DistributionInfo.Name
            distribution = $DistributionInfo.OsId
            version = $DistributionInfo.OsVersion
            architecture = $DistributionInfo.Architecture
            script_transport = 'staged-script-utf8-lf-v7-self-healing-distro'
            container_engine = $false
        }
        compatibility_dependencies = [ordered]@{
            lock = [IO.Path]::GetFullPath($dependencyReportPath)
            toolchain_lock = [IO.Path]::GetFullPath($toolchainReportPath)
            android = [string]$Lock.android.resolved_reference
            android_root = [string]$Lock.android.runtime_root
            darling_release = [string]$Lock.darling.release
            darling_sha256 = [string]$Lock.darling.sha256
            darling_root = [string]$Lock.darling.runtime_root
        }
        build_log = [IO.Path]::GetFullPath($logPath)
    }
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
}

try {
    Assert-WindowsBuildHost

    if ($DownloadDependenciesOnly -and $SkipUniversalRuntimeBuild) {
        throw '-DownloadDependenciesOnly cannot be combined with -SkipUniversalRuntimeBuild.'
    }
    if ($Offline -and $ForceDependencyDownload) {
        throw '-Offline cannot be combined with -ForceDependencyDownload.'
    }
    if ($Offline -and $ForceWslRebuild) {
        throw '-Offline cannot be combined with -ForceWslRebuild.'
    }
    if ($WslDistribution -notmatch '^[0-9A-Za-z._-]{1,64}$') {
        throw "Unsafe WSL distribution name: $WslDistribution"
    }

    if ($Clean) { $Resume = $false }

    if ($Clean) {
        if ($RecreateVhdx -or -not (Test-Path -LiteralPath $vhdx -PathType Leaf)) {
            & (Join-Path $PSScriptRoot 'Clean.ps1')
            New-Item -ItemType Directory -Force -Path $artifacts, $reports, $logs | Out-Null
        }
        else {
            throw '-Clean removes the existing VHDX. Add -RecreateVhdx to confirm a destructive clean build.'
        }
    }

    New-Item -ItemType Directory -Force -Path $artifacts, $reports, $logs | Out-Null
    Start-Transcript -Path $logPath -Force | Out-Null
    $transcriptStarted = $true

    Write-Host 'Fusion OS complete build orchestration' -ForegroundColor Cyan
    Write-Host ("Source root : {0}" -f $root)
    Write-Host ("Build mode  : WSL 2 native Linux toolchain; no container engine")
    Write-Host ("Log         : {0}" -f $logPath)

    if ($Resume -and -not $ForceWslRebuild -and -not $ForceDependencyDownload -and
        -not $BuildCertifiedProviderPackages -and -not $RequireCertifiedProviderPackages -and
        -not $AndroidRuntimeRoot -and -not $DarwinRuntimeRoot -and -not $WindowsRuntimeRoot -and
        $AndroidRuntimeReference -ceq 'redroid/redroid:16.0.0_64only-latest' -and
        $DarlingRelease -ceq 'v0.1.20260608' -and $DarlingAssetName -ceq 'debs_20260608.zip' -and
        -not $DarlingArchiveSha256 -and -not $SkipUniversalRuntimeBuild -and
        -not $DownloadDependenciesOnly -and
        (Test-Path -LiteralPath $runtimeImage -PathType Container)) {
        try {
            . (Join-Path $PSScriptRoot 'UniversalRuntimeIntegrity.ps1')
            $oldRuntime = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $runtimeImage
            if ($null -ne $oldRuntime -and (Test-Path -LiteralPath $runtimeAnalysis -PathType Container)) {
                $SkipUniversalRuntimeBuild = $true
                Write-Host 'RESUME: Reusing hash-verified universal runtime instead of downloading and recompiling Android/Darling/Wine providers.' -ForegroundColor Green
            }
        } catch {
            Write-Warning "Existing runtime failed validation; rebuilding: $($_.Exception.Message)"
        }
    }

    if (-not $SkipUniversalRuntimeBuild) {
        $dependencyArguments = @{
            AndroidRuntimeReference = $AndroidRuntimeReference
            DarlingRelease = $DarlingRelease
            DarlingAssetName = $DarlingAssetName
            DarlingArchiveSha256 = $DarlingArchiveSha256
            CacheDirectory = $dependencyCache
            OutputLockPath = $dependencyLockPath
            WslDistribution = $WslDistribution
            AndroidRuntimeRoot = $AndroidRuntimeRoot
            DarwinRuntimeRoot = $DarwinRuntimeRoot
        }
        if ($Offline) { $dependencyArguments.Offline = $true }
        if ($ForceDependencyDownload) { $dependencyArguments.ForceDownload = $true }
        if ($ForceWslRebuild) { $dependencyArguments.ForceWslRebuild = $true }
        if ($SkipWslBootstrap) { $dependencyArguments.SkipWslBootstrap = $true }

        $lockResult = @(& (Join-Path $PSScriptRoot 'Get-CompatibilityDependencies.ps1') @dependencyArguments)
        if ($lockResult.Count -eq 0) {
            throw 'Compatibility dependency bootstrap returned no lock-file path.'
        }
        $resolvedLockPath = [string]$lockResult[$lockResult.Count - 1]
        if (-not (Test-Path -LiteralPath $resolvedLockPath -PathType Leaf)) {
            throw "Compatibility dependency lock was not found: $resolvedLockPath"
        }
        $dependencyLock = Get-Content -LiteralPath $resolvedLockPath -Raw | ConvertFrom-Json
        if ([string]$dependencyLock.schema -cne 'defenderos-compatibility-dependencies-wsl-v3') {
            throw "Unsupported compatibility dependency lock schema: $($dependencyLock.schema)"
        }
        if ($dependencyLock.build_environment.container_engine -ne $false) {
            throw 'The dependency lock did not assert a container-engine-free build.'
        }
        Copy-DependencyLockToReports

        $wslInfo = Ensure-DefenderWslDistribution -Distribution $WslDistribution `
            -CacheDirectory $dependencyCache -Offline:$Offline

        $toolchainLockWsl = [string]$dependencyLock.build_environment.toolchain_lock
        Copy-WslFileToWindows -Distribution $WslDistribution -WslSource $toolchainLockWsl `
            -WindowsDestination $toolchainReportPath -Description 'Copy the WSL toolchain lock to the Windows reports directory'
        $toolchainReportHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $toolchainReportPath).Hash.ToLowerInvariant()
        $expectedToolchainHash = ([string]$dependencyLock.build_environment.toolchain_lock_sha256).ToLowerInvariant()
        if ($toolchainReportHash -ne $expectedToolchainHash) {
            throw "WSL toolchain lock changed while being copied. Expected $expectedToolchainHash, received $toolchainReportHash."
        }

        if ($DownloadDependenciesOnly) {
            if (-not $SkipAvRuntimeBuild) {
                $avDownloadArguments = @{
                    WslDistribution = $WslDistribution
                    Jobs = $Jobs
                    DownloadSourceOnly = $true
                }
                if (-not [string]::IsNullOrWhiteSpace($AvRuntimeSourceLock)) { $avDownloadArguments.SourceLockPath = $AvRuntimeSourceLock }
                if (-not [string]::IsNullOrWhiteSpace($FFmpegSourceArchive)) { $avDownloadArguments.FFmpegSourceArchive = $FFmpegSourceArchive }
                if ($Offline) { $avDownloadArguments.Offline = $true }
                if ($ForceDependencyDownload -and [string]::IsNullOrWhiteSpace($FFmpegSourceArchive)) { $avDownloadArguments.ForceSourceDownload = $true }
                $null = & (Join-Path $PSScriptRoot 'Build-OptionalAvRuntime.ps1') @avDownloadArguments
            }
            Write-DependencyOnlySummary -Lock $dependencyLock -DistributionInfo $wslInfo
            Write-Host ''
            $dependencyMessage = if ($SkipAvRuntimeBuild) {
                'All compatibility dependencies were downloaded, verified, materialized, and locked; FFmpeg source caching was intentionally skipped.'
            } else {
                'All compatibility dependencies and the hash-pinned FFmpeg source were downloaded, verified, materialized, and locked.'
            }
            Write-Host $dependencyMessage -ForegroundColor Green
            Write-Host ("WSL distribution: {0}" -f $WslDistribution)
            Write-Host ("Dependency lock : {0}" -f $dependencyReportPath)
            Write-Host ("Toolchain lock  : {0}" -f $toolchainReportPath)
            return
        }

        $windowsRoot = ''
        if (-not [string]::IsNullOrWhiteSpace($WindowsRuntimeRoot)) {
            $windowsRoot = Resolve-RequiredDirectory -Path $WindowsRuntimeRoot -Description 'Windows compatibility runtime-root override'
            Assert-RequiredFiles -Root $windowsRoot -Description 'Windows compatibility runtime-root override' -RelativePaths @(
                'usr\lib\x86_64-linux-gnu\wine\wine',
                'usr\lib\x86_64-linux-gnu\wine\wineserver'
            )
        }

        $sourceRootWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $root
        $dependencyLockWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $dependencyLockPath
        $runtimeBuilderWsl = $sourceRootWsl.TrimEnd('/') + '/build/Build-RuntimeEngines-WSL.sh'
        $sourceValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-CompatibilityExpansionSource.py'
        $compositionSourceValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-DefinitiveRuntimeCompositionSource.py'
        $androidSymlinkValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-AndroidRuntimeSymlinkPolicy.py'
        $darlingSymlinkValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-DarlingRuntimeSymlinkPolicy.py'
        $runtimeSmokeValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-RuntimeSmokeTests.py'
        $portableCaseVaultValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-PortableCaseVariantVault.py'
        $portableDirectoryValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-PortableDirectoryNamespace.py'
        $windowsPathValidationWsl = $sourceRootWsl.TrimEnd('/') + '/build/Test-WindowsPortablePathNamespace.py'
        Write-Host ''
        Write-Host '==> Validate Fusion OS 0.61 compatibility-expansion source contracts' -ForegroundColor Cyan
        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $sourceValidationWsl)) `
            -Description 'Validate Fusion OS 0.61 runtime, service, alias, role, and dependency contracts' `
            -StreamOutput | Out-Null
        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $compositionSourceValidationWsl)) `
            -Description 'Validate definitive multi-root runtime-composition source contracts' `
            -StreamOutput | Out-Null
        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $androidSymlinkValidationWsl)) `
            -Description 'Validate fail-closed Android runtime symlink policy' `
            -StreamOutput | Out-Null

        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $darlingSymlinkValidationWsl)) `
            -Description 'Validate fail-closed Darling live-prefix symlink policy' `
            -StreamOutput | Out-Null

        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $runtimeSmokeValidationWsl) + " --integration") `
            -Description 'Validate isolated runtime smoke-test namespace policy' `
            -StreamOutput | Out-Null

        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $portableCaseVaultValidationWsl)) `
            -Description 'Validate lossless portable Android audio case-collision policy' `
            -StreamOutput | Out-Null

        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $portableDirectoryValidationWsl)) `
            -Description 'Validate portable case-insensitive directory namespace policy' `
            -StreamOutput | Out-Null

        Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ("python3 " + (ConvertTo-DefenderBashLiteral -Value $windowsPathValidationWsl)) `
            -Description 'Validate Win32 and NTFS portable runtime path policy' `
            -StreamOutput | Out-Null

        $runtimeArguments = @(
            'bash', (ConvertTo-DefenderBashLiteral -Value $runtimeBuilderWsl),
            '--source-root', (ConvertTo-DefenderBashLiteral -Value $sourceRootWsl),
            '--dependency-lock', (ConvertTo-DefenderBashLiteral -Value $dependencyLockWsl),
            '--toolchain-lock', (ConvertTo-DefenderBashLiteral -Value $toolchainLockWsl),
            '--android-root', (ConvertTo-DefenderBashLiteral -Value ([string]$dependencyLock.android.runtime_root)),
            '--darwin-root', (ConvertTo-DefenderBashLiteral -Value ([string]$dependencyLock.darling.runtime_root)),
            '--jobs', $Jobs.ToString([Globalization.CultureInfo]::InvariantCulture)
        )
        if (-not [string]::IsNullOrWhiteSpace($windowsRoot)) {
            $windowsRootWsl = ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $windowsRoot
            $runtimeArguments += @('--windows-root', (ConvertTo-DefenderBashLiteral -Value $windowsRootWsl))
        }
        if ($RequireCertifiedProviderPackages) {
            $runtimeArguments += '--require-certified-packages'
        }
        elseif ($BuildCertifiedProviderPackages) {
            $runtimeArguments += '--build-certified-packages'
        }
        if ($Clean) {
            $runtimeArguments += '--clean-worktree'
        }

        Write-Host ''
        Write-Host '==> Build all compatibility engines in the dedicated WSL 2 distribution' -ForegroundColor Cyan
        $runtimeBuild = Invoke-DefenderWslCapture -Distribution $WslDistribution `
            -Command ($runtimeArguments -join ' ') `
            -Description 'Build all compatibility engines and stage the universal runtime image' `
            -StreamOutput
    }

    if (-not (Test-Path -LiteralPath $runtimeImage -PathType Container)) {
        throw "The universal runtime image was not produced: $runtimeImage"
    }
    . (Join-Path $PSScriptRoot 'UniversalRuntimeIntegrity.ps1')
    $runtimeValidation = Get-DefenderUniversalRuntimeManifest -RuntimeDirectory $runtimeImage
    if (-not $SkipUniversalRuntimeBuild) {
        if (-not (Test-Path -LiteralPath $runtimeTransferReportPath -PathType Leaf)) {
            throw "Universal runtime transactional export report is missing: $runtimeTransferReportPath"
        }
        try { $runtimeTransferReport = Get-Content -LiteralPath $runtimeTransferReportPath -Raw | ConvertFrom-Json }
        catch { throw "Universal runtime transactional export report is invalid: $($_.Exception.Message)" }
        if ([string]$runtimeTransferReport.status -ne 'passed' -or
            [string]$runtimeTransferReport.transfer_model -ne 'manifest-driven-transactional-cross-filesystem-v1' -or
            [string]$runtimeTransferReport.manifest_sha256 -ne $runtimeValidation.ManifestSha256 -or
            -not ([bool]$runtimeTransferReport.source_reverified_before_commit) -or
            -not ([bool]$runtimeTransferReport.destination_reverified_after_commit)) {
            throw 'Universal runtime transactional export attestation does not match the validated Windows-side image.'
        }
    }
    Write-Host ("Universal runtime validated after transactional export: {0} files, SHA-256 {1}" -f $runtimeValidation.Files.Count, $runtimeValidation.ManifestSha256) -ForegroundColor Green

    & (Join-Path $PSScriptRoot 'Test-CompatibilityExpansion.ps1') `
        -RuntimeImage $runtimeImage `
        -ThrowOnFailure

    $requiredAnalysisReports = @(
        'all-elf-files.json','dependency-graph.json','unresolved-dependencies.json',
        'path-collisions.json','soname-collisions.json','interpreter-report.json',
        'symbol-version-report.json','symlink-report.json','plugin-report.json','root-ownership.json','root-provenance.json',
        'soname-providers.json','deduplications.json','staging-plan.json','loader-verification.json','runtime-smoke-tests.json','kernel-contracts.json',
        'runtime-smoke-self-test.json','runtime-transfer-self-test.json','portable-case-vault-self-test.json',
        'portable-directory-self-test.json','windows-path-self-test.json','composition-self-test.json','runtime-analysis-publication-self-test.json'
    )
    $missingAnalysisReports = @($requiredAnalysisReports | Where-Object {
        -not (Test-Path -LiteralPath (Join-Path $runtimeAnalysis $_) -PathType Leaf)
    })
    if ($missingAnalysisReports.Count -gt 0) {
        throw ('Runtime composition reports are incomplete: ' + ($missingAnalysisReports -join ', '))
    }
    $unresolved = Get-Content -LiteralPath (Join-Path $runtimeAnalysis 'unresolved-dependencies.json') -Raw | ConvertFrom-Json
    $pathCollisions = Get-Content -LiteralPath (Join-Path $runtimeAnalysis 'path-collisions.json') -Raw | ConvertFrom-Json
    $sonameCollisions = Get-Content -LiteralPath (Join-Path $runtimeAnalysis 'soname-collisions.json') -Raw | ConvertFrom-Json
    if (@($unresolved).Count -ne 0 -or @($pathCollisions).Count -ne 0 -or @($sonameCollisions).Count -ne 0) {
        throw 'Runtime composition analysis contains unresolved dependencies, path collisions, or incompatible SONAME providers.'
    }

    if (-not $SkipToolchainInstall) {
        & (Join-Path $PSScriptRoot 'Install-Toolchain.ps1')
    }

    $prerequisiteArguments = @{
        RequireNativeAot = $true
        RequireBrowser = $true
        RequireVhdx = $true
        RequireQemu = (-not $NoRunQemu)
        ThrowOnFailure = $true
    }
    & (Join-Path $PSScriptRoot 'Test-DefenderBuildPrerequisites.ps1') @prerequisiteArguments | Out-Null

    if ($Resume -and -not $ForceAvRuntimeRebuild -and -not $ForceDependencyDownload -and -not $SkipAvRuntimeBuild) {
        $oldAv = Join-Path $root 'ports\prebuilt\av-runtime'
        $oldAvReport = Join-Path $reports 'av-runtime-build.json'
        $avSourceLock = if ($AvRuntimeSourceLock) { [IO.Path]::GetFullPath($AvRuntimeSourceLock) } else { Join-Path $root 'CONFIG\av-runtime.lock.json' }
        if ((Test-Path -LiteralPath $oldAvReport -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $oldAv 'av-runtime.json') -PathType Leaf) -and
            (Test-Path -LiteralPath $avSourceLock -PathType Leaf)) {
            try {
                . (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')
                $oldAvData = Get-Content -LiteralPath $oldAvReport -Raw | ConvertFrom-Json
                $validatedAv = Get-DefenderAvRuntimeManifest -RuntimeDirectory $oldAv
                if (([string]$oldAvData.source_lock_sha256 -ceq (Get-FileHash -Algorithm SHA256 -LiteralPath $avSourceLock).Hash.ToLowerInvariant()) -and
                    ([string]$oldAvData.manifest_sha256 -ceq (Get-FileHash -Algorithm SHA256 -LiteralPath $validatedAv.ManifestPath).Hash.ToLowerInvariant())) {
                    $SkipAvRuntimeBuild = $true
                    Write-Host 'RESUME: Reusing hash-verified FFmpeg/A-V runtime with its unchanged source lock.' -ForegroundColor Green
                }
            } catch { Write-Warning "Rebuilding A/V runtime; cached validation failed: $($_.Exception.Message)" }
        }
    }

    $avRuntimeStage = Join-Path $root 'ports\prebuilt\av-runtime'
    if (-not $SkipAvRuntimeBuild) {
        $avArguments = @{
            WslDistribution = $WslDistribution
            Jobs = $Jobs
        }
        if (-not [string]::IsNullOrWhiteSpace($AvRuntimeSourceLock)) { $avArguments.SourceLockPath = $AvRuntimeSourceLock }
        if (-not [string]::IsNullOrWhiteSpace($FFmpegSourceArchive)) { $avArguments.FFmpegSourceArchive = $FFmpegSourceArchive }
        if ($Offline) { $avArguments.Offline = $true }
        if ($ForceDependencyDownload -and [string]::IsNullOrWhiteSpace($FFmpegSourceArchive)) { $avArguments.ForceSourceDownload = $true }
        if ($ForceAvRuntimeRebuild -or $Clean) { $avArguments.ForceRebuild = $true }
        $null = & (Join-Path $PSScriptRoot 'Build-OptionalAvRuntime.ps1') @avArguments
    }
    elseif (-not (Test-Path -LiteralPath (Join-Path $avRuntimeStage 'av-runtime.json') -PathType Leaf)) {
        throw '-SkipAvRuntimeBuild was specified, but no previously built A/V runtime is available.'
    }
    . (Join-Path $PSScriptRoot 'AvRuntimeIntegrity.ps1')
    $avRuntimePayload = Get-DefenderAvRuntimeManifest -RuntimeDirectory $avRuntimeStage `
        -KernelPinsPath (Join-Path $root 'src\Defender.Kernel\MediaProviderPins.Generated.cs') `
        -RepairKernelPins

    $firmwareArguments = @{
        Profile = $FirmwareProfile
        WslDistribution = $WslDistribution
    }
    if (-not [string]::IsNullOrWhiteSpace($FirmwareProfilePath)) { $firmwareArguments.ProfilePath = $FirmwareProfilePath }
    if (-not [string]::IsNullOrWhiteSpace($FirmwareSourceDirectory)) { $firmwareArguments.FirmwareSourceDirectory = $FirmwareSourceDirectory }
    if (-not [string]::IsNullOrWhiteSpace($FirmwareSignerCertificate)) { $firmwareArguments.FirmwareSignerCertificate = $FirmwareSignerCertificate }
    if (-not [string]::IsNullOrWhiteSpace($FirmwareSignerKey)) { $firmwareArguments.FirmwareSignerKey = $FirmwareSignerKey }
    if ($ForceFirmwareRebuild -or $Clean) { $firmwareArguments.ForceRebuild = $true }
    $firmwarePayload = & (Join-Path $PSScriptRoot 'Build-FirmwareProfile.ps1') @firmwareArguments

    $reuseBasic = $false
    $basicStamp = Join-Path $artifacts 'defender-basic\defender-basic-build.stamp.json'
    if ($Resume -and -not $ForceBasicRebuild -and
        (Test-DefenderBuildStamp -Root $root -StampPath $basicStamp -Component DefenderBasic -Configuration $Configuration)) {
        try {
            . (Join-Path $PSScriptRoot 'DefenderBasicPayloadIntegrity.ps1')
            $validBasic = Get-DefenderBasicPayloadManifest -PayloadDirectory $defenderBasicImage
            $reuseBasic = ($null -ne $validBasic)
        } catch { Write-Warning "Rebuilding Fusion Basic; cached payload verification failed: $($_.Exception.Message)" }
    }
    if ($reuseBasic) {
        Write-Host 'RESUME: Reusing verified Fusion Basic compiler, native tools, and payload.' -ForegroundColor Green
    } else {
    $basicArguments = @{
        Configuration = $Configuration
        WslDistribution = $WslDistribution
    }
    if ($Clean) { $basicArguments.Clean = $true }
    & (Join-Path $PSScriptRoot 'Build-DefenderBasic.ps1') @basicArguments
    }
    if (-not (Test-Path -LiteralPath (Join-Path $defenderBasicImage 'defender-basic-payload.json') -PathType Leaf)) {
        throw "Fusion Basic build did not produce its verified VHDX payload: $defenderBasicImage"
    }

    $browserArguments = @{
        Configuration = $Configuration
        UniversalRuntimeDirectory = $runtimeImage
        DefenderBasicDirectory = $defenderBasicImage
        ChromeHeadlessShellVersion = $ChromeHeadlessShellVersion
        NoRunQemu = $true
        AvRuntimeDirectory = $avRuntimeStage
        FirmwareDirectory = (Join-Path $root 'ports\prebuilt\firmware')
    }
    if ($RecreateVhdx) { $browserArguments.RecreateVhdx = $true }
    if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellArchive)) {
        $chromeArchiveFull = [IO.Path]::GetFullPath($ChromeHeadlessShellArchive)
        if (-not (Test-Path -LiteralPath $chromeArchiveFull -PathType Leaf)) {
            throw "Chrome Headless Shell archive was not found: $chromeArchiveFull"
        }
        $browserArguments.ChromeHeadlessShellArchive = $chromeArchiveFull
    }
    if (-not [string]::IsNullOrWhiteSpace($ChromeHeadlessShellSha256)) {
        $browserArguments.ChromeHeadlessShellSha256 = $ChromeHeadlessShellSha256
    }

    & (Join-Path $PSScriptRoot 'Build-Browser.ps1') @browserArguments

    if (-not (Test-Path -LiteralPath $vhdx -PathType Leaf)) {
        throw "The complete build did not produce the Fusion OS VHDX: $vhdx"
    }

    $certificationVerdict = ''
    if ($RequireRuntimeCertification) {
        $certArgs = @{}
        if (-not [string]::IsNullOrWhiteSpace($CertificationResultsPath)) {
            $certArgs.ResultsPath = [IO.Path]::GetFullPath($CertificationResultsPath)
        }
        & (Join-Path $PSScriptRoot 'Test-DefenderRuntimeCertification.ps1') @certArgs
        $certificationVerdict = Join-Path $artifacts 'certification\release-verdict.json'
    }

    $brokerManifest = Join-Path $artifacts 'browser-broker\browser-broker-build.json'
    $dependencyManifest = Join-Path $reports 'dependency-manifest.json'
    $attestation = Join-Path $reports 'installed-image-attestation.json'
    $summary = [ordered]@{
        schema = 'defenderos-build-everything-v4'
        mode = 'complete-build'
        started_utc = $startedUtc.ToString('o')
        completed_utc = [DateTime]::UtcNow.ToString('o')
        source_root = [IO.Path]::GetFullPath($root)
        configuration = $Configuration
        build_environment = [ordered]@{
            kind = 'wsl2'
            distribution_name = $WslDistribution
            distribution = $(if ($null -ne $wslInfo) { $wslInfo.OsId } else { '' })
            version = $(if ($null -ne $wslInfo) { $wslInfo.OsVersion } else { '' })
            architecture = $(if ($null -ne $wslInfo) { $wslInfo.Architecture } else { '' })
            script_transport = 'staged-script-utf8-lf-v7-self-healing-distro'
            container_engine = $false
        }
        compatibility_dependencies = [ordered]@{
            lock = $(if (Test-Path -LiteralPath $dependencyReportPath -PathType Leaf) { [IO.Path]::GetFullPath($dependencyReportPath) } else { '' })
            toolchain_lock = $(if (Test-Path -LiteralPath $toolchainReportPath -PathType Leaf) { [IO.Path]::GetFullPath($toolchainReportPath) } else { '' })
            runtime_build_report = $(if (Test-Path -LiteralPath $wslRuntimeReportPath -PathType Leaf) { [IO.Path]::GetFullPath($wslRuntimeReportPath) } else { '' })
            runtime_analysis = $(if (Test-Path -LiteralPath $runtimeAnalysis -PathType Container) { [IO.Path]::GetFullPath($runtimeAnalysis) } else { '' })
            provider_package_mode = $(if ($RequireCertifiedProviderPackages) { 'required' } elseif ($BuildCertifiedProviderPackages) { 'optional' } else { 'universal' })
            android = $(if ($null -ne $dependencyLock) { [string]$dependencyLock.android.resolved_reference } else { '' })
            darling_release = $(if ($null -ne $dependencyLock) { [string]$dependencyLock.darling.release } else { '' })
            darling_sha256 = $(if ($null -ne $dependencyLock) { [string]$dependencyLock.darling.sha256 } else { '' })
        }
        universal_runtime = [ordered]@{
            path = [IO.Path]::GetFullPath($runtimeImage)
            manifest = [IO.Path]::GetFullPath($runtimeValidation.ManifestPath)
            manifest_sha256 = $runtimeValidation.ManifestSha256
            files = $runtimeValidation.Files.Count
            components = @($runtimeValidation.Manifest.components)
        }
        defender_basic = [ordered]@{
            path = [IO.Path]::GetFullPath($defenderBasicImage)
            manifest = [IO.Path]::GetFullPath((Join-Path $defenderBasicImage 'defender-basic-payload.json'))
            build_report = [IO.Path]::GetFullPath((Join-Path $artifacts 'defender-basic\defender-basic-build.json'))
        }
        av_runtime = [ordered]@{
            path = [IO.Path]::GetFullPath($avRuntimeStage)
            manifest = [IO.Path]::GetFullPath($avRuntimePayload.ManifestPath)
            provider_sha256 = $avRuntimePayload.ProviderSha256
            provider_bytes = $avRuntimePayload.ProviderBytes
            source_version = [string]$avRuntimePayload.Manifest.source.version
        }
        firmware = [ordered]@{
            path = [IO.Path]::GetFullPath($firmwarePayload.Directory)
            profile = $firmwarePayload.Profile
            manifest = [IO.Path]::GetFullPath($firmwarePayload.ManifestPath)
            manifest_sha256 = $firmwarePayload.ManifestSha256
            requires_external_firmware = $firmwarePayload.RequiresExternalFirmware
            runtime_files = @($firmwarePayload.RuntimeFiles).Count
            early_files = @($firmwarePayload.EarlyFiles).Count
        }
        vhdx = [ordered]@{
            path = [IO.Path]::GetFullPath($vhdx)
            bytes = (Get-Item -LiteralPath $vhdx).Length
            sha256 = $(Get-Sha256OrEmpty -Path $vhdx)
        }
        browser_broker_manifest = $(if (Test-Path -LiteralPath $brokerManifest -PathType Leaf) { [IO.Path]::GetFullPath($brokerManifest) } else { '' })
        dependency_manifest = $(if (Test-Path -LiteralPath $dependencyManifest -PathType Leaf) { [IO.Path]::GetFullPath($dependencyManifest) } else { '' })
        installed_image_attestation = $(if (Test-Path -LiteralPath $attestation -PathType Leaf) { [IO.Path]::GetFullPath($attestation) } else { '' })
        build_log = [IO.Path]::GetFullPath($logPath)
        qemu_requested = (-not $NoRunQemu)
        runtime_certification_required = [bool]$RequireRuntimeCertification
        runtime_certification_verdict = $(if (-not [string]::IsNullOrWhiteSpace($certificationVerdict) -and (Test-Path -LiteralPath $certificationVerdict -PathType Leaf)) { [IO.Path]::GetFullPath($certificationVerdict) } else { '' })
    }
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $summaryPath -Encoding UTF8

    Write-Host ''
    Write-Host 'Complete Fusion OS build succeeded.' -ForegroundColor Green
    Write-Host ("VHDX       : {0}" -f $vhdx)
    Write-Host ("Build report: {0}" -f $summaryPath)
    Write-Host ("Build log   : {0}" -f $logPath)

    if (-not $NoRunQemu) {
        Write-Host ''
        Write-Host 'Starting QEMU with the completed VHDX...' -ForegroundColor Cyan
        & (Join-Path $PSScriptRoot 'Run-Qemu.ps1') -SkipBuild
    }
}
catch {
    Write-Host ''
    Write-Host ('COMPLETE BUILD FAILED: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host ("Build log: {0}" -f $logPath) -ForegroundColor Yellow
    throw
}
finally {
    if ($transcriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
    }
}
