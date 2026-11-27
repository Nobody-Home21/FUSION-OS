[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$ForceSoftwareEmulation
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'TlsPayloadIntegrity.ps1')
. (Join-Path $PSScriptRoot 'HostBrowserRuntimeManifest.ps1')
. (Join-Path $PSScriptRoot 'InstalledImageIntegrity.ps1')

$root = Split-Path -Parent $PSScriptRoot
$buildBrowser = Join-Path $PSScriptRoot 'Build-Browser.ps1'
$artifacts = Join-Path $root 'artifacts'
$reports = Join-Path $artifacts 'reports'
$launchManifestPath = Join-Path $artifacts 'DefenderOS-FirstBoot.launch.json'
$debugLog = Join-Path $reports 'qemu-debugcon.log'
$qemuLog = Join-Path $reports 'qemu-diagnostics.log'
$launchId = [Guid]::NewGuid().ToString('N')
$brokerLog = Join-Path $reports ("browser-broker-$launchId.log")
$tlsSourceDirectory = Join-Path $root 'ports\prebuilt\tls-runtime'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Requesting administrator access for the Fusion OS build and disk refresh...' -ForegroundColor Yellow
    $quotedScript = '"{0}"' -f $PSCommandPath
    $elevationArguments = @('-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File',$quotedScript)
    if ($SkipBuild) { $elevationArguments += '-SkipBuild' }
    if ($ForceSoftwareEmulation) { $elevationArguments += '-ForceSoftwareEmulation' }
    $elevated = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList $elevationArguments
    exit $elevated.ExitCode
}

function Resolve-QemuExecutable {
    $command = Get-Command 'qemu-system-x86_64.exe' -ErrorAction SilentlyContinue
    if ($null -ne $command) { return $command.Source }
    foreach ($candidate in @(
        'C:\Program Files\qemu\qemu-system-x86_64.exe',
        'C:\Program Files (x86)\qemu\qemu-system-x86_64.exe')) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw 'QEMU x86_64 was not found. Install QEMU in its default Windows location or add it to PATH.'
}

function Resolve-OvmfCode {
    param([Parameter(Mandatory = $true)][string]$QemuExecutable)
    $qemuDirectory = Split-Path -Parent ([IO.Path]::GetFullPath($QemuExecutable))
    foreach ($candidate in @(
        (Join-Path $qemuDirectory 'share\edk2-x86_64-code.fd'),
        (Join-Path $qemuDirectory 'share\edk2-x86_64-secure-code.fd'),
        (Join-Path $qemuDirectory 'share\qemu\edk2-x86_64-code.fd'),
        (Join-Path $qemuDirectory 'share\OVMF_CODE.fd'),
        (Join-Path $qemuDirectory 'OVMF_CODE.fd'))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw "OVMF/EDK2 x86_64 firmware was not found beside QEMU: $QemuExecutable"
}

function Rotate-LaunchLog {
    param([Parameter(Mandatory = $true)][string]$Path, [int]$RetainedFiles = 5)
    $oldest = "$Path.$RetainedFiles"
    Remove-Item -LiteralPath $oldest -Force -ErrorAction SilentlyContinue
    for ($index = $RetainedFiles - 1; $index -ge 1; $index--) {
        $source = "$Path.$index"
        $destination = "$Path.$($index + 1)"
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            Move-Item -LiteralPath $source -Destination $destination -Force
        }
    }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        Move-Item -LiteralPath $Path -Destination "$Path.1" -Force
    }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-ManifestFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$Description
    )
    $full = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "$Description is missing: $full" }
    if ($ExpectedSha256 -notmatch '^[0-9a-f]{64}$') { throw "$Description manifest hash is invalid." }
    $actual = Get-Sha256 $full
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "$Description hash mismatch. Expected $ExpectedSha256; actual $actual; path $full"
    }
    return $full
}

function Assert-WritableVhdx([string]$Path) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { throw "Installed Fusion OS disk was not produced: $fullPath" }
    $item = Get-Item -LiteralPath $fullPath
    if (($item.Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) { throw "Installed Fusion OS disk is read-only: $fullPath" }
    try {
        $stream = [IO.File]::Open($fullPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        $stream.Dispose()
    }
    catch { throw "Installed disk is mounted or locked by another process: $fullPath. $($_.Exception.Message)" }
    return $fullPath
}

# DefenderOS BrowserBroker launch revision: dynamic-owned-listener-v1
# The guest always connects to its fixed virtual endpoint. The host listener is
# selected per launch so an orphaned broker or unrelated service can never
# satisfy readiness with a stale authentication token.
function Get-FreeLoopbackPort {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        $endpoint = [Net.IPEndPoint]$listener.LocalEndpoint
        if ($endpoint.Port -lt 1 -or $endpoint.Port -gt 65535) {
            throw 'Windows returned an invalid loopback port for the BrowserBroker.'
        }
        return [int]$endpoint.Port
    }
    finally {
        $listener.Stop()
    }
}

function Wait-DefenderBrowserBrokerReady {
    param(
        [Parameter(Mandatory = $true)][Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [int]$TimeoutSeconds = 30
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        if ($Process.HasExited) {
            $tail = if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
                @(Get-Content -LiteralPath $LogPath -Tail 40 -ErrorAction SilentlyContinue) -join [Environment]::NewLine
            } else { 'No BrowserBroker log was produced.' }
            throw "The browser broker exited during startup with code $($Process.ExitCode).`n$tail"
        }

        if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
            $readyLine = Get-Content -LiteralPath $LogPath -Tail 40 -ErrorAction SilentlyContinue |
                Where-Object { $_ -match '\sBROKER-READY\slistener active\s*$' } |
                Select-Object -Last 1
            if ($null -ne $readyLine) { return }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)

    $tail = if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
        @(Get-Content -LiteralPath $LogPath -Tail 40 -ErrorAction SilentlyContinue) -join [Environment]::NewLine
    } else { 'No BrowserBroker log was produced.' }
    throw "The browser broker child process did not report listener readiness within $TimeoutSeconds seconds.`n$tail"
}

function Quote-ProcessArgument([string]$Value) {
    if ($Value -notmatch '[\s"]') { return $Value }
    return '"' + ($Value -replace '(\\*)"','$1$1\"' -replace '(\\+)$','$1$1') + '"'
}

$null = Assert-DefenderTlsPayloadIntegrity -RuntimeDirectory $tlsSourceDirectory
Write-Host 'Fusion OS authenticated host-browser launch' -ForegroundColor Cyan
if (-not $SkipBuild) {
    if (-not (Test-Path -LiteralPath $buildBrowser -PathType Leaf)) { throw "Build-Browser.ps1 is missing: $buildBrowser" }
    & $buildBrowser -NoRunQemu
    if (-not $?) { throw 'Fusion OS browser build failed.' }
}
else {
    Write-Host 'Using the completed browser build and installed VHDX; rebuild skipped.' -ForegroundColor Green
}

if (-not (Test-Path -LiteralPath $launchManifestPath -PathType Leaf)) {
    throw "The canonical launch manifest is missing: $launchManifestPath. Rebuild the image before starting QEMU."
}
$launch = Get-Content -LiteralPath $launchManifestPath -Raw | ConvertFrom-Json
if ([string]$launch.schema -notin @('defenderos-browser-launch-v1','defenderos-browser-launch-v2')) {
    throw 'The Fusion OS launch manifest schema is unsupported.'
}
$attestationPath = Assert-ManifestFile -Path ([string]$launch.attestation_path) `
    -ExpectedSha256 ([string]$launch.attestation_sha256) `
    -Description 'Installed-image browser attestation'
$attestation = Get-Content -LiteralPath $attestationPath -Raw | ConvertFrom-Json
$disk = Assert-WritableVhdx ([string]$launch.disk.path)
# DefenderOS launch integrity revision: mutable-vhdx-installed-anchors-v1
# A writable VHDX changes during normal guest operation. Preserve the whole-file
# digest as build evidence, but gate every launch on immutable installed anchors.
$installedIntegrity = Assert-DefenderInstalledImageAnchors -Disk $disk -Attestation $attestation
Write-Host ("Verified {0} installed Fusion OS anchors ({1})." -f `
    $installedIntegrity.VerifiedAnchors, $installedIntegrity.IntegrityMode) -ForegroundColor Green
$broker = Assert-ManifestFile -Path ([string]$launch.broker.path) -ExpectedSha256 ([string]$launch.broker.sha256) -Description 'Defender browser broker'
$chrome = Assert-ManifestFile -Path ([string]$launch.chrome.path) -ExpectedSha256 ([string]$launch.chrome.sha256) -Description 'Chrome Headless Shell'
$runtimeManifestPath = Assert-ManifestFile -Path ([string]$launch.chrome.runtime_manifest) -ExpectedSha256 ([string]$launch.chrome.runtime_manifest_sha256) -Description 'Host Chrome runtime manifest'
$runtimeManifest = Get-Content -LiteralPath $runtimeManifestPath -Raw | ConvertFrom-Json
$runtimeRoot = Split-Path -Parent $runtimeManifestPath
$runtimeManifest = Assert-DefenderHostBrowserRuntimeManifest `
    -Manifest $runtimeManifest `
    -ExpectedVersion ([string]$launch.chrome.version) `
    -RuntimeRoot $runtimeRoot `
    -VerifyFiles
$manifestChrome = [IO.Path]::GetFullPath((Join-Path $runtimeRoot ([string]$runtimeManifest.executable)))
if (-not [string]::Equals($manifestChrome, [IO.Path]::GetFullPath($chrome), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The browser launch manifest points to a Chrome executable outside the validated host runtime.'
}

$listenAddress = [string]$launch.network.listen_address
$manifestListenPort = [int]$launch.network.listen_port
$guestAddress = [string]$launch.network.guest_address
$guestPort = [int]$launch.network.guest_port
$token = [string]$launch.authentication_token
if ($listenAddress -ne '127.0.0.1' -or $manifestListenPort -lt 1 -or $manifestListenPort -gt 65535 -or
    $guestAddress -ne '10.0.2.100' -or $guestPort -ne 7331 -or
    $manifestListenPort -ne $guestPort -or $token -notmatch '^[0-9a-f]{64}$') {
    throw 'The browser launch manifest contains an unsafe or unsupported endpoint configuration.'
}
$hostListenPort = Get-FreeLoopbackPort

$qemu = Resolve-QemuExecutable
$ovmfCode = Resolve-OvmfCode -QemuExecutable $qemu
$accelerators = (& $qemu -accel help 2>&1 | Out-String)
$acceleratorArgument = if (-not $ForceSoftwareEmulation -and $accelerators -match '(?im)^whpx\s*$') { 'whpx' } else { 'tcg,thread=multi' }

New-Item -ItemType Directory -Force -Path $reports | Out-Null
$profileRoot = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Join-Path $env:LOCALAPPDATA 'DefenderOS\BrowserProfiles'
} else { Join-Path $artifacts 'browser-profiles' }
# Use one profile per supervised launch. An orphaned Chrome process from a hard
# host termination can retain its profile lock, but it cannot block this launch.
$profileDirectory = Join-Path $profileRoot $launchId
$downloadDirectory = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    Join-Path $env:USERPROFILE 'Downloads\DefenderOS'
} else { Join-Path $artifacts 'downloads' }
New-Item -ItemType Directory -Force -Path $profileDirectory,$downloadDirectory | Out-Null
Rotate-LaunchLog -Path $debugLog
Rotate-LaunchLog -Path $qemuLog

$brokerArguments = @(
    '--listen',$listenAddress,
    '--port',[string]$hostListenPort,
    '--chrome',$chrome,
    '--profile',$profileDirectory,
    '--downloads',$downloadDirectory,
    '--log',$brokerLog,
    '--width','1024',
    '--height','640'
)
$brokerInfo = New-Object Diagnostics.ProcessStartInfo
$brokerInfo.FileName = $broker
$brokerInfo.WorkingDirectory = Split-Path -Parent $broker
$brokerInfo.UseShellExecute = $false
$brokerInfo.CreateNoWindow = $true
$brokerInfo.Arguments = (($brokerArguments | ForEach-Object { Quote-ProcessArgument ([string]$_) }) -join ' ')
$brokerInfo.EnvironmentVariables['DEFENDER_BROWSER_BROKER_TOKEN'] = $token
$brokerProcess = New-Object Diagnostics.Process
$brokerProcess.StartInfo = $brokerInfo

$qemuArguments = @(
    '-machine','q35',
    '-accel',$acceleratorArgument,
    '-m','4096M',
    '-smp','4,sockets=1,cores=4,threads=1',
    '-cpu','qemu64,+nx,+rdrand,+rdseed',
    '-display','gtk',
    '-vga','none',
    '-device','virtio-vga',
    '-parallel','none',
    '-drive',"if=pflash,format=raw,readonly=on,file=$ovmfCode",
    '-drive',"if=none,id=defenderdisk,format=vhdx,file=$disk,cache=writeback,aio=threads,snapshot=off,werror=stop,rerror=stop",
    '-device','virtio-blk-pci,drive=defenderdisk,disable-legacy=on,bootindex=1',
    '-netdev',"user,id=defendernet,ipv4=on,ipv6=on,net=10.0.2.0/24,host=10.0.2.2,dhcpstart=10.0.2.15,dns=10.0.2.3,guestfwd=tcp:$guestAddress`:$guestPort-tcp:$listenAddress`:$hostListenPort",
    '-device','e1000,netdev=defendernet,mac=52:54:00:12:34:56',
    '-rtc','base=utc,clock=host',
    '-device','qemu-xhci,id=defenderxhci',
    '-audiodev','dsound,id=defenderaudio',
    '-device','ich9-intel-hda',
    '-device','hda-duplex,audiodev=defenderaudio',
    '-serial','none',
    '-debugcon',"file:$debugLog",
    '-global','isa-debugcon.iobase=0xe9',
    '-d','guest_errors,cpu_reset',
    '-D',$qemuLog,
    '-no-shutdown',
    '-no-reboot'
)

try {
    if (-not $brokerProcess.Start()) { throw 'The Defender browser broker process could not be started.' }
    $null = $brokerInfo.EnvironmentVariables.Remove('DEFENDER_BROWSER_BROKER_TOKEN')
    $token = $null
    Wait-DefenderBrowserBrokerReady -Process $brokerProcess -LogPath $brokerLog -TimeoutSeconds 30
    if ($brokerProcess.HasExited) {
        throw "The browser broker exited immediately after reporting listener readiness with code $($brokerProcess.ExitCode). See $brokerLog"
    }

    Write-Host "Installed attestation : $attestationPath"
    Write-Host "Browser broker        : $broker"
    Write-Host "Chrome runtime        : $chrome"
    Write-Host "Broker endpoint       : host $listenAddress`:$hostListenPort <- guest $guestAddress`:$guestPort"
    Write-Host "Browser profile       : $profileDirectory"
    Write-Host "Downloads             : $downloadDirectory"
    Write-Host "CPU / memory          : 4 vCPU / 4096 MiB"
    Write-Host "Accelerator           : $acceleratorArgument"
    Write-Host "Installed disk        : $disk"
    Write-Host "Browser broker log    : $brokerLog"
    Write-Host "Kernel debug console  : $debugLog"
    Write-Host "QEMU diagnostics      : $qemuLog"

    & $qemu @qemuArguments
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        if (Test-Path -LiteralPath $brokerLog) {
            Write-Host "`nLast browser broker lines:" -ForegroundColor Yellow
            Get-Content -LiteralPath $brokerLog -Tail 100 -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $debugLog) {
            Write-Host "`nLast kernel debug-console lines:" -ForegroundColor Yellow
            Get-Content -LiteralPath $debugLog -Tail 100 -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $qemuLog) {
            Write-Host "`nLast QEMU diagnostic lines:" -ForegroundColor Yellow
            Get-Content -LiteralPath $qemuLog -Tail 100 -ErrorAction SilentlyContinue
        }
        throw "QEMU exited with code $exitCode."
    }
}
finally {
    if ($null -ne $brokerProcess) {
        try {
            if (-not $brokerProcess.HasExited) {
                $brokerProcess.Kill()
                $brokerProcess.WaitForExit(5000) | Out-Null
            }
        } catch { }
        $brokerProcess.Dispose()
    }
}
