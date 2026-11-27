[CmdletBinding()]
param(
    [switch]$RequireNativeAot,
    [switch]$RequireBrowser,
    [switch]$RequireVhdx,
    [switch]$RequireQemu,
    [switch]$RequireRuntimeProviders,
    [switch]$ThrowOnFailure,
    [string]$ReportPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$checks = New-Object System.Collections.Generic.List[object]

function Add-PrerequisiteCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('PASS','WARN','FAIL')][string]$Status,
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Remediation = ''
    )
    $checks.Add([pscustomobject][ordered]@{
        name = $Name
        status = $Status
        message = $Message
        remediation = $Remediation
    }) | Out-Null
}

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

function Test-CommandAvailable {
    param([Parameter(Mandatory = $true)][string]$Name)
    return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
}

function Find-LibraryOnPath {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ([string]::IsNullOrWhiteSpace($env:LIB)) { return $null }
    foreach ($directory in ($env:LIB -split ';')) {
        if ([string]::IsNullOrWhiteSpace($directory)) { continue }
        $candidate = Join-Path $directory $Name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return [IO.Path]::GetFullPath($candidate) }
    }
    return $null
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $identity
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Resolve-QemuExecutable {
    $command = Get-Command 'qemu-system-x86_64.exe' -ErrorAction SilentlyContinue
    if ($null -ne $command) { return $command.Source }
    foreach ($candidate in @(
        'C:\Program Files\qemu\qemu-system-x86_64.exe',
        'C:\Program Files (x86)\qemu\qemu-system-x86_64.exe')) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

function Resolve-OvmfFirmware {
    param([string]$QemuExecutable)
    if ([string]::IsNullOrWhiteSpace($QemuExecutable)) { return $null }
    $qemuDirectory = Split-Path -Parent $QemuExecutable
    foreach ($candidate in @(
        (Join-Path $qemuDirectory 'share\edk2-x86_64-code.fd'),
        (Join-Path $qemuDirectory 'share\edk2-x86_64-secure-code.fd'),
        (Join-Path $qemuDirectory 'share\qemu\edk2-x86_64-code.fd'),
        (Join-Path $qemuDirectory 'share\OVMF_CODE.fd'),
        (Join-Path $qemuDirectory 'OVMF_CODE.fd'))) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

$isWindows = $env:OS -eq 'Windows_NT'
if ($isWindows) {
    Add-PrerequisiteCheck -Name 'Host operating system' -Status 'PASS' -Message 'Windows host detected.'
} else {
    Add-PrerequisiteCheck -Name 'Host operating system' -Status 'FAIL' -Message 'The production build pipeline requires 64-bit Windows.' -Remediation 'Run the build from Windows 10/11 or Windows Server with the required Visual Studio and Windows SDK components.'
}

if ([Environment]::Is64BitOperatingSystem -and [Environment]::Is64BitProcess) {
    Add-PrerequisiteCheck -Name 'Host architecture' -Status 'PASS' -Message '64-bit operating system and 64-bit PowerShell process detected.'
} else {
    Add-PrerequisiteCheck -Name 'Host architecture' -Status 'FAIL' -Message 'A 64-bit Windows operating system and 64-bit PowerShell process are required.' -Remediation 'Launch the 64-bit Windows PowerShell executable and rerun the build.'
}

if ($PSVersionTable.PSVersion -ge [Version]'5.1') {
    Add-PrerequisiteCheck -Name 'PowerShell version' -Status 'PASS' -Message ("PowerShell {0} detected." -f $PSVersionTable.PSVersion)
} else {
    Add-PrerequisiteCheck -Name 'PowerShell version' -Status 'FAIL' -Message ("PowerShell {0} is too old." -f $PSVersionTable.PSVersion) -Remediation 'Install or use Windows PowerShell 5.1 or PowerShell 7 x64.'
}

$requiredFiles = @(
    'DefenderOS.sln',
    'global.json',
    'Directory.Build.props',
    'src\Defender.Boot\Defender.Boot.csproj',
    'src\Defender.Kernel\Defender.Kernel.csproj',
    'tools\Defender.KernelPacker\Defender.KernelPacker.csproj',
    'tools\Defender.PEValidator\Defender.PEValidator.csproj',
    'build\Initialize-BuildEnvironment.ps1',
    'build\Enter-DeveloperShell.ps1'
)
if ($RequireBrowser) {
    $requiredFiles += @(
        'tools\Defender.BrowserBroker\Defender.BrowserBroker.csproj',
        'build\Build-BrowserBroker.ps1',
        'build\Import-HostBrowserRuntime.ps1'
    )
}
$missingFiles = @()
foreach ($relativePath in $requiredFiles) {
    $fullPath = Join-Path $root $relativePath
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { $missingFiles += $relativePath }
}
if ($missingFiles.Count -eq 0) {
    Add-PrerequisiteCheck -Name 'Repository build graph' -Status 'PASS' -Message ("All {0} required build files are present." -f $requiredFiles.Count)
} else {
    Add-PrerequisiteCheck -Name 'Repository build graph' -Status 'FAIL' -Message ("Missing required files: {0}" -f ($missingFiles -join ', ')) -Remediation 'Restore the missing files from the production source package before building.'
}

try {
    $probeDirectory = Join-Path $root '.defender-write-probe'
    New-Item -ItemType Directory -Force -Path $probeDirectory | Out-Null
    $probeFile = Join-Path $probeDirectory ([Guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($probeFile, 'ok')
    Remove-Item -LiteralPath $probeDirectory -Recurse -Force
    Add-PrerequisiteCheck -Name 'Repository write access' -Status 'PASS' -Message 'The source and artifact root is writable.'
} catch {
    Add-PrerequisiteCheck -Name 'Repository write access' -Status 'FAIL' -Message $_.Exception.Message -Remediation 'Move the source tree to a writable local folder and remove read-only or controlled-folder-access restrictions.'
}

$rootLength = ([IO.Path]::GetFullPath($root)).Length
if ($rootLength -le 100) {
    Add-PrerequisiteCheck -Name 'Build path length' -Status 'PASS' -Message ("Source root length is {0} characters." -f $rootLength)
} else {
    Add-PrerequisiteCheck -Name 'Build path length' -Status 'WARN' -Message ("Source root length is {0} characters and can cause legacy toolchain path failures." -f $rootLength) -Remediation 'Use a short local path such as C:\src\DefenderOS.'
}

$driveRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($root))
try {
    $drive = New-Object IO.DriveInfo -ArgumentList $driveRoot
    $minimumFree = if ($RequireVhdx) { 12GB } else { 6GB }
    if ($drive.AvailableFreeSpace -ge $minimumFree) {
        Add-PrerequisiteCheck -Name 'Free disk space' -Status 'PASS' -Message ("{0:N1} GB free on {1}." -f ($drive.AvailableFreeSpace / 1GB), $driveRoot)
    } else {
        Add-PrerequisiteCheck -Name 'Free disk space' -Status 'FAIL' -Message ("Only {0:N1} GB free on {1}." -f ($drive.AvailableFreeSpace / 1GB), $driveRoot) -Remediation ("Free at least {0} GB before building." -f [Math]::Ceiling($minimumFree / 1GB))
    }
} catch {
    Add-PrerequisiteCheck -Name 'Free disk space' -Status 'WARN' -Message ('Unable to determine free disk space: ' + $_.Exception.Message)
}

$dotnet = Join-Path $root '.dotnet\dotnet.exe'
$expectedSdkVersion = '7.0.410'
if (Test-Path -LiteralPath $dotnet -PathType Leaf) {
    try {
        $sdkProbe = Invoke-DefenderDotNetSdkProbe -Executable $dotnet -WorkingDirectory $root
        $sdkMatches = [string]::Equals(
            [string]$sdkProbe.Version,
            $expectedSdkVersion,
            [StringComparison]::Ordinal
        )

        if ($sdkProbe.ExitCode -ne 0) {
            $diagnostic = if ([string]::IsNullOrWhiteSpace($sdkProbe.Output)) { 'No output was produced.' } else { $sdkProbe.Output }
            Add-PrerequisiteCheck -Name '.NET SDK' -Status 'FAIL' -Message ("The local SDK exited with code {0}: {1}" -f $sdkProbe.ExitCode, $diagnostic) -Remediation 'Remove the damaged .dotnet directory and rerun build\Install-Toolchain.ps1.'
        } elseif ($sdkMatches) {
            Add-PrerequisiteCheck -Name '.NET SDK' -Status 'PASS' -Message ("Isolated .NET SDK {0} is installed and executable (process-v2 probe)." -f $expectedSdkVersion)
            Add-PrerequisiteCheck -Name '.NET lifecycle' -Status 'WARN' -Message '.NET 7 is end-of-life; this exact SDK remains pinned only to preserve the current NativeAOT build contract.' -Remediation 'Plan a controlled migration to a supported .NET LTS release after reproducing boot, linker, trimming, and NativeAOT compatibility tests.'
        } else {
            Add-PrerequisiteCheck -Name '.NET SDK' -Status 'FAIL' -Message ("Expected SDK {0}, found '{1}' using process-v2 probe. Raw output: {2}" -f $expectedSdkVersion, $sdkProbe.Version, $sdkProbe.Output) -Remediation ("Run build\Install-Toolchain.ps1 and verify global.json remains pinned to {0}." -f $expectedSdkVersion)
        }
    } catch {
        Add-PrerequisiteCheck -Name '.NET SDK' -Status 'FAIL' -Message ('The local SDK could not execute: ' + $_.Exception.Message) -Remediation 'Remove the damaged .dotnet directory and rerun build\Install-Toolchain.ps1.'
    }
} else {
    Add-PrerequisiteCheck -Name '.NET SDK' -Status 'FAIL' -Message ("Local SDK missing: {0}" -f $dotnet) -Remediation 'Run build\Install-Toolchain.ps1 from an elevated or writable PowerShell session.'
}

if ($RequireNativeAot -and $isWindows) {
    try {
        . (Join-Path $PSScriptRoot 'Enter-DeveloperShell.ps1')
        Add-PrerequisiteCheck -Name 'Visual Studio developer environment' -Status 'PASS' -Message ("VSINSTALLDIR={0}" -f $env:VSINSTALLDIR)
    } catch {
        Add-PrerequisiteCheck -Name 'Visual Studio developer environment' -Status 'FAIL' -Message $_.Exception.Message -Remediation 'Install Visual Studio 2022 Build Tools with Desktop development with C++, MSVC x64/x86 build tools, and a Windows 10/11 SDK.'
    }

    foreach ($tool in @('cl.exe','ml64.exe','link.exe','lib.exe')) {
        $command = Get-Command $tool -ErrorAction SilentlyContinue
        if ($null -ne $command) {
            Add-PrerequisiteCheck -Name ("Native tool: {0}" -f $tool) -Status 'PASS' -Message $command.Source
        } else {
            Add-PrerequisiteCheck -Name ("Native tool: {0}" -f $tool) -Status 'FAIL' -Message ("{0} was not found after loading the developer environment." -f $tool) -Remediation 'Repair the Visual Studio C++ x64 toolchain installation.'
        }
    }
    $dumpbin = Get-Command 'dumpbin.exe' -ErrorAction SilentlyContinue
    if ($null -ne $dumpbin) {
        Add-PrerequisiteCheck -Name 'Native tool: dumpbin.exe' -Status 'PASS' -Message $dumpbin.Source
    } else {
        Add-PrerequisiteCheck -Name 'Native tool: dumpbin.exe' -Status 'WARN' -Message 'dumpbin.exe is unavailable; optional PE diagnostics will be skipped.' -Remediation 'Install the Visual Studio C++ tools to enable detailed PE header/import diagnostics.'
    }

    foreach ($library in @('kernel32.lib','libcmt.lib')) {
        $path = Find-LibraryOnPath -Name $library
        if ($null -ne $path) {
            Add-PrerequisiteCheck -Name ("Native library: {0}" -f $library) -Status 'PASS' -Message $path
        } else {
            Add-PrerequisiteCheck -Name ("Native library: {0}" -f $library) -Status 'FAIL' -Message ("{0} was not found through LIB." -f $library) -Remediation 'Install/repair the Windows SDK and MSVC static runtime libraries, then use a matching x64 developer shell.'
        }
    }
}

if ($RequireBrowser) {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        Add-PrerequisiteCheck -Name 'ZIP support' -Status 'PASS' -Message 'System.IO.Compression.FileSystem is available for validated browser-runtime extraction.'
    } catch {
        Add-PrerequisiteCheck -Name 'ZIP support' -Status 'FAIL' -Message $_.Exception.Message -Remediation 'Repair the .NET Framework/PowerShell installation.'
    }

    if (Test-CommandAvailable -Name 'Get-AuthenticodeSignature') {
        Add-PrerequisiteCheck -Name 'Authenticode inspection' -Status 'PASS' -Message 'Get-AuthenticodeSignature is available for supplemental browser-binary inspection.'
    } else {
        Add-PrerequisiteCheck -Name 'Authenticode inspection' -Status 'WARN' -Message 'Get-AuthenticodeSignature is unavailable; browser trust will rely on exact Chrome for Testing metadata plus Google Cloud Storage object checksum verification.' -Remediation 'Use Windows PowerShell 5.1 or PowerShell 7 with Microsoft.PowerShell.Security to record supplemental signature evidence.'
    }
}

if ($RequireVhdx) {
    if (Test-IsAdministrator) {
        Add-PrerequisiteCheck -Name 'Administrator elevation' -Status 'PASS' -Message 'The current process is elevated for VHDX creation and mounting.'
    } else {
        Add-PrerequisiteCheck -Name 'Administrator elevation' -Status 'FAIL' -Message 'VHDX creation/mounting requires an elevated PowerShell session.' -Remediation 'Start PowerShell with Run as administrator.'
    }

    if (Test-CommandAvailable -Name 'New-VHD') {
        Add-PrerequisiteCheck -Name 'VHDX creation' -Status 'PASS' -Message 'Hyper-V New-VHD is available.'
    } elseif (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\diskpart.exe') -PathType Leaf) {
        Add-PrerequisiteCheck -Name 'VHDX creation' -Status 'PASS' -Message 'diskpart.exe fallback is available.'
    } else {
        Add-PrerequisiteCheck -Name 'VHDX creation' -Status 'FAIL' -Message 'Neither New-VHD nor diskpart.exe is available.' -Remediation 'Enable Hyper-V PowerShell tools or repair the Windows storage-management components.'
    }

    if ((Test-CommandAvailable -Name 'Mount-DiskImage') -and (Test-CommandAvailable -Name 'Dismount-DiskImage')) {
        Add-PrerequisiteCheck -Name 'VHDX mounting' -Status 'PASS' -Message 'Mount-DiskImage and Dismount-DiskImage are available.'
    } else {
        Add-PrerequisiteCheck -Name 'VHDX mounting' -Status 'WARN' -Message 'Storage cmdlets are unavailable; the build will rely on diskpart fallback paths.' -Remediation 'Enable the Windows Storage module for more reliable image lifecycle management.'
    }
}

if ($RequireQemu) {
    $qemu = Resolve-QemuExecutable
    if ($null -ne $qemu) {
        Add-PrerequisiteCheck -Name 'QEMU' -Status 'PASS' -Message $qemu
        $ovmf = Resolve-OvmfFirmware -QemuExecutable $qemu
        if ($null -ne $ovmf) {
            Add-PrerequisiteCheck -Name 'OVMF/EDK2 firmware' -Status 'PASS' -Message $ovmf
        } else {
            Add-PrerequisiteCheck -Name 'OVMF/EDK2 firmware' -Status 'FAIL' -Message 'QEMU was found, but compatible x86-64 UEFI firmware was not found beside it.' -Remediation 'Install a QEMU Windows package that includes EDK2/OVMF firmware.'
        }
    } else {
        Add-PrerequisiteCheck -Name 'QEMU' -Status 'FAIL' -Message 'qemu-system-x86_64.exe was not found.' -Remediation 'Install QEMU in its default Windows location or add it to PATH.'
    }
}

if ($RequireRuntimeProviders) {
    foreach ($tool in @('python3','bash','cc','ar')) {
        if (Test-CommandAvailable -Name $tool) {
            Add-PrerequisiteCheck -Name ("Runtime-provider tool: {0}" -f $tool) -Status 'PASS' -Message ((Get-Command $tool).Source)
        } else {
            Add-PrerequisiteCheck -Name ("Runtime-provider tool: {0}" -f $tool) -Status 'FAIL' -Message ("{0} was not found." -f $tool) -Remediation 'Use a Linux/WSL build environment with Python 3, Bash, a C compiler, and binutils installed.'
        }
    }
}

# Materialize the generic list before array operations and JSON serialization.
# Windows PowerShell 5.1 can throw System.ArgumentException ('Argument types do not match')
# when a List[object] is wrapped directly in an array-subexpression such as @($checks).
$checkArray = $checks.ToArray()
$failureCount = @($checkArray | Where-Object { $_.status -eq 'FAIL' }).Count
$warningCount = @($checkArray | Where-Object { $_.status -eq 'WARN' }).Count
$passCount = @($checkArray | Where-Object { $_.status -eq 'PASS' }).Count
$report = [ordered]@{
    schema = 'defenderos-build-prerequisites-v1'
    generated_utc = [DateTime]::UtcNow.ToString('o')
    source_root = [IO.Path]::GetFullPath($root)
    requested = [ordered]@{
        native_aot = [bool]$RequireNativeAot
        browser = [bool]$RequireBrowser
        vhdx = [bool]$RequireVhdx
        qemu = [bool]$RequireQemu
        runtime_providers = [bool]$RequireRuntimeProviders
    }
    summary = [ordered]@{
        passed = $passCount
        warnings = $warningCount
        failures = $failureCount
        ready = $failureCount -eq 0
    }
    checks = $checkArray
}

if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $root 'artifacts\reports\build-prerequisites.json'
} else {
    $ReportPath = [IO.Path]::GetFullPath($ReportPath)
}
$reportDirectory = Split-Path -Parent $ReportPath
New-Item -ItemType Directory -Force -Path $reportDirectory | Out-Null
$temporaryReport = $ReportPath + '.new'
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporaryReport -Encoding UTF8
Move-Item -LiteralPath $temporaryReport -Destination $ReportPath -Force

Write-Host ''
Write-Host 'Fusion OS build prerequisite results' -ForegroundColor Cyan
foreach ($check in $checkArray) {
    $color = if ($check.status -eq 'PASS') { 'Green' } elseif ($check.status -eq 'WARN') { 'Yellow' } else { 'Red' }
    Write-Host ("[{0}] {1}: {2}" -f $check.status, $check.name, $check.message) -ForegroundColor $color
    if (-not [string]::IsNullOrWhiteSpace($check.remediation) -and $check.status -ne 'PASS') {
        Write-Host ('       Action: ' + $check.remediation) -ForegroundColor DarkYellow
    }
}
Write-Host ("Summary: {0} passed, {1} warning(s), {2} failure(s)." -f $passCount, $warningCount, $failureCount)
Write-Host ("Report : {0}" -f $ReportPath)

if ($failureCount -gt 0 -and $ThrowOnFailure) {
    throw ("Fusion OS build prerequisites failed ({0} blocking issue(s)). Review {1}." -f $failureCount, $ReportPath)
}

Write-Output $ReportPath
