[CmdletBinding()]
param(
    [string]$WslDistribution = 'DefenderOS-Build',
    [string]$CacheDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')

$transportInfo = if (Get-Command 'Get-DefenderWslTransportInfo' -ErrorAction SilentlyContinue) {
    Get-DefenderWslTransportInfo
}
else {
    $null
}
if ($null -eq $transportInfo -or $transportInfo.Version -lt 7 -or $transportInfo.Mode -ne 'staged-script-utf8-lf-v7-self-healing-distro') {
    throw 'The installed WSLBuildCommon.ps1 is obsolete. Apply the Fusion OS 0.61 self-healing WSL distribution hotfix first.'
}

if ($WslDistribution -notmatch '^[0-9A-Za-z._-]{1,64}$') {
    throw "Unsafe WSL distribution name: $WslDistribution"
}
if ([string]::IsNullOrWhiteSpace($CacheDirectory)) {
    $root = Split-Path -Parent $PSScriptRoot
    $CacheDirectory = Join-Path $root '.cache\dependencies'
}
$CacheDirectory = [IO.Path]::GetFullPath($CacheDirectory)
$distributionInfo = Ensure-DefenderWslDistribution -Distribution $WslDistribution -CacheDirectory $CacheDirectory
if (-not (Test-Path -LiteralPath $distributionInfo.BackingStore -PathType Leaf)) {
    throw "The WSL distribution health check did not produce its expected backing store: $($distributionInfo.BackingStore)"
}

$missingDiskDiagnostic = @(
    "Failed to attach disk 'C:\DefenderOS\.cache\dependencies\wsl\DefenderOS-Build\ext4.vhdx' to WSL2",
    'Error code: Wsl/Service/CreateInstance/MountDisk/HCS/ERROR_PATH_NOT_FOUND'
)
if (-not (Test-DefenderWslRegistrationPathFailure -Output $missingDiskDiagnostic)) {
    throw 'The stale-registration detector did not recognize the WSL missing-backing-disk diagnostic.'
}

$probe = @'
set -eu
architecture="$(uname -m)"
values=(alpha "beta gamma" 'delta')
printf '%s\n%s\n%s\n%s\n' \
  'DEFENDER_WSL_STAGED_V7' \
  "$architecture" \
  "${values[0]}:${values[1]}:${values[2]}" \
  'quotes="preserved";parentheses=(preserved)'
'@

$result = Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $probe `
    -Description 'Validate Fusion OS PowerShell-to-WSL script transport'

$expected = @(
    'DEFENDER_WSL_STAGED_V7',
    'x86_64',
    'alpha:beta gamma:delta',
    'quotes="preserved";parentheses=(preserved)'
)
$actual = @($result.StandardOutput)
if ($actual.Count -ne $expected.Count) {
    throw ("WSL transport returned {0} lines; expected {1}. Output:`n{2}" -f `
        $actual.Count, $expected.Count, ($actual -join "`n"))
}
for ($index = 0; $index -lt $expected.Count; $index++) {
    if ([string]$actual[$index] -cne [string]$expected[$index]) {
        throw ("WSL transport mismatch at line {0}. Expected '{1}', received '{2}'." -f `
            ($index + 1), $expected[$index], $actual[$index])
    }
}

# Regression test: async CopyToAsync completion values must never escape onto
# the PowerShell success pipeline. In Windows PowerShell 5.1, unsuppressed
# GetAwaiter().GetResult() calls emit System.Threading.Tasks.VoidTaskResult.
$rawSilentNative = @(Invoke-DefenderProcessCapture -FilePath $env:ComSpec `
    -Arguments @('/d', '/s', '/c', 'exit 0') `
    -Description 'Validate async stream completion suppression')
if ($rawSilentNative.Count -ne 1) {
    $rawTypes = @($rawSilentNative | ForEach-Object {
        if ($null -eq $_) { '<null>' } else { $_.GetType().FullName }
    }) -join ', '
    throw ("Raw process capture emitted {0} pipeline objects instead of one. Types: {1}" -f `
        $rawSilentNative.Count, $rawTypes)
}
$rawSilentNativeResult = Assert-DefenderProcessCaptureResult -Result $rawSilentNative `
    -Description 'Validate async stream completion suppression'
if ($rawSilentNativeResult.ExitCode -ne 0) {
    throw 'Raw silent native-process capture returned a nonzero exit code.'
}

# Regression test: a successful command may produce no stdout and no stderr.
# This used to fail during parameter binding before the decoder could return an
# empty string.
$silentNative = Invoke-DefenderNativeCapture -FilePath $env:ComSpec `
    -Arguments @('/d', '/s', '/c', 'exit 0') `
    -Description 'Validate empty native stdout/stderr capture'
if ($silentNative.StandardOutput.Count -ne 0 -or $silentNative.StandardError.Count -ne 0) {
    throw 'Silent native-process capture unexpectedly produced output.'
}

$silentWsl = Invoke-DefenderWslCapture -Distribution $WslDistribution -Command 'set -eu; :' `
    -Description 'Validate empty WSL stdout/stderr capture'
if ($silentWsl.StandardOutput.Count -ne 0 -or $silentWsl.StandardError.Count -ne 0) {
    throw 'Silent WSL capture unexpectedly produced output.'
}

foreach ($capture in @($result, $rawSilentNativeResult, $silentNative, $silentWsl)) {
    if ($capture.PSObject.TypeNames -notcontains 'DefenderOS.ProcessCaptureResult' -or
        $null -eq $capture.PSObject.Properties['ExitCode']) {
        throw 'A capture did not satisfy the Fusion OS single-result process contract.'
    }
}

# Verify that accidental pipeline pollution is rejected at the wrapper boundary
# with a diagnostic instead of becoming a later .ExitCode PropertyNotFound error.
$pollutionRejected = $false
try {
    Assert-DefenderProcessCaptureResult -Result @('unexpected pipeline output', $silentNative) `
        -Description 'Validate process-result pollution rejection' | Out-Null
}
catch {
    if ($_.Exception.Message -like '*returned 2 pipeline objects*') {
        $pollutionRejected = $true
    }
    else {
        throw
    }
}
if (-not $pollutionRejected) {
    throw 'Process-result pipeline pollution was not rejected.'
}

Write-Host 'Fusion OS WSL script transport passed.' -ForegroundColor Green
Write-Host ("Distribution : {0}" -f $WslDistribution)
Write-Host ("Architecture : {0}" -f $actual[1])
Write-Host ("Transport    : {0}; private UTF-8/LF WSL script file; stdin closed during execution" -f $transportInfo.Mode)
