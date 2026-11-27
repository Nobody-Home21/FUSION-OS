# FUSION OS - opt in to a VMware VMXNET3 v1 compatibility test.
# Change only the selected powered-off VM's ethernetN.virtualDev value,
# retaining its MAC, connection status, controller, and other settings.
# This does not claim hardware validation or packet success.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$VmxPath,

    [ValidateRange(0, 15)]
    [int]$AdapterIndex = 0,

    [switch]$InspectOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$resolved = (Resolve-Path -LiteralPath $VmxPath -ErrorAction Stop).ProviderPath
if (-not $resolved.EndsWith('.vmx', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Only a VMware .vmx configuration file can be inspected or changed.'
}
if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
    throw 'VMware VMX configuration does not exist.'
}
$directory = Split-Path -Parent $resolved
if (-not $InspectOnly) {
    $locks = @(Get-ChildItem -LiteralPath $directory -Force -Filter '*.lck' -ErrorAction Stop)
    if ($locks.Count -gt 0) {
        throw 'VMware lock files/directories were found. Shut down the guest and close VMware before applying a NIC change; do not remove lock files manually.'
    }
}

$bytes = [System.IO.File]::ReadAllBytes($resolved)
$utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
$hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and
    $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
if ($hasBom) {
    $configuration = $utf8Strict.GetString($bytes, 3, $bytes.Length - 3)
} else {
    $configuration = $utf8Strict.GetString($bytes)
}

$prefix = 'ethernet' + $AdapterIndex.ToString([Globalization.CultureInfo]::InvariantCulture)
$key = $prefix + '.virtualDev'
$pattern = '(?im)^([ \t]*' + [regex]::Escape($key) + '[ \t]*=[ \t]*")([^"\r\n]+)("[ \t]*)$'
$matchList = [regex]::Matches($configuration, $pattern)
if ($matchList.Count -ne 1) {
    throw "Expected one $key setting, found $($matchList.Count). No changes made."
}
$current = $matchList[0].Groups[2].Value.ToLowerInvariant()
Write-Host "[FUSION OS] $key = $current"
if ($current -eq 'vmxnet3') {
    Write-Host '[FUSION OS] Already configured as VMXNET3. No change needed.'
    return
}
if ($current -ne 'e1000' -and $current -ne 'e1000e') {
    throw "The adapter is '$current', not Intel E1000/E1000E. No automatic change attempted."
}
if ($InspectOnly) {
    Write-Host '[FUSION OS] VMXNET3 hardware test available after rebuilding Phase 11. No changes made.'
    return
}

# Do not change MAC address, connection mode, other adapters, disk/controller
# settings, or anything outside the one virtualDev value.
$m = $matchList[0]
$start = $m.Groups[2].Index
$end = $start + $m.Groups[2].Length
$updated = $configuration.Substring(0, $start) + 'vmxnet3' + $configuration.Substring($end)
if ($updated -eq $configuration) { throw 'VMX update unexpectedly made no change.' }

$stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssfff', [Globalization.CultureInfo]::InvariantCulture)
$backup = $resolved + '.fusion-before-vmxnet3-' + $stamp + '.bak'
$temp = $resolved + '.fusion-edit-' + $stamp + '.tmp'
[System.IO.File]::Copy($resolved, $backup, $false)
try {
    $encoding = [System.Text.UTF8Encoding]::new($hasBom)
    [System.IO.File]::WriteAllBytes($temp, $encoding.GetBytes($updated))
    # Atomic NTFS replacement; any failure leaves the original and backup.
    [System.IO.File]::Replace($temp, $resolved, $null, $true)
} finally {
    if (Test-Path -LiteralPath $temp -PathType Leaf) {
        Remove-Item -LiteralPath $temp -Force
    }
}
Write-Host '[FUSION OS] Selected VMware adapter switched to VMXNET3 for Phase 11 testing.'
Write-Host "[FUSION OS] Backup: $backup"
Write-Host '[FUSION OS] Power on the VM; test the actual link, DHCP, DNS, and HTTPS. This does not fake device readiness.'
