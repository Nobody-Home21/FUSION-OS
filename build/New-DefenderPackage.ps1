[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InputExecutable,

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$')]
    [string]$PackageId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z._+-]{0,22}$')]
    [string]$Version,

    [string[]]$Dependencies = @(),

    [string]$TrustKeyPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
if (-not $TrustKeyPath) {
    $TrustKeyPath = Join-Path $root 'artifacts\DefenderOS-TrustKey.bin'
}

$inputFullPath = [IO.Path]::GetFullPath($InputExecutable)
$outputFullPath = [IO.Path]::GetFullPath($OutputPath)
$keyFullPath = [IO.Path]::GetFullPath($TrustKeyPath)

if (-not (Test-Path -LiteralPath $keyFullPath -PathType Leaf)) {
    throw "Fusion OS trust key not found: $keyFullPath. Build the VHDX first or provide -TrustKeyPath."
}

$payload = [IO.File]::ReadAllBytes($inputFullPath)
if ($payload.Length -lt 64) { throw 'Input executable is too small to be a valid ELF64 image.' }
if ($payload[0] -ne 0x7F -or $payload[1] -ne [byte][char]'E' -or
    $payload[2] -ne [byte][char]'L' -or $payload[3] -ne [byte][char]'F') {
    throw 'Input executable is not ELF.'
}
if ($payload[4] -ne 2 -or $payload[5] -ne 1 -or $payload[6] -ne 1) {
    throw 'Input executable must be little-endian ELF64 version 1.'
}
if ($payload[7] -ne 0xDF -or $payload[8] -ne 1) {
    throw 'Input executable does not carry the Fusion OS OSABI 0xDF / ABI version 1 marker.'
}
$machine = [BitConverter]::ToUInt16($payload, 18)
$type = [BitConverter]::ToUInt16($payload, 16)
if ($machine -ne 0x3E -or ($type -ne 2 -and $type -ne 3)) {
    throw 'Input executable must be x86-64 ET_EXEC or ET_DYN.'
}
if ($payload.Length -gt 67108864) { throw 'DPK2 payload exceeds the 64 MiB kernel package limit.' }

$normalizedDependencies = @()
foreach ($dependency in $Dependencies) {
    if ($dependency -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$') {
        throw "Invalid dependency identifier: $dependency"
    }
    $normalizedDependencies += $dependency.ToUpperInvariant()
}

$dependencyText = $normalizedDependencies -join ','
if ([Text.Encoding]::ASCII.GetByteCount($dependencyText) -gt 64) { throw 'The DPK2 dependency field exceeds the 64-byte kernel limit.' }
$manifestText = "ID=$($PackageId.ToUpperInvariant())`r`nVERSION=$Version`r`nDEPENDS=$dependencyText`r`n"
$manifest = [Text.Encoding]::ASCII.GetBytes($manifestText)
if ($manifest.Length -gt 2048) { throw 'Manifest exceeds the 2048-byte DPK2 limit.' }

$headerSize = 256
$payloadOffset = [int](($headerSize + $manifest.Length + 15) -band -16)
$totalSize = $payloadOffset + $payload.Length
$package = New-Object byte[] $totalSize
$package[0] = [byte][char]'D'; $package[1] = [byte][char]'P'; $package[2] = [byte][char]'K'; $package[3] = [byte][char]'2'
[Array]::Copy([BitConverter]::GetBytes([uint16]2), 0, $package, 4, 2)
[Array]::Copy([BitConverter]::GetBytes([uint16]$headerSize), 0, $package, 6, 2)
[Array]::Copy([BitConverter]::GetBytes([uint32]$totalSize), 0, $package, 8, 4)
[Array]::Copy([BitConverter]::GetBytes([uint32]$manifest.Length), 0, $package, 12, 4)
[Array]::Copy([BitConverter]::GetBytes([uint32]$payload.Length), 0, $package, 16, 4)
[Array]::Copy([BitConverter]::GetBytes([uint32]1), 0, $package, 20, 4)
[Array]::Copy([BitConverter]::GetBytes([uint32]$payloadOffset), 0, $package, 24, 4)

$sha256 = [Security.Cryptography.SHA256]::Create()
try { $payloadHash = $sha256.ComputeHash($payload) } finally { $sha256.Dispose() }
[Array]::Copy($payloadHash, 0, $package, 32, 32)
[Array]::Copy($manifest, 0, $package, $headerSize, $manifest.Length)
[Array]::Copy($payload, 0, $package, $payloadOffset, $payload.Length)

$key = [IO.File]::ReadAllBytes($keyFullPath)
if ($key.Length -ne 32) { throw 'Fusion OS trust key must be exactly 32 bytes.' }
$hmac = [Security.Cryptography.HMACSHA256]::new($key)
try { $authentication = $hmac.ComputeHash($package) } finally { $hmac.Dispose() }
[Array]::Copy($authentication, 0, $package, 64, 32)

$outputDirectory = Split-Path -Parent $outputFullPath
if ($outputDirectory) { New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null }
[IO.File]::WriteAllBytes($outputFullPath, $package)

Write-Host 'Fusion OS DPK2 package created:'
Write-Host "  Package: $outputFullPath"
Write-Host "  ID: $($PackageId.ToUpperInvariant())"
Write-Host "  Version: $Version"
Write-Host "  Payload bytes: $($payload.Length)"
Write-Host "  Dependencies: $($normalizedDependencies -join ',')"
