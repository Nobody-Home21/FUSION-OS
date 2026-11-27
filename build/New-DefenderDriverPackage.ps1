[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InputPayload,

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{4}$')]
    [string]$VendorId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{4}$')]
    [string]$DeviceId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z._+-]{0,22}$')]
    [string]$Version,

    [string]$TrustKeyPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$packageId = "DRIVER-$($VendorId.ToUpperInvariant())-$($DeviceId.ToUpperInvariant())"
$builder = Join-Path $PSScriptRoot 'New-DefenderPackage.ps1'
if (-not (Test-Path -LiteralPath $builder -PathType Leaf)) {
    throw "DPK2 package builder not found: $builder"
}

$arguments = @{
    InputExecutable = $InputPayload
    OutputPath = $OutputPath
    PackageId = $packageId
    Version = $Version
}
if ($TrustKeyPath) { $arguments.TrustKeyPath = $TrustKeyPath }

& $builder @arguments
if ($LASTEXITCODE -ne 0) { throw 'Driver package creation failed.' }
Write-Host "Hardware binding: PCI\\VEN_$($VendorId.ToUpperInvariant())&DEV_$($DeviceId.ToUpperInvariant())"
Write-Warning 'v0.38 verifies and stages this DPK2 for trusted catalog integration; it does not dynamically load external kernel code.'
