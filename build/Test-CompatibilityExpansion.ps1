[CmdletBinding()]
param(
    [string]$RuntimeImage = (Join-Path $PSScriptRoot '..\artifacts\universal-runtime\image'),
    [switch]$ThrowOnFailure
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($RuntimeImage)
$required = @(
 'SYSTEM\SVC\WINRT.DEXE','SYSTEM\SVC\MSIRUN.DEXE','SYSTEM\SVC\LINUXRT.DEXE',
 'SYSTEM\SVC\ANDROID.DEXE','SYSTEM\SVC\DARWIN.DEXE','SYSTEM\SVC\GUIRT.DEXE',
 'SYSTEM\SVC\AUDIOD.DEXE','SYSTEM\SVC\CAMERAD.DEXE','SYSTEM\SVC\USBD.DEXE',
 'SYSTEM\SVC\IDENTITYD.DEXE','SYSTEM\SVC\GPUCLI.DEXE','SYSTEM\SVC\AUDIOCLI.DEXE',
 'SYSTEM\SVC\CAMERACLI.DEXE','SYSTEM\SVC\USBCLI.DEXE','SYSTEM\SVC\DOMAINCLI.DEXE',
 'SYSTEM\RUNTIME\runtime-manifest.json','SYSTEM\RUNTIME\runtime-manifest.sha256',
 'SYSTEM\RUNTIME\LINUX\etc\nsswitch.conf','SYSTEM\RUNTIME\LINUX\etc\pam.d\common-auth',
 'SYSTEM\RUNTIME\LINUX\etc\sssd\sssd.conf','SYSTEM\RUNTIME\LINUX\etc\usbguard\rules.conf'
)
$failures = [Collections.Generic.List[string]]::new()
foreach ($relative in $required) {
  $path = Join-Path $root $relative
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $failures.Add("Missing: $relative") }
}
$manifestPath = Join-Path $root 'SYSTEM\RUNTIME\runtime-manifest.json'
if (Test-Path -LiteralPath $manifestPath) {
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  $expected = @('windows','android','darwin','desktop','gpu','audio','camera','usb','enterprise','printing')
  foreach ($component in $expected) { if ($manifest.components -notcontains $component) { $failures.Add("Manifest component missing: $component") } }
}
if ($failures.Count) {
  $message = "Fusion OS 0.61 compatibility expansion validation failed:`n - " + ($failures -join "`n - ")
  if ($ThrowOnFailure) { throw $message }
  Write-Error $message
  exit 1
}
Write-Host 'Fusion OS 0.61 compatibility expansion validation passed.' -ForegroundColor Green
Write-Host "Runtime image: $root"
