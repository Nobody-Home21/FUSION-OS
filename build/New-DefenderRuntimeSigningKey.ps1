[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'artifacts\DefenderOS-TrustKey.bin'),
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$fullPath = [IO.Path]::GetFullPath($OutputPath)
if ((Test-Path -LiteralPath $fullPath -PathType Leaf) -and -not $Force) {
    throw "A trust key already exists at $fullPath. Use -Force only when intentionally rotating the key; existing packages and disks will no longer match."
}

$directory = Split-Path -Parent $fullPath
if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}

$key = New-Object byte[] 32
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $random.GetBytes($key)
}
finally {
    $random.Dispose()
}

if ($PSCmdlet.ShouldProcess($fullPath, 'Create Fusion OS 32-byte runtime/package trust key')) {
    $temporaryPath = $fullPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllBytes($temporaryPath, $key)
        if (Test-Path -LiteralPath $fullPath) {
            Remove-Item -LiteralPath $fullPath -Force
        }
        Move-Item -LiteralPath $temporaryPath -Destination $fullPath
    }
    finally {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Fusion OS trust key created: $fullPath"
Write-Host 'Use the same file with Build-FirstBoot.ps1 -TrustKeyPath and set DEFENDER_RUNTIME_PACKAGE_KEY_FILE before packaging compatibility providers.'
Write-Warning 'This symmetric key can authenticate packages. Store it as a release secret and never include it in a source or customer archive.'
$fullPath
