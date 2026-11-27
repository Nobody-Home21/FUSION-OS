[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [Parameter(Position = 1)]
    [string]$OutputPath,

    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$inputPath = (Resolve-Path -LiteralPath $Path).Path
$bytes = [System.IO.File]::ReadAllBytes($inputPath)
if ($bytes.Length -lt 64) {
    throw 'Input is too small to be an ELF64 executable.'
}
if ($bytes[0] -ne 0x7F -or $bytes[1] -ne [byte][char]'E' -or
    $bytes[2] -ne [byte][char]'L' -or $bytes[3] -ne [byte][char]'F') {
    throw 'Input is not an ELF image.'
}
if ($bytes[4] -ne 2 -or $bytes[5] -ne 1 -or $bytes[6] -ne 1) {
    throw 'Only little-endian ELF64 version 1 images can become Fusion OS executables.'
}
$machine = [BitConverter]::ToUInt16($bytes, 18)
if ($machine -ne 0x003E) {
    throw ('Only x86-64 ELF images are supported. Machine=0x{0:X4}' -f $machine)
}
$elfType = [BitConverter]::ToUInt16($bytes, 16)
if ($elfType -ne 2 -and $elfType -ne 3) {
    throw ('Only ELF executable or position-independent shared-object images are supported. Type={0}' -f $elfType)
}

$alreadyMarked = $bytes[7] -eq 0xDF -and $bytes[8] -eq 1
if ($alreadyMarked -and -not $Force) {
    Write-Host 'The image already carries the Fusion OS ABI marker (OSABI 0xDF, ABI version 1).'
}
$bytes[7] = 0xDF
$bytes[8] = 1

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $directory = [System.IO.Path]::GetDirectoryName($inputPath)
    $name = [System.IO.Path]::GetFileNameWithoutExtension($inputPath)
    $OutputPath = [System.IO.Path]::Combine($directory, $name + '.DEXE')
}
$targetPath = [System.IO.Path]::GetFullPath($OutputPath)
if ((Test-Path -LiteralPath $targetPath) -and -not $Force -and
    -not [string]::Equals($targetPath, $inputPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw ('Output already exists: {0}. Use -Force to replace it.' -f $targetPath)
}

if ($PSCmdlet.ShouldProcess($targetPath, 'Write Fusion OS ABI-marked ELF executable')) {
    $targetDirectory = [System.IO.Path]::GetDirectoryName($targetPath)
    if (-not [string]::IsNullOrWhiteSpace($targetDirectory) -and
        -not (Test-Path -LiteralPath $targetDirectory)) {
        [System.IO.Directory]::CreateDirectory($targetDirectory) | Out-Null
    }
    $temporaryPath = $targetPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
    try {
        [System.IO.File]::WriteAllBytes($temporaryPath, $bytes)
        if (Test-Path -LiteralPath $targetPath) {
            Remove-Item -LiteralPath $targetPath -Force
        }
        Move-Item -LiteralPath $temporaryPath -Destination $targetPath
    }
    finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}

Write-Host ('Fusion OS executable: {0}' -f $targetPath)
Write-Host 'Identity: ELF64 x86-64, OSABI 0xDF, ABI version 1'
