[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [string]$StagePath = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = Join-Path $Root 'assets\boot\FusionSplash.dfs'
$sidecar = Join-Path $Root 'assets\boot\FusionSplash.dfs.sha256'
if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or
    -not (Test-Path -LiteralPath $sidecar -PathType Leaf)) {
    throw 'FUSION OS boot image or checksum sidecar is missing.'
}
$expected = ((Get-Content -LiteralPath $sidecar -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
if ($expected -notmatch '^[0-9a-f]{64}$') { throw 'FUSION OS splash checksum is invalid.' }
$actual = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -cne $expected) { throw 'FUSION OS splash checksum does not match the source asset.' }
$bytes = [IO.File]::ReadAllBytes($source)
if ($bytes.Length -ne 1572896 -or
    [BitConverter]::ToUInt64($bytes,0) -ne [uint64]0x3130474D49534644 -or
    [BitConverter]::ToUInt32($bytes,8) -ne 1 -or
    [BitConverter]::ToUInt32($bytes,12) -ne 32 -or
    [BitConverter]::ToUInt32($bytes,16) -ne 1024 -or
    [BitConverter]::ToUInt32($bytes,20) -ne 768 -or
    [BitConverter]::ToUInt32($bytes,24) -ne 1 -or
    [BitConverter]::ToUInt32($bytes,28) -ne 1572864) {
    throw 'FUSION OS boot image fails its strict DFSIMG01 RGB565 contract.'
}
$stagedUpdated = $false
if (-not [string]::IsNullOrWhiteSpace($StagePath)) {
    $target = [IO.Path]::GetFullPath($StagePath)
    $dir = Split-Path -Parent $target
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $validStaged = (Test-Path -LiteralPath $target -PathType Leaf) -and
        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $expected
    if (-not $validStaged) {
        $temp = "$target.new.$([Guid]::NewGuid().ToString('N'))"
        try {
            Copy-Item -LiteralPath $source -Destination $temp -ErrorAction Stop
            if ((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) {
                throw 'Staged FUSION OS splash became corrupted.'
            }
            if (Test-Path -LiteralPath $target -PathType Leaf) {
                [IO.File]::Replace($temp,$target,$null)
            } else {
                [IO.File]::Move($temp,$target)
            }
            $stagedUpdated = $true
        } finally {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        }
    }
}
[pscustomobject]@{ Source = $source; Sidecar = $sidecar; Sha256 = $expected; StagedUpdated = $stagedUpdated }
