[CmdletBinding()]
param(
    [string]$Destination = "",
    [ValidateSet('ext4','ntfs','apfs','all')]
    [string]$Provider = 'all'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($Destination)) { $Destination = Join-Path $root 'artifacts\provider-source' }
$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is required to stage filesystem provider sources.' }

$items = @(
    [pscustomobject]@{ Name='ext4'; Url='https://github.com/tytso/e2fsprogs.git'; Ref='v1.47.4' },
    [pscustomobject]@{ Name='ntfs'; Url='https://github.com/tuxera/ntfs-3g.git'; Ref='2026.7.7' },
    [pscustomobject]@{ Name='apfs'; Url='https://github.com/linux-apfs/linux-apfs-rw.git'; Ref='0.3.17' }
)
foreach ($item in $items) {
    if ($Provider -ne 'all' -and $Provider -ne $item.Name) { continue }
    $path = Join-Path $Destination $item.Name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    & git clone --filter=blob:none --no-checkout $item.Url $path
    if ($LASTEXITCODE -ne 0) { throw "Failed to clone $($item.Name)." }
    & git -C $path checkout --detach $item.Ref
    if ($LASTEXITCODE -ne 0) { throw "Failed to checkout $($item.Name) ref $($item.Ref)." }
    $commit = (& git -C $path rev-parse HEAD).Trim()
    [ordered]@{ name=$item.Name; ref=$item.Ref; commit=$commit; stagedUtc=[DateTime]::UtcNow.ToString('o') } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $path 'DEFENDER_SOURCE_PIN.json') -Encoding UTF8
    Write-Host "Staged $($item.Name) at $commit. Source is not activated or linked into Defender.Kernel."
}
