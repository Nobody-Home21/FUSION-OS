[CmdletBinding()]
param(
    [string]$Destination = "",
    [string]$Ref = "v12.5.0"
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $root 'artifacts\bootloader-source\limine'
}
$Destination = [IO.Path]::GetFullPath($Destination)
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is required to stage Limine.' }
if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination) | Out-Null
& git clone --filter=blob:none --branch $Ref --single-branch https://github.com/Limine-Bootloader/Limine.git $Destination
if ($LASTEXITCODE -ne 0) { throw 'Limine clone failed.' }
$commit = (& git -C $Destination rev-parse HEAD).Trim()
[ordered]@{
    project = 'Limine'
    ref = $Ref
    commit = $commit
    license = 'BSD-2-Clause'
    stagedUtc = [DateTime]::UtcNow.ToString('o')
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Destination 'DEFENDER_SOURCE_PIN.json') -Encoding UTF8
Write-Host "Limine staged at commit $commit. It is not automatically trusted or installed."
