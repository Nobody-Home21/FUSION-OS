[CmdletBinding()]
param(
    [string]$Destination = '',
    [ValidateSet('linux','open-vm-tools','all')]
    [string]$Reference = 'all'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $root 'artifacts\driver-reference-source'
}
$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'git is required to stage driver reference sources.'
}

$items = @(
    [pscustomobject]@{
        Name = 'linux'
        Url = 'https://github.com/torvalds/linux.git'
        Ref = 'v7.1.4'
        LicenseBoundary = 'GPL-2.0-only reference; never link or copy implementation code into Defender.Kernel'
    },
    [pscustomobject]@{
        Name = 'open-vm-tools'
        Url = 'https://github.com/vmware/open-vm-tools.git'
        Ref = 'stable-13.1.0'
        LicenseBoundary = 'LGPL/GPL components remain external and isolated'
    }
)

foreach ($item in $items) {
    if ($Reference -ne 'all' -and $Reference -ne $item.Name) { continue }
    $path = Join-Path $Destination $item.Name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    & git clone --filter=blob:none --no-checkout $item.Url $path
    if ($LASTEXITCODE -ne 0) { throw "Failed to clone $($item.Name)." }
    & git -C $path checkout --detach $item.Ref
    if ($LASTEXITCODE -ne 0) { throw "Failed to checkout $($item.Name) ref $($item.Ref)." }
    $commit = (& git -C $path rev-parse HEAD).Trim()
    [ordered]@{
        name = $item.Name
        repository = $item.Url
        ref = $item.Ref
        commit = $commit
        licenseBoundary = $item.LicenseBoundary
        stagedUtc = [DateTime]::UtcNow.ToString('o')
        activation = 'reference-only-not-linked'
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $path 'DEFENDER_SOURCE_PIN.json') -Encoding UTF8
    Write-Host "Staged reference $($item.Name) at $commit. No code was activated or linked."
}
