[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackagePath,
    [ValidateSet('Debian','Ubuntu')][string]$Distribution = 'Debian',
    [Parameter(Mandatory)][string]$PackageVersion,
    [Parameter(Mandatory)][string]$PackageSha256
)
$ErrorActionPreference = 'Stop'
$package = (Resolve-Path -LiteralPath $PackagePath).Path
if ([IO.Path]::GetExtension($package) -ne '.deb') { throw 'Only Debian-format .deb packages are accepted.' }
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $package).Hash.ToLowerInvariant()
$expected = $PackageSha256.Trim().ToLowerInvariant()
if ($expected -notmatch '^[0-9a-f]{64}$' -or $actual -ne $expected) {
    throw "Package hash mismatch. Expected $expected, received $actual."
}
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$temp = Join-Path ([IO.Path]::GetTempPath()) ('defenderos-ca-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $ar = Get-Command ar -ErrorAction SilentlyContinue
    $seven = Get-Command 7z -ErrorAction SilentlyContinue
    if ($ar) {
        Push-Location $temp
        try { & $ar.Source x $package; if ($LASTEXITCODE -ne 0) { throw 'ar extraction failed.' } }
        finally { Pop-Location }
    } elseif ($seven) {
        & $seven.Source x "-o$temp" -y $package | Out-Null
        if ($LASTEXITCODE -ne 0) { throw '7-Zip package extraction failed.' }
    } else { throw 'Install GNU ar or 7-Zip to import a Linux ca-certificates package.' }

    $dataArchive = Get-ChildItem -LiteralPath $temp -File | Where-Object { $_.Name -like 'data.tar.*' } | Select-Object -First 1
    if (-not $dataArchive) { throw 'The package does not contain data.tar.*.' }
    $payload = Join-Path $temp 'payload'
    New-Item -ItemType Directory -Path $payload | Out-Null
    $tar = Get-Command tar -ErrorAction SilentlyContinue
    if ($tar) {
        & $tar.Source -xf $dataArchive.FullName -C $payload
        if ($LASTEXITCODE -ne 0) { throw 'Package payload extraction failed.' }
    } elseif ($seven) {
        & $seven.Source x "-o$payload" -y $dataArchive.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw '7-Zip payload extraction failed.' }
        $nested = Get-ChildItem -LiteralPath $payload -File -Filter '*.tar' | Select-Object -First 1
        if ($nested) { & $seven.Source x "-o$payload" -y $nested.FullName | Out-Null }
    } else { throw 'Install bsdtar/GNU tar or 7-Zip to extract the package payload.' }

    $bundle = Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object {
        $_.Name -eq 'ca-certificates.crt' -or $_.Name -eq 'ca-bundle.crt'
    } | Select-Object -First 1
    if (-not $bundle) {
        throw 'No generated CA bundle was found in the package. Build the package hooks in a Linux staging container, then pass the resulting PEM to Update-TrustedRoots.ps1.'
    }
    $source = if ($Distribution -eq 'Ubuntu') { 'Ubuntu-ca-certificates' } else { 'Debian-ca-certificates' }
    & (Join-Path $PSScriptRoot 'Update-TrustedRoots.ps1') `
        -BundlePath $bundle.FullName `
        -SourcePackage $source `
        -SourceVersion $PackageVersion `
        -SourceRevision "$Distribution ca-certificates package sha256:$expected"
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
