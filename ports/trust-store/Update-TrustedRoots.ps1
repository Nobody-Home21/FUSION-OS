[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BundlePath,
    [ValidateSet('Debian-ca-certificates','Ubuntu-ca-certificates','curl-ca-bundle','Mozilla-NSS')]
    [string]$SourcePackage = 'curl-ca-bundle',
    [Parameter(Mandatory)][string]$SourceVersion,
    [Parameter(Mandatory)][string]$SourceRevision
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$python = Get-Command python3 -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command python -ErrorAction Stop }
$runtime = Join-Path $root 'ports\prebuilt\tls-runtime'
$generated = Join-Path $root 'src\Defender.Kernel\TrustedRootStore.Generated.cs'
& $python.Source (Join-Path $root 'tools\update_trusted_roots.py') `
    --bundle (Resolve-Path -LiteralPath $BundlePath).Path `
    --runtime-dir $runtime `
    --generated-cs $generated `
    --source-package $SourcePackage `
    --source-version $SourceVersion `
    --source-revision $SourceRevision
if ($LASTEXITCODE -ne 0) { throw 'Trusted-root generation failed.' }
Write-Host 'Trusted roots regenerated. Rebuild the installed VHDX to activate the new hash-pinned bundle.'
