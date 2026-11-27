[CmdletBinding()]
param(
    [string]$ResultsPath = '',
    [string]$OutputPath = '',
    [switch]$Initialize
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ResultsPath)) {
    $ResultsPath = Join-Path $root 'artifacts\certification\guest-results.json'
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $root 'artifacts\certification\release-verdict.json'
}
$required = @(
    'boot.desktop','browser.lifecycle','computer_name.persistence',
    'linux.dynamic_elf','windows.wine','windows.msi',
    'android.framework','android.apk','darwin.runtime','darwin.macho',
    'network.smb_client','network.smb_server','network.nfs_client','network.nfs_server',
    'network.ftp_client','network.ftp_server','network.afp','printing.ipp',
    'graphics.compositor','audio.pipewire','camera.pipeline','usb.policy',
    'identity.enterprise','ipc.parallel_demultiplexing','shutdown.reboot'
)
if ($Initialize) {
    $template = [ordered]@{
        schema='defenderos-runtime-certification-results-v1'
        image_sha256=''
        environment=[ordered]@{ hypervisor='QEMU'; firmware='OVMF'; architecture='x86_64' }
        tests=@($required | ForEach-Object { [ordered]@{ id=$_; status='pending'; evidence=''; notes='' } })
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ResultsPath) | Out-Null
    $template | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $ResultsPath -Encoding UTF8
    Write-Host "Certification template created: $ResultsPath"
    return
}
if (-not (Test-Path -LiteralPath $ResultsPath -PathType Leaf)) {
    throw "Runtime certification evidence is missing: $ResultsPath. Run with -Initialize to create the required template."
}
$data = Get-Content -LiteralPath $ResultsPath -Raw | ConvertFrom-Json
if ([string]$data.schema -ne 'defenderos-runtime-certification-results-v1') {
    throw "Unsupported runtime certification schema: $($data.schema)"
}
$indexed = @{}
foreach ($test in @($data.tests)) {
    $id = [string]$test.id
    if ([string]::IsNullOrWhiteSpace($id) -or $indexed.ContainsKey($id)) { throw "Invalid or duplicate certification test id: $id" }
    $indexed[$id] = $test
}
$failures = @()
foreach ($id in $required) {
    if (-not $indexed.ContainsKey($id)) { $failures += [ordered]@{ id=$id; reason='missing' }; continue }
    $record = $indexed[$id]
    if ([string]$record.status -ne 'pass') { $failures += [ordered]@{ id=$id; reason=('status=' + [string]$record.status) }; continue }
    if ([string]::IsNullOrWhiteSpace([string]$record.evidence)) { $failures += [ordered]@{ id=$id; reason='evidence-empty' } }
}
$verdict = [ordered]@{
    schema='defenderos-runtime-certification-verdict-v1'
    results_path=[IO.Path]::GetFullPath($ResultsPath)
    image_sha256=[string]$data.image_sha256
    required_tests=$required
    failures=$failures
    verdict=$(if ($failures.Count -eq 0) {'pass'} else {'fail'})
}
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputPath) | Out-Null
$verdict | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
if ($failures.Count -gt 0) { throw "Fusion OS runtime certification failed. Report: $OutputPath" }
Write-Host "Fusion OS runtime certification passed. Report: $OutputPath" -ForegroundColor Green
