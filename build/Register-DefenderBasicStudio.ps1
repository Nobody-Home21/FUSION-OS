[CmdletBinding()]
param(
    [string]$StudioExecutable,
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($StudioExecutable)) {
    $StudioExecutable = Join-Path $root 'artifacts\defender-basic\host\studio\Defender.Basic.Studio.exe'
}
$StudioExecutable = [IO.Path]::GetFullPath($StudioExecutable)
$classes = 'HKCU:\Software\Classes'
$progId = 'DefenderOS.DefenderBasic.Project'
$extensions = @('.dbproj','.dbas','.dbblocks')

if ($Unregister) {
    foreach ($extension in $extensions) {
        $path = Join-Path $classes $extension
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    $programPath = Join-Path $classes $progId
    if (Test-Path -LiteralPath $programPath) { Remove-Item -LiteralPath $programPath -Recurse -Force }
    Write-Host 'Fusion Basic Studio file associations were removed.' -ForegroundColor Green
    return
}

if (-not (Test-Path -LiteralPath $StudioExecutable -PathType Leaf)) {
    throw "Fusion Basic Studio was not found: $StudioExecutable. Run build\Build-DefenderBasic.ps1 first."
}

foreach ($extension in $extensions) {
    $path = Join-Path $classes $extension
    New-Item -Path $path -Force | Out-Null
    Set-Item -LiteralPath $path -Value $progId
}
$programPath = Join-Path $classes $progId
$iconPath = Join-Path $programPath 'DefaultIcon'
$commandPath = Join-Path $programPath 'shell\open\command'
New-Item -Path $programPath -Force | Out-Null
Set-Item -LiteralPath $programPath -Value 'Fusion Basic Project'
New-Item -Path $iconPath -Force | Out-Null
Set-Item -LiteralPath $iconPath -Value ('"{0}",0' -f $StudioExecutable)
New-Item -Path $commandPath -Force | Out-Null
Set-Item -LiteralPath $commandPath -Value ('"{0}" "%1"' -f $StudioExecutable)
Write-Host ('Fusion Basic Studio file associations registered for the current user: {0}' -f ($extensions -join ', ')) -ForegroundColor Green
