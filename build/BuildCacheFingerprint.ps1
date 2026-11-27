# Shared, fail-closed source and output fingerprints for incremental DefenderOS builds.
# Compatible with Windows PowerShell 5.1 and PowerShell 7.
Set-StrictMode -Version Latest

function Get-DefenderBuildFingerprint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Root,
        [Parameter(Mandatory=$true)][ValidateSet('BootKernel','BrowserBroker','DefenderBasic')][string]$Component,
        [Parameter(Mandatory=$true)][ValidateSet('Debug','Release')][string]$Configuration
    )
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    $inputs = if ($Component -eq 'BootKernel') {
        @('src/Defender.Kernel', 'src/Defender.Boot', 'tools/Defender.KernelPacker',
          'tools/Defender.PEValidator', 'Directory.Build.props',
          'build/Build-FirstBoot.ps1', 'build/BuildCacheFingerprint.ps1')
    } elseif ($Component -eq 'DefenderBasic') {
        @('tools/Defender.Basic.Compiler', 'tools/Defender.Basic.Studio',
          'ports/defender-basic-runtime', 'ports/native-runtime/include',
          'templates/DefenderBasic', 'build/Build-DefenderBasic.ps1',
          'build/Build-DefenderBasicNative.sh', 'build/Validate-DefenderBasic.py',
          'build/BuildCacheFingerprint.ps1', 'DEFENDER-BASIC-STUDIO.md',
          'Directory.Build.props')
    } else {
        @('tools/Defender.BrowserBroker', 'Directory.Build.props',
          'build/Build-BrowserBroker.ps1', 'build/BuildCacheFingerprint.ps1')
    }
    $files = New-Object 'System.Collections.Generic.List[string]'
    foreach ($relative in $inputs) {
        $candidate = Join-Path $rootPath ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            [void]$files.Add($candidate)
        } elseif (Test-Path -LiteralPath $candidate -PathType Container) {
            foreach ($file in Get-ChildItem -LiteralPath $candidate -Recurse -File) {
                if ($file.FullName -match '[\\/](bin|obj|\.git)[\\/]') { continue }
                [void]$files.Add($file.FullName)
            }
        } else {
            throw "Incremental fingerprint source is missing: $candidate"
        }
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    [void]$lines.Add("defenderos-incremental-input-v1|$Component|$Configuration")
    foreach ($file in @($files | Sort-Object)) {
        $normalized = $file.Substring($rootPath.Length).TrimStart('\','/').Replace('\','/')
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
        [void]$lines.Add("$normalized|$hash")
    }
    $payload = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($payload))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Save-DefenderBuildStamp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Root,
        [Parameter(Mandatory=$true)][string]$StampPath,
        [Parameter(Mandatory=$true)][ValidateSet('BootKernel','BrowserBroker','DefenderBasic')][string]$Component,
        [Parameter(Mandatory=$true)][ValidateSet('Debug','Release')][string]$Configuration,
        [string]$BuildVariant = '',
        [Parameter(Mandatory=$true)][string[]]$OutputPaths
    )
    $digest = Get-DefenderBuildFingerprint -Root $Root -Component $Component -Configuration $Configuration
    $outputRecords = @()
    foreach ($path in $OutputPaths) {
        $full = [IO.Path]::GetFullPath($path)
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "Cannot stamp absent build output: $full" }
        $outputRecords += [ordered]@{
            path = $full
            bytes = [int64](Get-Item -LiteralPath $full).Length
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash.ToLowerInvariant()
        }
    }
    $record = [ordered]@{
        schema = 'defenderos-incremental-build-stamp-v1'
        component = $Component
        configuration = $Configuration
        build_variant = $BuildVariant
        source_sha256 = $digest
        outputs = $outputRecords
    }
    $parent = Split-Path -Parent $StampPath
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    $temp = $StampPath + '.new'
    try {
        $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temp -Encoding UTF8
        Move-Item -LiteralPath $temp -Destination $StampPath -Force
    } finally { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
}

function Test-DefenderBuildStamp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Root,
        [Parameter(Mandatory=$true)][string]$StampPath,
        [Parameter(Mandatory=$true)][ValidateSet('BootKernel','BrowserBroker','DefenderBasic')][string]$Component,
        [Parameter(Mandatory=$true)][ValidateSet('Debug','Release')][string]$Configuration,
        [string]$BuildVariant = ''
    )
    if (-not (Test-Path -LiteralPath $StampPath -PathType Leaf)) { return $false }
    try {
        $record = Get-Content -LiteralPath $StampPath -Raw | ConvertFrom-Json
        if ($record.schema -cne 'defenderos-incremental-build-stamp-v1' -or
            $record.component -cne $Component -or $record.configuration -cne $Configuration -or
            [string]$record.build_variant -cne $BuildVariant -or
            $record.source_sha256 -cne (Get-DefenderBuildFingerprint -Root $Root -Component $Component -Configuration $Configuration)) {
            return $false
        }
        if (@($record.outputs).Count -lt 1) { return $false }
        foreach ($output in @($record.outputs)) {
            $path = [string]$output.path
            $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar
            if (-not ([IO.Path]::GetFullPath($path).StartsWith($rootFull,[StringComparison]::OrdinalIgnoreCase))) { return $false }
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
            $file = Get-Item -LiteralPath $path
            if ($file.Length -ne [int64]$output.bytes -or
                (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() -cne [string]$output.sha256) {
                return $false
            }
        }
        return $true
    } catch {
        Write-Verbose "Incremental stamp invalid, rebuilding: $($_.Exception.Message)"
        return $false
    }
}
