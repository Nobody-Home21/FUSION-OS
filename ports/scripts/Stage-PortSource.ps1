[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ManifestPath,
    [Parameter(Mandatory)] [string]$SourceZip,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Fa-f0-9]{64}$')] [string]$ExpectedSha256,
    [Parameter(Mandatory)] [string]$Destination,
    [ValidateRange(1, 200000)] [int]$MaximumEntries = 50000,
    [ValidateRange(1, 8589934592)] [long]$MaximumExpandedBytes = 2147483648
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$manifestFull = [IO.Path]::GetFullPath($ManifestPath)
$sourceFull = [IO.Path]::GetFullPath($SourceZip)
$destinationFull = [IO.Path]::GetFullPath($Destination)
$rootFull = [IO.Path]::GetPathRoot($destinationFull)
if ($destinationFull -eq $rootFull) { throw 'Destination cannot be a filesystem root.' }
if ($destinationFull -eq $manifestFull -or $destinationFull -eq $sourceFull) {
    throw 'Destination must not overwrite the manifest or source archive.'
}
if (-not (Test-Path -LiteralPath $manifestFull -PathType Leaf)) { throw "Manifest not found: $manifestFull" }
if (-not (Test-Path -LiteralPath $sourceFull -PathType Leaf)) { throw "Source ZIP not found: $sourceFull" }
$manifest = Get-Content -LiteralPath $manifestFull -Raw | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace([string]$manifest.id)) { throw 'Manifest id is required.' }
$actual = (Get-FileHash -LiteralPath $sourceFull -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $ExpectedSha256.ToLowerInvariant()) { throw "Source SHA-256 mismatch. Expected $ExpectedSha256; actual $actual" }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$parent = Split-Path -Parent $destinationFull
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$temp = Join-Path $parent ('.stage-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $temp | Out-Null
try {
    $archive = [IO.Compression.ZipFile]::OpenRead($sourceFull)
    try {
        [int]$entryCount = 0
        [long]$expandedBytes = 0
        foreach ($entry in $archive.Entries) {
            $entryCount++
            if ($entryCount -gt $MaximumEntries) { throw "ZIP entry limit exceeded: $MaximumEntries" }
            if ($entry.Length -lt 0 -or $entry.Length -gt $MaximumExpandedBytes -or
                $expandedBytes -gt ($MaximumExpandedBytes - $entry.Length)) {
                throw "ZIP expanded-byte limit exceeded: $MaximumExpandedBytes"
            }
            $expandedBytes += $entry.Length
            $name = $entry.FullName.Replace('\\','/')
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $segments = $name.Split('/')
            if ($name.StartsWith('/') -or $name.StartsWith('//') -or $name.Contains(':') -or
                $segments -contains '..' -or $segments -contains '.') {
                throw "Unsafe ZIP path: $name"
            }
            # Reject Unix symlink entries. Following a staged link could escape
            # the checksum-locked tree during a later patch/build step.
            $unixType = (([int64]$entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixType -eq 0xA000) { throw "ZIP symbolic link is not permitted: $name" }
            $target = [IO.Path]::GetFullPath((Join-Path $temp $name))
            $tempPrefix = $temp.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
            if (-not $target.StartsWith($tempPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP path escaped staging root: $name"
            }
            if ($name.EndsWith('/')) { New-Item -ItemType Directory -Force -Path $target | Out-Null; continue }
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $false)
        }
    }
    finally { $archive.Dispose() }
    $lock = [ordered]@{
        schema = 1
        port_id = [string]$manifest.id
        manifest_sha256 = (Get-FileHash -LiteralPath $manifestFull -Algorithm SHA256).Hash.ToLowerInvariant()
        source_sha256 = $actual
        network_fetch_performed = $false
        maximum_entries = $MaximumEntries
        maximum_expanded_bytes = $MaximumExpandedBytes
    }
    $lock | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $temp 'PORT-LOCK.json') -Encoding UTF8
    Remove-Item -LiteralPath $destinationFull -Recurse -Force -ErrorAction SilentlyContinue
    Move-Item -LiteralPath $temp -Destination $destinationFull
    Write-Host "Staged $($manifest.id) at $destinationFull"
}
catch {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    throw
}
