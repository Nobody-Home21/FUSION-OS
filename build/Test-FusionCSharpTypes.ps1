[CmdletBinding()]
param()

# Read-only, zero-restore source guard. Check the two freestanding NativeAOT
# projects for duplicate file-scope C# type names before a costly publish.
# Intentional partial-type declarations are allowed.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$projects = @('Defender.Kernel', 'Defender.Boot')
$declarationPattern = '(?m)^(?<modifiers>(?:(?:public|internal|private|protected|file|static|unsafe|partial|readonly|ref|sealed|abstract|new)\s+)*)(?<kind>class|struct|enum|interface|record)\s+(?<name>[A-Za-z_]\w*)\b'
$violations = [System.Collections.Generic.List[string]]::new()
$sourceCount = 0
$typeCount = 0

foreach ($project in $projects) {
    $sourceRoot = Join-Path $root (Join-Path 'src' $project)
    if (-not (Test-Path -LiteralPath $sourceRoot -PathType Container)) {
        throw "FUSION OS C# source directory is missing: $sourceRoot"
    }
    # C# identifiers are case-sensitive; use ordinal keys, unlike PowerShell's default hashtable.
    $seen = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($source in (Get-ChildItem -LiteralPath $sourceRoot -Filter '*.cs' -File -Recurse)) {
        # SDK-generated files in obj/bin are not part of the checked-in source.
        if ($source.FullName -match '[\\/](?:obj|bin)[\\/]') { continue }
        $sourceCount++
        $content = [IO.File]::ReadAllText($source.FullName)
        $declarationMatches = [regex]::Matches($content, $declarationPattern)
        $line = 1
        $previousOffset = 0
        foreach ($match in $declarationMatches) {
            $line += [regex]::Matches(
                $content.Substring($previousOffset, $match.Index - $previousOffset), "`n").Count
            $previousOffset = $match.Index
            $name = $match.Groups['name'].Value
            $typeCount++
            if (-not $seen.ContainsKey($name)) {
                $seen[$name] = [System.Collections.Generic.List[object]]::new()
            }
            [void]$seen[$name].Add([pscustomobject]@{
                File = $source.FullName
                Line = $line
                Kind = $match.Groups['kind'].Value
                Partial = [regex]::IsMatch($match.Groups['modifiers'].Value, '\bpartial\b')
            })
        }
    }
    foreach ($name in $seen.Keys) {
        $records = $seen[$name]
        if ($records.Count -lt 2) { continue }
        $allPartial = $true
        $kind = $records[0].Kind
        foreach ($record in $records) {
            if (-not $record.Partial -or $record.Kind -ne $kind) { $allPartial = $false; break }
        }
        if ($allPartial) { continue }
        $locations = ($records | ForEach-Object { '{0}:{1}' -f $_.File, $_.Line }) -join '; '
        [void]$violations.Add("$project has conflicting C# type '$name': $locations")
    }
}

# Freestanding kernel has no hosted NativeAOT garbage collector. A mutable
# static managed reference (notably string fields containing panic reasons)
# causes ILC to insert RhpAssignRef, which cannot be linked here. Preserve
# literals in the getter and keep only an enum/int failure code in static state.
$managedStaticPattern = '(?m)^\s*(?:(?:public|internal|protected|private|unsafe|new)\s+)*static\s+(?:(?:readonly|volatile)\s+)*(?:string|object)(?:\s*\[\s*\])?\s+[A-Za-z_]\w*\s*(?:=(?!>)|;)'
$kernelSourceRoot = Join-Path $root 'src\Defender.Kernel'
foreach ($source in (Get-ChildItem -LiteralPath $kernelSourceRoot -Filter '*.cs' -File -Recurse)) {
    if ($source.FullName -match '[\/](?:obj|bin)[\/]') { continue }
    $content = [IO.File]::ReadAllText($source.FullName)
    $bad = [regex]::Match($content, $managedStaticPattern)
    if ($bad.Success) {
        $lineNumber = [regex]::Matches($content.Substring(0, $bad.Index), "`n").Count + 1
        throw ("FUSION OS NoGC static-reference guard: {0}:{1} has a mutable managed reference field; use a value-type reason code and literal getter to avoid RhpAssignRef (LNK2001)." -f $source.FullName, $lineNumber)
    }
}

# Defender.Boot uses a deliberately minimal System.String with no this[int]
# indexer. Protect the installation-mode reader from CS0021 before invoking
# the expensive NativeAOT kernel / EFI publish pipeline.
$bootLoaderPath = Join-Path $root 'src\Defender.Boot\KernelLoader.cs'
$bootLoaderText = [IO.File]::ReadAllText($bootLoaderPath)
$start = $bootLoaderText.IndexOf('private static bool ReadInstallerMode(', [StringComparison]::Ordinal)
$next = $bootLoaderText.IndexOf('private static ulong ReadKernelPackage(', [StringComparison]::Ordinal)
if ($start -lt 0 -or $next -le $start) {
    throw 'FUSION OS freestanding boot preflight: ReadInstallerMode source contract is missing.'
} else {
    $reader = $bootLoaderText.Substring($start, $next - $start)
    if ([regex]::IsMatch($reader, '\bexpected\s*\[')) {
        throw 'FUSION OS freestanding boot preflight: ReadInstallerMode uses string indexing, but EFI System.String has no indexer (CS0021).'
    }
    if (-not [regex]::IsMatch($reader, 'fixed\s*\(\s*char\s*\*\s*expectedChars\s*=\s*expected\s*\)')) {
        throw 'FUSION OS freestanding boot preflight: MODE=INSTALL token must be compared through a pinned char pointer.'
    }
}

# EFI may add a boot-mode bit to the authenticated kernel package flags.
# Reject accidental drift between the loader's emitted BootInfo and the
# kernel's allowed-flag mask before NativeAOT or the one-click ISO cache gate.
$kernelSourcePath = Join-Path $root 'src\Defender.Kernel\DefenderKernel.cs'
$kernelSourceText = [IO.File]::ReadAllText($kernelSourcePath)
$loaderInstaller = [regex]::Match($bootLoaderText,
    'private\s+const\s+uint\s+KernelFlagInstallerSession\s*=\s*1U\s*<<\s*5\s*;')
$kernelInstaller = [regex]::Match($kernelSourceText,
    'private\s+const\s+ulong\s+KernelFlagInstallerSession\s*=\s*1UL\s*<<\s*5\s*;')
$allowedFlags = [regex]::Match($kernelSourceText,
    '(?s)private\s+const\s+ulong\s+KnownBootInfoFlags\s*=\s*(?<flags>.*?);')
$validator = [regex]::Match($kernelSourceText,
    '(?s)private\s+static\s+bool\s+ValidateBootInfo\s*\([^)]*\)\s*\{(?<body>.*?)\n\s*\}')
if (-not $loaderInstaller.Success -or -not $kernelInstaller.Success -or
    -not $allowedFlags.Success -or
    -not $allowedFlags.Groups['flags'].Value.Contains('KernelFlagInstallerSession') -or
    -not $validator.Success -or
    -not $validator.Groups['body'].Value.Contains('(bootInfo->KernelFlags & ~KnownBootInfoFlags) == 0')) {
    throw 'FUSION OS boot contract: EFI installer handoff flag must be accepted by kernel ValidateBootInfo (silent early-boot halt otherwise).'
}

# A bootable installer ISO may have only the optical device attached.  It
# must reach the wizard with an unavailable target disk rather than panic at
# the PCI boot-critical driver gate.  Installed-system boots remain strict.
$driverSourcePath = Join-Path $root 'src\Defender.Kernel\DeviceStorageManagement.cs'
$driverSourceText = [IO.File]::ReadAllText($driverSourcePath)
$installerSourcePath = Join-Path $root 'src\Defender.Kernel\DefenderInstallerRuntime.cs'
$installerSourceText = [IO.File]::ReadAllText($installerSourcePath)
if (-not $kernelSourceText.Contains('bool installerSession = (bootInfo->KernelFlags & KernelFlagInstallerSession) != 0;') -or
    -not $kernelSourceText.Contains('DefenderDriverService.Initialize(s_devices, installerSession)') -or
    -not $driverSourceText.Contains('if (!installerSession)') -or
    -not $driverSourceText.Contains('active += manager->MatchAndStartNonStorageDrivers();') -or
    -not $driverSourceText.Contains('s_ready = true;') -or
    -not $installerSourceText.Contains('DefenderInstallerResult.NoTargetDisk')) {
    throw 'FUSION OS installer storage contract: installer must tolerate a missing disk, installed-system boot must remain strict, and disk selection must fail closed.'
}

if ($violations.Count -gt 0) {
    foreach ($failure in $violations) { Write-Host "[C# TYPE COLLISION] $failure" -ForegroundColor Red }
    throw ("FUSION OS C# declaration preflight rejected {0} duplicate type(s); no build work started." -f $violations.Count)
}
Write-Host ("FUSION OS C# declaration preflight passed: {0} files, {1} type declarations; no build artifacts were touched." -f $sourceCount, $typeCount) -ForegroundColor Green
