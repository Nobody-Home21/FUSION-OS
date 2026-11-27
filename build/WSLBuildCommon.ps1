Set-StrictMode -Version Latest

# Increment this only when the PowerShell-to-WSL transport contract changes.
# Build-Everything.ps1 requires the exact current transport contract so an
# older wrapper cannot survive an overlay update. Version 7 retains the v6
# single-result process contract and adds self-healing validation for the
# dedicated WSL distribution when its registered ext4.vhdx backing store has
# been deleted, moved, or left incomplete by an interrupted import.
$script:DefenderWslTransportVersion = 7
$script:DefenderWslTransportMode = 'staged-script-utf8-lf-v7-self-healing-distro'

function Get-DefenderWslTransportInfo {
    return [pscustomobject]@{
        Version = [int]$script:DefenderWslTransportVersion
        Mode = [string]$script:DefenderWslTransportMode
    }
}

function Test-DefenderAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-DefenderWslCommand {
    $command = Get-Command 'wsl.exe' -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        throw 'wsl.exe was not found. Windows Subsystem for Linux is required for the Linux runtime build.'
    }
    return $command.Source
}

function Remove-DefenderNullCharacters {
    param([AllowNull()][object[]]$Lines)
    $result = @()
    foreach ($line in @($Lines)) {
        if ($null -eq $line) { continue }
        $text = ([string]$line).Replace("`0", '')
        if (-not [string]::IsNullOrWhiteSpace($text)) {
            $result += $text.TrimEnd()
        }
    }
    return $result
}

function ConvertTo-DefenderWindowsCommandLineArgument {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Argument
    )

    # ProcessStartInfo.ArgumentList is unavailable in Windows PowerShell 5.1.
    # This implements the CommandLineToArgvW/CRT escaping rules for that host.
    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') {
        return $Argument
    }

    $builder = [Text.StringBuilder]::new()
    [void]$builder.Append([char]34)
    $backslashes = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq [char]92) {
            $backslashes++
            continue
        }

        if ($character -eq [char]34) {
            if ($backslashes -gt 0) {
                [void]$builder.Append(([string][char]92) * ($backslashes * 2))
            }
            [void]$builder.Append([char]92)
            [void]$builder.Append([char]34)
            $backslashes = 0
            continue
        }

        if ($backslashes -gt 0) {
            [void]$builder.Append(([string][char]92) * $backslashes)
            $backslashes = 0
        }
        [void]$builder.Append($character)
    }

    # Backslashes immediately before the closing quote must be doubled.
    if ($backslashes -gt 0) {
        [void]$builder.Append(([string][char]92) * ($backslashes * 2))
    }
    [void]$builder.Append([char]34)
    return $builder.ToString()
}

function Join-DefenderWindowsCommandLine {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    return (($Arguments | ForEach-Object {
        if ($null -eq $_) { throw 'A native-process argument was null.' }
        ConvertTo-DefenderWindowsCommandLineArgument -Argument ([string]$_)
    }) -join ' ')
}

function ConvertFrom-DefenderProcessBytes {
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    # Empty stdout/stderr is a normal outcome for successful native and WSL
    # commands. Windows PowerShell rejects an empty array for a mandatory array
    # parameter unless AllowEmptyCollection is declared, so handle both null and
    # zero-length buffers before attempting encoding detection.
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }

    $offset = 0
    $encoding = $null
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $encoding = [Text.Encoding]::UTF8
        $offset = 3
    }
    elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        $encoding = [Text.Encoding]::Unicode
        $offset = 2
    }
    elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        $encoding = [Text.Encoding]::BigEndianUnicode
        $offset = 2
    }
    else {
        # Several wsl.exe management commands emit UTF-16LE when redirected,
        # while Linux processes launched with --exec emit UTF-8. Detect both.
        $sampleLength = [Math]::Min($Bytes.Length, 4096)
        $evenZeros = 0
        $oddZeros = 0
        $evenPositions = 0
        $oddPositions = 0
        for ($index = 0; $index -lt $sampleLength; $index++) {
            if (($index % 2) -eq 0) {
                $evenPositions++
                if ($Bytes[$index] -eq 0) { $evenZeros++ }
            }
            else {
                $oddPositions++
                if ($Bytes[$index] -eq 0) { $oddZeros++ }
            }
        }

        $oddRatio = if ($oddPositions -gt 0) { $oddZeros / [double]$oddPositions } else { 0.0 }
        $evenRatio = if ($evenPositions -gt 0) { $evenZeros / [double]$evenPositions } else { 0.0 }
        if ($oddRatio -ge 0.25 -and $evenRatio -lt 0.10) {
            $encoding = [Text.Encoding]::Unicode
        }
        elseif ($evenRatio -ge 0.25 -and $oddRatio -lt 0.10) {
            $encoding = [Text.Encoding]::BigEndianUnicode
        }
        else {
            try {
                $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
                return $strictUtf8.GetString($Bytes)
            }
            catch {
                $encoding = [Text.Encoding]::Default
            }
        }
    }

    return $encoding.GetString($Bytes, $offset, $Bytes.Length - $offset)
}

function ConvertTo-DefenderProcessLines {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    return @(Remove-DefenderNullCharacters -Lines ($Text -split "`r`n|`n|`r"))
}

function Assert-DefenderProcessCaptureResult {
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [object]$Result,
        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    # PowerShell functions can accidentally emit more than their intended
    # return value. Under StrictMode, a caller then receives Object[] and a
    # later .ExitCode access fails with an unhelpful PropertyNotFound error.
    # Materialize the pipeline and require exactly one typed capture object at
    # the boundary where the defect can still be diagnosed precisely.
    $items = @($Result)
    if ($items.Count -ne 1) {
        $types = @($items | ForEach-Object {
            if ($null -eq $_) { '<null>' } else { $_.GetType().FullName }
        })
        $typeSummary = if ($types.Count -gt 0) { $types -join ', ' } else { '<none>' }
        throw ("{0} returned {1} pipeline objects; exactly one Fusion OS process result was required. Types: {2}" -f `
            $Description, $items.Count, $typeSummary)
    }

    $item = $items[0]
    if ($null -eq $item) {
        throw "$Description returned a null process result."
    }
    if ($item.PSObject.TypeNames -notcontains 'DefenderOS.ProcessCaptureResult') {
        throw ("{0} returned an unexpected object of type {1}; expected DefenderOS.ProcessCaptureResult." -f `
            $Description, $item.GetType().FullName)
    }
    foreach ($propertyName in @('ExitCode', 'Output', 'StandardOutput', 'StandardError')) {
        if ($null -eq $item.PSObject.Properties[$propertyName]) {
            throw ("{0} returned a malformed Fusion OS process result missing property '{1}'." -f `
                $Description, $propertyName)
        }
    }
    return $item
}

function Invoke-DefenderProcessCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Description,
        [AllowNull()][string]$StandardInputText = $null,
        [switch]$AllowFailure,
        [switch]$StreamOutput,
        [ValidateRange(5,300)][int]$HeartbeatSeconds = 20
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "$Description cannot start because the executable was not found: $FilePath"
    }

    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $FilePath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $argumentListProperty = $startInfo.PSObject.Properties['ArgumentList']
    if ($null -ne $argumentListProperty) {
        foreach ($argument in $Arguments) {
            if ($null -eq $argument) { throw 'A native-process argument was null.' }
            [void]$startInfo.ArgumentList.Add([string]$argument)
        }
    }
    else {
        $startInfo.Arguments = Join-DefenderWindowsCommandLine -Arguments $Arguments
    }

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    $stdoutBuffer = [IO.MemoryStream]::new()
    $stderrBuffer = [IO.MemoryStream]::new()
    $started = $false
    $exitCode = -1
    $standardInputError = ''
    try {
        try {
            $started = $process.Start()
        }
        catch {
            throw "$Description could not start '$FilePath': $($_.Exception.Message)"
        }
        if (-not $started) {
            throw "$Description could not start '$FilePath'."
        }

        # Drain both streams concurrently before waiting. This prevents the
        # classic redirected-pipe deadlock during apt, compiler, and linker runs.
        $stdoutTask = $process.StandardOutput.BaseStream.CopyToAsync($stdoutBuffer)
        $stderrTask = $process.StandardError.BaseStream.CopyToAsync($stderrBuffer)

        try {
            if ($null -ne $StandardInputText) {
                $normalizedInput = $StandardInputText.Replace("`r`n", "`n").Replace("`r", "`n")
                if (-not $normalizedInput.EndsWith("`n", [StringComparison]::Ordinal)) {
                    $normalizedInput += "`n"
                }
                $inputBytes = ([Text.UTF8Encoding]::new($false)).GetBytes($normalizedInput)
                $process.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
                $process.StandardInput.BaseStream.Flush()
            }
        }
        catch {
            # Preserve the child exit code and captured diagnostics. A child that
            # exits before consuming its script commonly closes stdin first.
            $standardInputError = $_.Exception.Message
        }
        finally {
            try { $process.StandardInput.Close() } catch { }
        }

        $heartbeat = [Diagnostics.Stopwatch]::StartNew()
        while (-not $process.WaitForExit(1000)) {
            if ($StreamOutput -and $heartbeat.Elapsed.TotalSeconds -ge $HeartbeatSeconds) {
                Write-Host ("[{0}] still running..." -f $Description)
                $heartbeat.Restart()
            }
        }
        $process.WaitForExit()
        # Windows PowerShell 5.1 surfaces Task completion values such as
        # System.Threading.Tasks.VoidTaskResult on the success pipeline unless
        # the calls are explicitly discarded. Those leaked objects previously
        # polluted the single-result process contract.
        $null = $stdoutTask.GetAwaiter().GetResult()
        $null = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $process.ExitCode
    }
    finally {
        if ($started -and -not $process.HasExited) {
            try { $process.Kill() } catch { }
        }
        try { $process.StandardInput.Dispose() } catch { }
        try { $process.StandardOutput.Dispose() } catch { }
        try { $process.StandardError.Dispose() } catch { }
        $process.Dispose()
    }

    # Materialize and dispose the capture streams before decoding. Both arrays
    # may legitimately be empty (for example install/rm/true on success).
    $stdoutBytes = [byte[]]$stdoutBuffer.ToArray()
    $stderrBytes = [byte[]]$stderrBuffer.ToArray()
    $stdoutBuffer.Dispose()
    $stderrBuffer.Dispose()
    $stdoutText = ConvertFrom-DefenderProcessBytes -Bytes $stdoutBytes
    $stderrText = ConvertFrom-DefenderProcessBytes -Bytes $stderrBytes
    $stdoutLines = @(ConvertTo-DefenderProcessLines -Text $stdoutText)
    $stderrLines = @(ConvertTo-DefenderProcessLines -Text $stderrText)
    if (-not [string]::IsNullOrWhiteSpace($standardInputError)) {
        $stderrLines += "Standard-input transport error: $standardInputError"
        if ($exitCode -eq 0) { $exitCode = -2 }
    }
    $combined = @($stdoutLines + $stderrLines)

    if ($StreamOutput) {
        foreach ($line in $stdoutLines) { Write-Host $line }
        foreach ($line in $stderrLines) { Write-Host $line }
    }

    if ($exitCode -ne 0 -and -not $AllowFailure) {
        $sections = @()
        if ($stdoutLines.Count -gt 0) {
            $sections += "STDOUT:`n" + ($stdoutLines -join "`n")
        }
        if ($stderrLines.Count -gt 0) {
            $sections += "STDERR:`n" + ($stderrLines -join "`n")
        }
        $details = if ($sections.Count -gt 0) { "`n" + ($sections -join "`n") } else { '' }
        throw ("{0} failed with native exit code {1}.{2}" -f $Description, $exitCode, $details)
    }

    return [pscustomobject]@{
        PSTypeName = 'DefenderOS.ProcessCaptureResult'
        ExitCode = [int]$exitCode
        Output = [object[]]$combined
        StandardOutput = [object[]]$stdoutLines
        StandardError = [object[]]$stderrLines
    }
}

function Invoke-DefenderNativeCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Description,
        [switch]$AllowFailure,
        [switch]$StreamOutput
    )
    $rawResult = @(Invoke-DefenderProcessCapture -FilePath $FilePath -Arguments $Arguments `
        -Description $Description -AllowFailure:$AllowFailure -StreamOutput:$StreamOutput)
    $validatedResult = Assert-DefenderProcessCaptureResult -Result $rawResult -Description $Description
    return $validatedResult
}

function Invoke-DefenderWslCapture {
    param(
        [Parameter(Mandatory = $true)][string]$Distribution,
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$Description,
        [switch]$AllowFailure,
        [switch]$StreamOutput
    )

    if ($Distribution -notmatch '^[0-9A-Za-z._-]{1,64}$') {
        throw "Unsafe WSL distribution name: $Distribution"
    }
    if ($Command.IndexOf([char]0) -ge 0) {
        throw "$Description contains a forbidden NUL character."
    }
    $commandBytes = ([Text.UTF8Encoding]::new($false)).GetByteCount($Command)
    if ($commandBytes -gt 8MB) {
        throw "$Description exceeds the 8 MiB WSL script transport limit."
    }

    # Never pass a Bash program through the Windows native command line. In
    # Windows PowerShell 5.1, embedded quotes and constructs such as $(...)
    # can be split or stripped before wsl.exe receives them. Also do not run
    # the program directly from Bash stdin: a child utility that reads stdin
    # could consume the remaining source. Stage a private UTF-8/LF file in WSL,
    # execute that file with stdin closed, and remove it in a finally block.
    $script = $Command
    $wsl = Resolve-DefenderWslCommand
    $remoteScript = '/tmp/defenderos-wsl-' + [Guid]::NewGuid().ToString('N') + '.sh'
    $stageDescription = $Description + ' [stage WSL script]'
    $cleanupDescription = $Description + ' [remove WSL script]'
    try {
        $stageRaw = @(Invoke-DefenderProcessCapture -FilePath $wsl -Arguments @(
            '--distribution', $Distribution,
            '--user', 'root',
            '--exec', '/usr/bin/install',
            '-m', '0600', '--', '/dev/stdin', $remoteScript
        ) -StandardInputText $script -Description $stageDescription)
        Assert-DefenderProcessCaptureResult -Result $stageRaw -Description $stageDescription | Out-Null

        $executionRaw = @(Invoke-DefenderProcessCapture -FilePath $wsl -Arguments @(
            '--distribution', $Distribution,
            '--user', 'root',
            '--exec', '/usr/bin/env',
            '-u', 'BASH_ENV', '-u', 'ENV', '-u', 'CDPATH',
            '/bin/bash', '--noprofile', '--norc', '--', $remoteScript
        ) -Description $Description -AllowFailure:$AllowFailure -StreamOutput:$StreamOutput)
        $validatedExecution = Assert-DefenderProcessCaptureResult -Result $executionRaw -Description $Description
        return $validatedExecution
    }
    finally {
        try {
            $cleanupRaw = @(Invoke-DefenderProcessCapture -FilePath $wsl -Arguments @(
                '--distribution', $Distribution,
                '--user', 'root',
                '--exec', '/bin/rm', '-f', '--', $remoteScript
            ) -Description $cleanupDescription -AllowFailure)
            Assert-DefenderProcessCaptureResult -Result $cleanupRaw -Description $cleanupDescription | Out-Null
        }
        catch {
            Write-Warning ("Unable to remove temporary WSL script {0}: {1}" -f `
                $remoteScript, $_.Exception.Message)
        }
    }
}

function ConvertTo-DefenderBashLiteral {
    param([Parameter(Mandatory = $true)][string]$Value)
    $singleQuote = [string][char]39
    $doubleQuote = [string][char]34
    $escapedSingleQuote = $singleQuote + $doubleQuote + $singleQuote + $doubleQuote + $singleQuote
    return $singleQuote + $Value.Replace($singleQuote, $escapedSingleQuote) + $singleQuote
}

function Get-DefenderWslDistributionNames {
    $wsl = Resolve-DefenderWslCommand
    $result = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--list', '--quiet') -Description 'List WSL distributions' -AllowFailure
    if ($result.ExitCode -ne 0) { return @() }
    return @($result.StandardOutput | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Test-DefenderWslDistributionExists {
    param([Parameter(Mandatory = $true)][string]$Distribution)
    return @((Get-DefenderWslDistributionNames) | Where-Object {
        [string]::Equals($_, $Distribution, [StringComparison]::OrdinalIgnoreCase)
    }).Count -eq 1
}

function Test-DefenderWslRegistrationPathFailure {
    param([AllowNull()][object[]]$Output)

    $text = (@($Output) | ForEach-Object {
        if ($null -eq $_) { '' } else { [string]$_ }
    }) -join "`n"
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }

    return $text -match '(?i)(ERROR_PATH_NOT_FOUND|ERROR_FILE_NOT_FOUND|0x80070003|Failed to attach disk|CreateInstance/MountDisk|MountDisk/HCS|cannot find the path specified)'
}

function Remove-DefenderDirectoryWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Description,
        [ValidateRange(1,20)][int]$Attempts = 8
    )

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $lastError = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            if (-not (Test-Path -LiteralPath $Path)) { return }
        }
        catch {
            $lastError = $_
        }
        Start-Sleep -Milliseconds ([Math]::Min(2000, 250 * $attempt))
    }

    $detail = if ($null -eq $lastError) { 'The path remained present.' } else { $lastError.Exception.Message }
    throw ("Unable to remove {0}: {1}`n{2}" -f $Description, $Path, $detail)
}

function Get-DefenderWslDistributionHealth {
    param([Parameter(Mandatory = $true)][string]$Distribution)

    $wsl = Resolve-DefenderWslCommand
    $capture = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @(
        '--distribution', $Distribution,
        '--user', 'root',
        '--exec', '/bin/true'
    ) -Description "Probe WSL distribution $Distribution" -AllowFailure

    return [pscustomobject]@{
        Healthy = ($capture.ExitCode -eq 0)
        PathFailure = (Test-DefenderWslRegistrationPathFailure -Output $capture.Output)
        Capture = $capture
    }
}

function Remove-DefenderWslDistributionRegistration {
    param(
        [Parameter(Mandatory = $true)][string]$Distribution,
        [Parameter(Mandatory = $true)][string]$InstallDirectory
    )

    $wsl = Resolve-DefenderWslCommand
    if (Test-DefenderWslDistributionExists -Distribution $Distribution) {
        Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--terminate', $Distribution) `
            -Description "Terminate WSL distribution $Distribution" -AllowFailure | Out-Null
        $unregister = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--unregister', $Distribution) `
            -Description "Unregister WSL distribution $Distribution" -AllowFailure

        for ($attempt = 1; $attempt -le 20 -and (Test-DefenderWslDistributionExists -Distribution $Distribution); $attempt++) {
            Start-Sleep -Milliseconds 250
        }
        if (Test-DefenderWslDistributionExists -Distribution $Distribution) {
            throw ("Unable to unregister the dedicated WSL distribution '{0}'. Native exit code: {1}`n{2}" -f `
                $Distribution, $unregister.ExitCode, ($unregister.Output -join "`n"))
        }
    }

    Remove-DefenderDirectoryWithRetry -Path $InstallDirectory `
        -Description "the dedicated WSL install directory for $Distribution"
}

function Get-DefenderWslDistributionVersion {
    param([Parameter(Mandatory = $true)][string]$Distribution)
    $wsl = Resolve-DefenderWslCommand
    $result = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--list', '--verbose') -Description 'Query WSL distribution versions'
    foreach ($line in $result.StandardOutput) {
        $normalized = $line.TrimStart('*', ' ')
        if ($normalized -match ('^' + [Regex]::Escape($Distribution) + '\s+\S+\s+([12])\s*$')) {
            return [int]$Matches[1]
        }
    }
    throw "Unable to determine the WSL version for distribution '$Distribution'."
}

function ConvertTo-DefenderWslPath {
    param(
        [Parameter(Mandatory = $true)][string]$Distribution,
        [Parameter(Mandatory = $true)][string]$WindowsPath
    )
    $full = [IO.Path]::GetFullPath($WindowsPath)
    $literal = ConvertTo-DefenderBashLiteral -Value $full
    $result = Invoke-DefenderWslCapture -Distribution $Distribution -Command ("wslpath -a -u -- {0}" -f $literal) -Description "Convert Windows path for WSL: $full"
    if ($result.StandardOutput.Count -eq 0) {
        throw "WSL returned no path for '$full'."
    }
    return [string]$result.StandardOutput[$result.StandardOutput.Count - 1]
}

function Invoke-DefenderDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$Destination,
        [hashtable]$Headers = @{},
        [ValidateRange(1,8)][int]$Attempts = 4
    )
    $temporary = $Destination + '.partial-' + [Guid]::NewGuid().ToString('N')
    $lastError = $null
    try {
        for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
            try {
                Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
                Invoke-WebRequest -Uri $Uri -Headers $Headers -Method Get -MaximumRedirection 8 -UseBasicParsing -OutFile $temporary
                if (-not (Test-Path -LiteralPath $temporary -PathType Leaf) -or (Get-Item -LiteralPath $temporary).Length -eq 0) {
                    throw "The server returned an empty file: $Uri"
                }
                Move-Item -LiteralPath $temporary -Destination $Destination -Force
                return
            }
            catch {
                $lastError = $_
                if ($attempt -lt $Attempts) {
                    Start-Sleep -Seconds ([Math]::Min(10, [Math]::Pow(2, $attempt)))
                }
            }
        }
        throw ("Download failed after {0} attempts: {1}`n{2}" -f $Attempts, $Uri, $lastError.Exception.Message)
    }
    finally {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }
}

function Assert-DefenderWslBaseAvailable {
    param([switch]$Offline)
    $wsl = Resolve-DefenderWslCommand
    $status = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--status') -Description 'Query WSL status' -AllowFailure
    if ($status.ExitCode -ne 0) {
        if (-not (Test-DefenderAdministrator)) {
            throw 'WSL is not enabled. Run the build from an elevated PowerShell session so the Windows feature can be installed.'
        }
        if ($Offline) {
            throw 'WSL is not enabled and cannot be installed in offline mode.'
        }
        $install = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--install', '--no-distribution') -Description 'Enable Windows Subsystem for Linux' -AllowFailure
        if ($install.ExitCode -ne 0) {
            throw ("WSL installation failed:`n{0}" -f ($install.Output -join "`n"))
        }
        $status = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--status') -Description 'Verify WSL after installation' -AllowFailure
        if ($status.ExitCode -ne 0) {
            throw 'WSL was enabled, but Windows must be restarted before the Fusion OS build can continue.'
        }
    }

    if (-not $Offline) {
        $update = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--update') -Description 'Update WSL' -AllowFailure
        if ($update.ExitCode -ne 0) {
            Write-Warning ("WSL update did not complete. The installed WSL version will be validated. Details: {0}" -f ($update.Output -join ' '))
        }
    }
}

function Ensure-DefenderWslDistribution {
    param(
        [Parameter(Mandatory = $true)][string]$Distribution,
        [Parameter(Mandatory = $true)][string]$CacheDirectory,
        [string]$ImageUrl = 'https://releases.ubuntu.com/resolute/ubuntu-26.04-wsl-amd64.wsl',
        [string]$Sha256Url = 'https://releases.ubuntu.com/resolute/SHA256SUMS',
        [switch]$Offline,
        [switch]$ForceRebuild
    )

    if ($Distribution -notmatch '^[0-9A-Za-z._-]{1,64}$') {
        throw "Unsafe WSL distribution name: $Distribution"
    }

    Assert-DefenderWslBaseAvailable -Offline:$Offline
    $wsl = Resolve-DefenderWslCommand
    $wslCache = Join-Path ([IO.Path]::GetFullPath($CacheDirectory)) 'wsl'
    $installDirectory = Join-Path $wslCache $Distribution
    $expectedVhdx = Join-Path $installDirectory 'ext4.vhdx'
    New-Item -ItemType Directory -Force -Path $wslCache | Out-Null

    $registrationRepaired = $false
    $distributionExists = Test-DefenderWslDistributionExists -Distribution $Distribution
    if ($ForceRebuild) {
        if (-not (Test-DefenderAdministrator)) {
            throw '-ForceWslRebuild requires an elevated PowerShell session.'
        }
        if ($distributionExists -or (Test-Path -LiteralPath $installDirectory)) {
            Remove-DefenderWslDistributionRegistration -Distribution $Distribution -InstallDirectory $installDirectory
        }
        $distributionExists = $false
        $registrationRepaired = $true
    }

    if ($distributionExists) {
        $backingStoreMissing = -not (Test-Path -LiteralPath $expectedVhdx -PathType Leaf)
        $health = Get-DefenderWslDistributionHealth -Distribution $Distribution
        $diagnostics = ($health.Capture.Output -join "`n")
        $repairableRegistration = $backingStoreMissing -or $health.PathFailure

        if ($backingStoreMissing -or -not $health.Healthy) {
            if (-not $repairableRegistration) {
                throw ("The dedicated WSL distribution '{0}' is registered but did not start. " +
                    "Its expected backing store is present, so it was not deleted automatically. " +
                    "Run the build with -ForceWslRebuild after reviewing the diagnostics.`n{1}" -f `
                    $Distribution, $diagnostics)
            }
            if (-not (Test-DefenderAdministrator)) {
                throw ("The dedicated WSL distribution '{0}' has a stale registration, a missing backing disk, " +
                    "or is registered outside the active Fusion OS cache. Run from an elevated PowerShell session " +
                    "so Fusion OS can unregister and recreate only this dedicated build distribution.`n{1}" -f `
                    $Distribution, $diagnostics)
            }

            Write-Warning ("Repairing stale WSL registration '{0}'. Expected backing store: {1}`n{2}" -f `
                $Distribution, $expectedVhdx, $diagnostics)
            Remove-DefenderWslDistributionRegistration -Distribution $Distribution -InstallDirectory $installDirectory
            $distributionExists = $false
            $registrationRepaired = $true
        }
    }

    if (-not $distributionExists) {
        if (-not (Test-DefenderAdministrator)) {
            throw "The dedicated WSL distribution '$Distribution' is not installed. Run from an elevated PowerShell session."
        }
        if (-not $ImageUrl.StartsWith('https://releases.ubuntu.com/', [StringComparison]::OrdinalIgnoreCase)) {
            throw "The Ubuntu WSL image URL is outside the authorized Canonical release host: $ImageUrl"
        }
        if (-not $Sha256Url.StartsWith('https://releases.ubuntu.com/', [StringComparison]::OrdinalIgnoreCase)) {
            throw "The Ubuntu SHA-256 URL is outside the authorized Canonical release host: $Sha256Url"
        }

        $imageName = [IO.Path]::GetFileName(([Uri]$ImageUrl).AbsolutePath)
        $imagePath = Join-Path $wslCache $imageName
        $sumsPath = Join-Path $wslCache 'SHA256SUMS'
        if ($Offline) {
            if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
                throw "Offline WSL repair requires the cached Canonical checksum file: $sumsPath"
            }
            if (-not (Test-Path -LiteralPath $imagePath -PathType Leaf)) {
                throw "Offline WSL repair requires the cached Ubuntu image: $imagePath"
            }
        }
        else {
            Invoke-DefenderDownload -Uri $Sha256Url -Destination $sumsPath
        }

        $sumLine = Get-Content -LiteralPath $sumsPath | Where-Object {
            $_ -match ('^([0-9a-fA-F]{64})\s+\*?' + [Regex]::Escape($imageName) + '$')
        } | Select-Object -First 1
        if ([string]::IsNullOrWhiteSpace([string]$sumLine)) {
            throw "Canonical SHA256SUMS does not contain $imageName."
        }
        $null = [string]$sumLine -match '^([0-9a-fA-F]{64})'
        $expectedHash = $Matches[1].ToLowerInvariant()

        $downloadNeeded = $true
        if (Test-Path -LiteralPath $imagePath -PathType Leaf) {
            $existingHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $imagePath).Hash.ToLowerInvariant()
            if ($existingHash -eq $expectedHash) {
                $downloadNeeded = $false
            }
            elseif ($Offline) {
                throw "The cached Ubuntu WSL image failed SHA-256 validation in offline mode. Expected $expectedHash, received $existingHash."
            }
            else {
                Remove-Item -LiteralPath $imagePath -Force
            }
        }
        if ($downloadNeeded) {
            if ($Offline) {
                throw "The verified Ubuntu WSL image is unavailable in offline mode: $imagePath"
            }
            Write-Host ("Downloading verified Ubuntu 26.04 WSL build environment: {0}" -f $imageName) -ForegroundColor Cyan
            Invoke-DefenderDownload -Uri $ImageUrl -Destination $imagePath
        }
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $imagePath).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "Ubuntu WSL image SHA-256 mismatch. Expected $expectedHash, received $actualHash."
        }

        if (Test-Path -LiteralPath $installDirectory) {
            Remove-DefenderDirectoryWithRetry -Path $installDirectory `
                -Description "the previous WSL install directory for $Distribution"
        }
        New-Item -ItemType Directory -Force -Path $installDirectory | Out-Null
        Write-Host ("Importing dedicated WSL 2 distribution: {0}" -f $Distribution) -ForegroundColor Cyan
        $import = Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @(
            '--import', $Distribution, $installDirectory, $imagePath, '--version', '2'
        ) -Description "Import Ubuntu 26.04 as $Distribution" -AllowFailure
        if ($import.ExitCode -ne 0) {
            Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--terminate', $Distribution) `
                -Description "Terminate partially imported WSL distribution $Distribution" -AllowFailure | Out-Null
            Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--unregister', $Distribution) `
                -Description "Unregister partially imported WSL distribution $Distribution" -AllowFailure | Out-Null
            Remove-DefenderDirectoryWithRetry -Path $installDirectory `
                -Description "the failed WSL import directory for $Distribution"
            throw ("Unable to import the verified Ubuntu WSL image:`n{0}" -f ($import.Output -join "`n"))
        }

        for ($attempt = 1; $attempt -le 40 -and -not (Test-Path -LiteralPath $expectedVhdx -PathType Leaf); $attempt++) {
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-Path -LiteralPath $expectedVhdx -PathType Leaf)) {
            Remove-DefenderWslDistributionRegistration -Distribution $Distribution -InstallDirectory $installDirectory
            throw "WSL reported a successful import, but the expected backing disk was not created: $expectedVhdx"
        }
        $distributionExists = $true
    }

    $version = Get-DefenderWslDistributionVersion -Distribution $Distribution
    if ($version -ne 2) {
        if (-not (Test-DefenderAdministrator)) {
            throw "WSL distribution '$Distribution' is version $version. An elevated session is required to convert it to WSL 2."
        }
        Invoke-DefenderNativeCapture -FilePath $wsl -Arguments @('--set-version', $Distribution, '2') `
            -Description "Convert $Distribution to WSL 2" | Out-Null
    }

    $postImportHealth = Get-DefenderWslDistributionHealth -Distribution $Distribution
    if (-not $postImportHealth.Healthy) {
        throw ("WSL distribution '{0}' is registered but failed its post-import health probe.`n{1}" -f `
            $Distribution, ($postImportHealth.Capture.Output -join "`n"))
    }

    $identityCommand = @'
set -eu
. /etc/os-release
transport_probe=(transport "quoted value")
printf '%s\n%s\n%s\n%s\n' "${ID:-}" "${VERSION_ID:-}" "$(uname -m)" "${transport_probe[0]}:${transport_probe[1]}"
'@
    $identity = Invoke-DefenderWslCapture -Distribution $Distribution -Command $identityCommand `
        -Description "Validate Ubuntu build distribution and WSL script transport $Distribution"
    if ($identity.StandardOutput.Count -lt 4) {
        throw "WSL distribution '$Distribution' did not return a complete operating-system and transport identity."
    }
    $osId = [string]$identity.StandardOutput[0]
    $versionId = [string]$identity.StandardOutput[1]
    $architecture = [string]$identity.StandardOutput[2]
    $transportProbe = [string]$identity.StandardOutput[3]
    if ($transportProbe -cne 'transport:quoted value') {
        throw "WSL script transport validation failed for '$Distribution'; received '$transportProbe'."
    }
    if ($osId -cne 'ubuntu' -or $versionId -cne '26.04' -or $architecture -notin @('x86_64', 'amd64')) {
        throw "WSL distribution '$Distribution' must be Ubuntu 26.04 x86-64; received $osId $versionId $architecture."
    }

    return [pscustomobject]@{
        Name = $Distribution
        Version = 2
        OsId = $osId
        OsVersion = $versionId
        Architecture = $architecture
        InstallDirectory = $installDirectory
        BackingStore = $expectedVhdx
        RegistrationRepaired = $registrationRepaired
    }
}
