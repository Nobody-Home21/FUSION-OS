Set-StrictMode -Version Latest

function Get-DefenderLegacyBrowserPayloadRelativePaths {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    # DefenderOS host-browser cutover path contract: guest-browser-artifacts-v1
    # SYSTEM\RUNTIME\LINUX itself is the current universal compatibility root.
    # Only the retired in-guest Chromium payload beneath that root is forbidden.
    return [string[]]@(
        'SYSTEM\BROWSER\CHROMIUM',
        'SYSTEM\RUNTIME\LINUX\opt\defenderos\chromium'
    )
}

function Get-DefenderImageRootFullPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ImageRoot)

    $candidate = $ImageRoot
    if ($candidate -match '^[A-Za-z]:$') {
        $candidate += '\'
    }
    return [IO.Path]::GetFullPath($candidate)
}

function Get-DefenderLegacyBrowserPayloadPaths {
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)][string]$ImageRoot)

    $root = Get-DefenderImageRootFullPath -ImageRoot $ImageRoot
    $records = [Collections.Generic.List[object]]::new()
    foreach ($relative in @(Get-DefenderLegacyBrowserPayloadRelativePaths)) {
        $records.Add([pscustomobject]@{
            RelativePath = $relative
            FullPath = Join-Path $root $relative
        })
    }
    return $records.ToArray()
}

function Assert-DefenderHostBrowserCutover {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ImageRoot)

    $present = @(
        Get-DefenderLegacyBrowserPayloadPaths -ImageRoot $ImageRoot |
            Where-Object { Test-Path -LiteralPath $_.FullPath }
    )
    if ($present.Length -gt 0) {
        $relativePaths = @($present | ForEach-Object { $_.RelativePath })
        throw "Legacy in-guest browser runtime content is still installed: $($relativePaths -join ', '). The host-broker cutover is incomplete."
    }
}

function Remove-DefenderLegacyBrowserPayload {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$ImageRoot)

    $removed = [Collections.Generic.List[string]]::new()
    foreach ($record in @(Get-DefenderLegacyBrowserPayloadPaths -ImageRoot $ImageRoot)) {
        if (Test-Path -LiteralPath $record.FullPath) {
            Remove-Item -LiteralPath $record.FullPath -Recurse -Force -ErrorAction Stop
            $removed.Add([string]$record.RelativePath)
        }
    }

    Assert-DefenderHostBrowserCutover -ImageRoot $ImageRoot
    return $removed.ToArray()
}
