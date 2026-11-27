[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][string]$WslDistribution
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'WSLBuildCommon.ps1')
if ($env:OS -ne 'Windows_NT') { throw 'Local ISO signing identity requires a Windows build host.' }
if ($WslDistribution -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw 'Unsafe WSL distribution name.' }
# No user prompts: bootstrap OpenSSL into the existing WSL environment only when absent.
try {
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command 'command -v openssl >/dev/null' `
        -Description 'Check OpenSSL for automatic ISO signer' | Out-Null
} catch {
    Write-Host 'Installing missing OpenSSL into the existing WSL distribution...' -ForegroundColor Yellow
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command `
        'export DEBIAN_FRONTEND=noninteractive; apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y openssl' `
        -Description 'Provision ISO signing prerequisite' -StreamOutput | Out-Null
}
# Keep the signing key OUTSIDE the source/ISO tree and outside clean targets.
# The same identity is reused by every future incremental build for this user.
$localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrWhiteSpace($localAppData)) { throw 'Cannot resolve the per-user protected signing-key location.' }
# New builds use FUSION OS-owned signing paths. If a previous-version identity
# exists, reuse its public/private key pair to avoid breaking payload continuity.
# Do not silently regenerate if either half of either identity is missing.
$directory = Join-Path $localAppData 'FusionOS\Signing'
$cert = Join-Path $directory 'fusionos-iso-local.pem'
$key = Join-Path $directory 'fusionos-iso-local.key'
$legacyDirectory = Join-Path $localAppData 'DefenderOS\Signing'
$legacyCert = Join-Path $legacyDirectory 'defenderos-iso-local.pem'
$legacyKey = Join-Path $legacyDirectory 'defenderos-iso-local.key'
$haveCert = Test-Path -LiteralPath $cert -PathType Leaf
$haveKey = Test-Path -LiteralPath $key -PathType Leaf
$hadLegacyCert = Test-Path -LiteralPath $legacyCert -PathType Leaf
$hadLegacyKey = Test-Path -LiteralPath $legacyKey -PathType Leaf
if (($haveCert -xor $haveKey) -or ($hadLegacyCert -xor $hadLegacyKey)) {
    throw 'One half of an existing local signing identity is missing. Refusing silent replacement.'
}
New-Item -Path $directory -ItemType Directory -Force | Out-Null
if (-not $haveCert -and $hadLegacyCert) {
    Copy-Item -LiteralPath $legacyCert -Destination $cert -ErrorAction Stop
    Copy-Item -LiteralPath $legacyKey -Destination $key -ErrorAction Stop
    $haveCert = $true
    Write-Host 'Existing local ISO signing key migrated into the FUSION OS identity store.' -ForegroundColor Cyan
}
$certBash = ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $cert)
$keyBash = ConvertTo-DefenderBashLiteral -Value (ConvertTo-DefenderWslPath -Distribution $WslDistribution -WindowsPath $key)
if (-not $haveCert) {
    # Generate on this machine, not in a distributable archive. Self-signed = local integrity, not Secure Boot.
    $command = 'umask 077; openssl req -new -x509 -newkey rsa:3072 -nodes -sha256 -days 397 ' +
        '-subj '+ (ConvertTo-DefenderBashLiteral -Value '/CN=Fusion OS Local ISO Payload Signer/O=Fusion OS Local Development') +
        ' -keyout ' + $keyBash + ' -out ' + $certBash + ' >/dev/null 2>&1'
    Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $command -Description 'Generate local ISO signing identity' | Out-Null
}
# Lock Windows ACLs: prevent distribution via inherited permissions in Downloads.
# Use SIDs to support local, domain and service accounts, without localized names.
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
foreach ($file in @($key, $cert)) {
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($userSid, $systemSid)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    [System.IO.File]::SetAccessControl($file, $security)
}
# cryptographic key/certificate matching + expiry checks (fails closed if tampered).
$verify = 'set -e; openssl x509 -in '+$certBash+' -noout -checkend 86400 >/dev/null; '+
    'a=$(openssl x509 -in '+$certBash+' -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256); '+
    'b=$(openssl pkey -in '+$keyBash+' -pubout -outform DER | openssl dgst -sha256); '+
    'test "$a" = "$b"; openssl pkey -in '+$keyBash+' -noout >/dev/null'
Invoke-DefenderWslCapture -Distribution $WslDistribution -Command $verify -Description 'Verify local ISO signing certificate and key' | Out-Null
[pscustomobject]@{ Certificate = $cert; PrivateKey = $key }
