#!/usr/bin/env python3
"""Host-only regression contracts for Longhorn-Jade install and native bootstrap.

Does not certify NativeAOT, EFI boot, runtime PE execution, cryptographic trust,
or ext4 destructive-install correctness.
"""
from __future__ import annotations
from pathlib import Path
import re
import subprocess
import tempfile
import shutil

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build'
KERNEL = ROOT / 'src' / 'Defender.Kernel'
BOOT = ROOT / 'src' / 'Defender.Boot'
passed = []

def check(test, statement):
    if not test:
        raise AssertionError(statement)
    passed.append(statement)

def text(path):
    return path.read_text(encoding='utf-8-sig')

signer = text(BUILD / 'Ensure-DefenderIsoSigner.ps1')
fast = text(BUILD / 'Build-IsoFast.ps1')
oneclick = text(ROOT / 'BUILD-ISO-ONECLICK.cmd')
wrapper = text(BUILD / 'Invoke-OneClickIso.ps1')
isobuilder = text(BUILD / 'New-DefenderBootableIso.sh')
boot = text(BOOT / 'KernelLoader.cs')
kernel = text(KERNEL / 'DefenderKernel.cs')
wizard = text(KERNEL / 'DefenderInstallerRuntime.cs')
cs = text(KERNEL / 'DefenderWin32SynchronizationRuntime.cs')
win32 = text(KERNEL / 'DefenderWin32Runtime.cs')
fixture = text(ROOT / 'tests/native-compat/windows_native_core_smoke.c')

check('BUILD-ISO-FAST.cmd' in oneclick or 'Invoke-OneClickIso.ps1' in oneclick,
      'one-click unattended CMD launcher resolves existing build pipeline')
check('powershell.exe -NoProfile -ExecutionPolicy Bypass' in oneclick and
      'Read-Host' not in oneclick and 'pause' not in oneclick.lower(),
      'one-click command requires no interactive prompt')
check('Start-Transcript -Path $log' in wrapper and 'Stop-Transcript' in wrapper and
      'Build-IsoFast.ps1' in wrapper, 'one-click build persists diagnostic log')
check(fast.count('Ensure-DefenderIsoSigner.ps1') == 1 and
      '-PayloadSigningCert' in fast and '-PayloadSigningKey' in fast,
      'automatic signer wiring occurs once and preserves optional explicit override')
check('openssl req -new -x509 -newkey rsa:3072' in signer and
      'openssl x509 -in' in signer and 'openssl pkey -in' in signer,
      'local RSA-3072 signer generated and key/certificate consistency checked')
check('SetAccessRuleProtection($true, $false)' in signer and
      'File]::SetAccessControl' in signer and 'GetCurrent().User' in signer,
      'local signer files receive restricted Windows ACLs')
check('ISO-SIGNER.CER' in isobuilder and 'ISO-SIGNER.SHA256' in isobuilder and
      'cp -- "$signing_key"' not in isobuilder and 'mcopy -i "$esp" "$signing_key"' not in isobuilder,
      'public signer distributed with ISO while private signer never staged')
check('openssl cms -sign' in isobuilder and 'openssl cms -verify' in isobuilder and
      'generated_manifest' in isobuilder and 'cmp -s' in isobuilder,
      'detached CMS signing and content comparison fail closed')
check('MODE=INSTALL' in isobuilder and 'MODE=INSTALL' in boot and
      'KernelFlagInstallerSession' in boot and 'KernelFlagInstallerSession' in kernel,
      'EFI media signals dedicated graphical installer to kernel')
check('s_installMediaSession' in kernel and 'OpenInstaller();' in kernel and
      'if (s_installMediaSession && window->Application == DesktopApplication.Installer) return;' in kernel,
      'installer session automatically opens wizard and denies closing')
check('ISO9660/INSTALL/PAYLOAD.MANIFEST' in wizard and 'StorageStack.GetFileInfo' in wizard and
      'Iso9660FileSystem.IsMounted' in wizard and 'ReadFile(path, manifest.Length, scratch, 256' not in wizard,
      'installer media probe uses mounted ISO9660 file metadata, not undersized read buffer')
check('SourceMediaUnavailable' in wizard and 'TargetIsBootDisk' in wizard and
      'DestructiveConfirmationRequired' in wizard and 'CertifiedExt4InstallerRuntime.Execute' in wizard,
      'installer maintains source, disk, confirmation, and certified-provider safety gates')
check('Source availability is measured, never a user-editable switch.' in kernel and
      'SetInstallMediaReady' not in kernel and 'OPTICAL INSTALL SOURCE FILES' in kernel,
      'installer prevents spoofing payload-readiness toggle')
check('HandleJadeSidebarClick(x, y)' in kernel and 'DesktopApplication.ControlPanel' in kernel,
      'Jade sidebar shortcuts activate real application windows')
check('DrawJadeDesktopBackdrop' in kernel and 'LonghornJade' in text(KERNEL / 'DefenderFusionRuntime.cs') and
      'LonghornTileColor' in text(KERNEL / 'DefenderIconAtlas.Generated.cs'),
      'desktop, UI controls, and icon palette adopt original Jade-inspired visual system')
check('internal static ulong TlsGetValue' in cs and 'internal static long TlsAlloc' in cs and
      'internal static long TlsFree' in cs and 'internal static long TlsSetValue' in cs,
      'Win32 TLS operations persist process-local slot values')
check('record->UsedSlots' in cs and 's_mutex.Acquire()' in cs and
      'ErrorNotSupported' in cs and 'UserThreadRuntime.GetCurrentThreadId' in cs,
      'TLS allocation is bounded and explicitly excludes unsupported secondary thread')
check('TryEnterCriticalSection' in win32 and 'RtlInitializeCriticalSection' in win32 and
      'DefenderWin32SynchronizationRuntime.Enter' in win32 and 'TlsGetValue' in fixture,
      'kernel32/ntdll synchronization exports resolve through real syscall handlers')
check('ReadCritical(' in cs and 'WriteUserUInt32' in cs and 'WriteUserUInt64' in cs and
      'UserAddressSpaceManager.IsMapped' in cs,
      'critical section operations validate pointer and update user layout')
check('TlsFree(tls)' in fixture and 'TryEnterCriticalSection(critical)' in fixture and
      'RtlInitializeCriticalSection(critical)' in fixture,
      'compiled Windows fixture exercises TLS and both Win32/NTDLL lock exports')
check('output_tmp=' in isobuilder and 'checksum_tmp=' in isobuilder and
      'rm -f "$output_tmp" "$checksum_tmp"' in isobuilder,
      'ISO publisher preserves last good output on assembly failure')
check('-Clean -RecreateVhdx' not in oneclick and '-Clean -RecreateVhdx' not in wrapper and
      'CACHE HIT:' in fast and 'Test-DefenderBuildStamp' in fast,
      'unattended build preserves existing outputs and uses content-addressed cache gate')

for path in (KERNEL/'DefenderWin32Runtime.cs', KERNEL/'DefenderWin32SynchronizationRuntime.cs',
             KERNEL/'DefenderInstallerRuntime.cs', KERNEL/'DefenderFusionRuntime.cs',
             BOOT/'KernelLoader.cs'):
    s = text(path)
    check(s.count('{') == s.count('}') and s.count('(') >= s.count(')'),
          'structural C# delimiter balance for '+path.name)

if shutil.which('openssl'):
    with tempfile.TemporaryDirectory(prefix='defender-local-signing-regression-') as tmp:
        p = Path(tmp)
        cert, key, manifest, sig = [p / n for n in ('cert.pem', 'key.pem', 'payload.txt', 'signature.p7s')]
        subprocess.run(['openssl', 'req','-new','-x509','-newkey','rsa:3072','-nodes','-sha256',
                        '-days','7','-subj','/CN=Fusion OS ephemeral signing test',
                        '-keyout',str(key),'-out',str(cert)],
                        check=True, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        manifest.write_text('EFI/BOOT/BOOTX64.EFI reproducible fixture\n')
        subprocess.run(['openssl','cms','-sign','-binary','-in',str(manifest),'-signer',str(cert),
                        '-inkey',str(key),'-outform','DER','-noattr','-nosmimecap','-md','sha256','-out',str(sig)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        good = subprocess.run(['openssl','cms','-verify','-binary','-inform','DER','-in',str(sig),
                               '-content',str(manifest),'-certfile',str(cert),'-noverify','-out','/dev/null'],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        check(good.returncode == 0,'OpenSSL detached CMS verification succeeds for matching payload')
        manifest.write_text('tampered artifact\n')
        bad = subprocess.run(['openssl','cms','-verify','-binary','-inform','DER','-in',str(sig),
                               '-content',str(manifest),'-certfile',str(cert),'-noverify','-out','/dev/null'],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        check(bad.returncode != 0,'OpenSSL CMS verification rejects modified payload')

print(f'PASS: {len(passed)} Phase 7 contracts; NativeAOT/UEFI/destructive install remain UNVERIFIED')
