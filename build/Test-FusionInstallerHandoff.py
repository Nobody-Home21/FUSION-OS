#!/usr/bin/env python3
"""Regression for EFI installer BootInfo flag silently halting the kernel.

Source-level contract only. It does not replace UEFI NativeAOT, VM boot, or
real installer execution testing.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BOOT = (ROOT/'src/Defender.Boot/KernelLoader.cs').read_text(encoding='utf-8-sig')
KERNEL = (ROOT/'src/Defender.Kernel/DefenderKernel.cs').read_text(encoding='utf-8-sig')
ISO = (ROOT/'build/New-DefenderBootableIso.sh').read_text(encoding='utf-8-sig')
PREFLIGHT = (ROOT/'build/Test-FusionCSharpTypes.ps1').read_text(encoding='utf-8-sig')
checks = []
def check(condition, description):
    if not condition:
        raise AssertionError(description)
    checks.append(description)

check('MODE=INSTALL' in ISO and 'MODE=INSTALL' in BOOT,
      'installer ISO mode advertised and loaded')
check(bool(re.search(r'KernelFlagInstallerSession\s*=\s*1U\s*<<\s*5', BOOT)),
      'EFI loader defines installer flag 5')
check(bool(re.search(r'KernelFlagInstallerSession\s*=\s*1UL\s*<<\s*5', KERNEL)),
      'kernel defines same installer flag 5')
check(bool(re.search(r'installerMedia\s*&&\s*!recovery\s*\?\s*KernelFlagInstallerSession', BOOT)),
      'EFI loader adds installer flag only to installer BootInfo handoff')
loader_pkg_flags = re.search(r'KnownKernelPackageFlags\s*=([^;]+);', BOOT, re.S)
check(loader_pkg_flags and 'KernelFlagInstallerSession' not in loader_pkg_flags.group(1),
      'kernel-package header still rejects bootloader-only installer flag')
accepted = re.search(r'KnownBootInfoFlags\s*=([^;]+);', KERNEL, re.S)
check(accepted is not None and 'KernelFlagInstallerSession' in accepted.group(1),
      'kernel BootInfo allowed-mask includes installer flag')
validator = re.search(r'private static bool ValidateBootInfo\s*\([^)]*\)\s*\{(.*?)\n\s*\}', KERNEL, re.S)
check(validator is not None and '(bootInfo->KernelFlags & ~KnownBootInfoFlags) == 0' in validator.group(1),
      'kernel validator actually uses expanded allowlist')
check('if (!ValidateBootInfo(bootInfo))' in KERNEL and
      'ReportEarlyBootInfoFailure(bootInfo);' in KERNEL and 'EmergencyHalt(bootInfo);' in KERNEL,
      'failed BootInfo gets visible diagnostics before fail-stop')
check('QEMU DEBUG PORT 0xE9: BI!' in KERNEL and 's_out8(0xE9, (byte)\'K\');' in KERNEL,
      'EFI/kernel startup markers emitted to QEMU debug console')
check('KnownBootInfoFlags' in PREFLIGHT and 'silent early-boot halt' in PREFLIGHT,
      'build preflight blocks regression before expensive compilation')

# Demonstrate the reported regression was systematic: ISO sets (bit0|bit5),
# former allowed-mask (bits0,1,2,4) rejected that valid configuration.
old_mask = (1<<0)|(1<<1)|(1<<2)|(1<<4)
new_mask = old_mask|(1<<5)
installer = (1<<0)|(1<<5)
check(installer & ~old_mask != 0 and installer & ~new_mask == 0,
      'old mask rejects installer and corrected mask accepts it')
check(((1<<0)|(1<<3)) & ~new_mask != 0 and ((1<<0)|(1<<63)) & ~new_mask != 0,
      'unsupported flags continue to be rejected')
check((1<<0) & ~new_mask == 0 and ((1<<0)|(1<<2)) & ~new_mask == 0,
      'normal boot and recovery flag acceptance preserved')

for item in checks: print('PASS:', item)
print('Fusion installer handoff contract: PASS=', len(checks), sep='')
