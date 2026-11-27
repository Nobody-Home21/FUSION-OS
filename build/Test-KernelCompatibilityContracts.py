#!/usr/bin/env python3
from __future__ import annotations
import argparse
import json
from pathlib import Path

CONTRACTS = {
    'mmap': ('src/Defender.Kernel/UserModeRuntime.cs', 'case 9: // mmap'),
    'futex': ('src/Defender.Kernel/UserModeRuntime.cs', 'case 202: // futex'),
    'epoll_wait': ('src/Defender.Kernel/UserModeRuntime.cs', 'case 232: // epoll_wait'),
    'epoll_ctl': ('src/Defender.Kernel/UserModeRuntime.cs', 'case 233: // epoll_ctl'),
    'clone': ('src/Defender.Kernel/UserModeRuntime.cs', 'clone'),
    'execve': ('src/Defender.Kernel/UserModeRuntime.cs', 'execve'),
    'unix_sockets': ('src/Defender.Kernel/UserModeRuntime.cs', 'socketpair(AF_UNIX'),
    'shared_memory': ('src/Defender.Kernel/LinuxRuntimeCompatibility.cs', 'Shared'),
    'binder': ('src/Defender.Kernel/LinuxRuntimeCompatibility.cs', 'Binder'),
    'ashmem': ('src/Defender.Kernel/LinuxRuntimeCompatibility.cs', 'Ashmem'),
    'graphics_runtime_role': ('src/Defender.Kernel/DefenderUniversalServiceRuntime.cs', 'GraphicsRuntimeService'),
    'audio_runtime_role': ('src/Defender.Kernel/DefenderUniversalServiceRuntime.cs', 'AudioRuntimeService'),
    'camera_runtime_role': ('src/Defender.Kernel/DefenderUniversalServiceRuntime.cs', 'CameraRuntimeService'),
    'usb_runtime_role': ('src/Defender.Kernel/DefenderUniversalServiceRuntime.cs', 'UsbRuntimeService'),
    'enterprise_identity_role': ('src/Defender.Kernel/DefenderUniversalServiceRuntime.cs', 'EnterpriseIdentityService'),
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    results = []
    missing = []
    for name, (relative, token) in CONTRACTS.items():
        path = args.root / relative
        text = path.read_text(encoding='utf-8', errors='replace') if path.is_file() else ''
        implemented = token.casefold() in text.casefold()
        results.append({'contract': name, 'status': 'implemented-in-source' if implemented else 'unavailable',
                        'source': relative, 'evidence': token})
        if not implemented:
            missing.append(name)
    report = {
        'schema': 'defenderos-kernel-compatibility-contracts-v1',
        'qualification_scope': 'source-level; live QEMU certification remains mandatory',
        'contracts': results,
        'missing': missing,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    if missing:
        raise SystemExit('missing mandatory kernel compatibility contracts: ' + ', '.join(missing))
    print(f'kernel compatibility source contracts passed: {len(results)}')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
