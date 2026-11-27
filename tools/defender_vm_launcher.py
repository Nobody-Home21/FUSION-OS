#!/usr/bin/env python3
"""Run an offline DefenderOS VM command through the boot-attempt guard.

EXAMPLE: python tools/defender_vm_launcher.py --state state.json -- qemu-system-x86_64 ...
VM must be stopped before any stage/recover operation. Only QEMU commands
explicitly supplied by the operator will be executed; no shell is invoked.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
from defender_boot_guard import preboot


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', required=True, type=Path)
    p.add_argument('command', nargs=argparse.REMAINDER)
    args = p.parse_args()
    command = args.command[1:] if args.command and args.command[0] == '--' else args.command
    if not command:
        p.error('Provide a VM launcher command following --')
    try:
        result = preboot(args.state)
        print(json.dumps(result, sort_keys=True), flush=True)
        completed = subprocess.run(command, check=False)
        return completed.returncode
    except Exception as error:
        print(f'ERROR: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
