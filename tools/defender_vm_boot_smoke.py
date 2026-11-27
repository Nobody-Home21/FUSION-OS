#!/usr/bin/env python3
"""Ephemeral VM boot smoke-test with observable serial-console acceptance.

QEMU is always run in -snapshot mode to protect the supplied disk image.
Outputs machine-readable readiness evidence, NOT measured boot or a trusted
attestation, and never calls mark-healthy on a production boot-guard state.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time

DEFAULT_REQUIRED = ('[ OK ] v0.44 retained UI', '[FILES] Verified copy/move service started.')
DEFAULT_FORBIDDEN = ('KERNEL PANIC', '[FATAL]', 'UNHANDLED EXCEPTION')


def smoke(command: list[str], required: list[str], forbidden: list[str],
          timeout: float, stable: float, log_file: Path,
          require_qemu: bool = True) -> dict:
    if not command:
        raise ValueError('No emulator command supplied')
    if not required or any(not x or len(x) > 256 for x in required + forbidden):
        raise ValueError('Require non-empty bounded readiness markers')
    if not 1 <= timeout <= 1800 or not 0 <= stable <= 120 or stable >= timeout:
        raise ValueError('Invalid timeout/stability values')
    if log_file.is_symlink() or not log_file.parent.is_dir():
        raise ValueError('Log path must have an existing directory and cannot be a symlink')
    if require_qemu:
        name = Path(command[0]).name
        if not name.startswith('qemu-system-'):
            raise ValueError('Smoke tests must launch qemu-system-* (use only test API for fake VMs)')
        if shutil.which(command[0]) is None:
            raise FileNotFoundError(f'QEMU executable unavailable: {command[0]}')
        # Always discard any guest writes, even if caller omitted -snapshot.
        if '-snapshot' not in command:
            command = [command[0], '-snapshot', *command[1:]]
        if '-serial' not in command and '-nographic' not in command:
            command += ['-serial', 'stdio', '-display', 'none']
    pending = set(required)
    text = ''
    seen: dict[str,float] = {}
    failures: list[str] = []
    start = time.monotonic()
    ready_at = None
    timed_out = False
    exit_code = None
    # Plain pipe processing intentionally avoids shell=True and terminal stdin.
    with log_file.open('xb') as logfile:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)
        assert process.stdout is not None
        fd = process.stdout.fileno()
        try:
            while True:
                elapsed = time.monotonic() - start
                if elapsed > timeout:
                    timed_out = True
                    break
                if ready_at is not None and elapsed - ready_at >= stable:
                    break
                if failures:
                    break
                ready, _, _ = select.select([fd], [], [], 0.1)
                if ready:
                    chunk = os.read(fd, 65536)
                    if chunk:
                        logfile.write(chunk)
                        logfile.flush()
                        # Use the full stream (bounded to 1 MiB) so split
                        # markers across arbitrary pipe boundaries still match.
                        text = (text + chunk.decode('utf-8', 'replace'))[-1048576:]
                        for marker in tuple(pending):
                            if marker in text:
                                pending.remove(marker)
                                seen[marker] = elapsed
                        failures = [marker for marker in forbidden if marker in text]
                        if not pending and ready_at is None:
                            ready_at = elapsed
                    else:
                        exit_code = process.poll()
                        break
                elif process.poll() is not None:
                    exit_code = process.returncode
                    break
        finally:
            # VM is in ephemeral snapshot mode. It is safe to discard the VM
            # process without mutating the source disk. We do NOT do this to
            # a normal writable production VM.
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
            logfile.flush(); os.fsync(logfile.fileno())
    # A process that prints banners and immediately exits does not satisfy
    # the sustained-readiness requirement. Readiness must be observed for the
    # requested stable interval while the emulator remains alive.
    stable_satisfied = ready_at is not None and time.monotonic() - start - ready_at >= stable
    passed = stable_satisfied and not pending and not failures and not timed_out and (exit_code in (None, 0))
    return dict(result='PASS' if passed else 'FAIL', evidence='serial output only; not boot-chain attestation',
                snapshot_mode=require_qemu, required_markers=required,
                observed_markers=sorted(seen), missing_markers=sorted(pending),
                forbidden_observed=failures, timeout=timed_out, emulator_exit_code=exit_code,
                log=str(log_file), duration_seconds=round(time.monotonic() - start, 3),
                boot_guard_automatically_approved=False)


def main() -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--log',required=True,type=Path)
    p.add_argument('--report',required=True,type=Path)
    p.add_argument('--require',action='append',default=[])
    p.add_argument('--forbid',action='append',default=[])
    p.add_argument('--timeout',type=float,default=90)
    p.add_argument('--stable',type=float,default=2)
    p.add_argument('emulator',nargs=argparse.REMAINDER)
    a=p.parse_args()
    emulator=a.emulator[1:] if a.emulator and a.emulator[0]=='--' else a.emulator
    if a.report.is_symlink() or not a.report.parent.is_dir() or a.report.exists():
        p.error('Report destination must not exist and must have a real parent')
    try:
        report=smoke(emulator,a.require or list(DEFAULT_REQUIRED),
                     a.forbid or list(DEFAULT_FORBIDDEN),a.timeout,a.stable,a.log)
    except Exception as exc:
        report=dict(result='UNAVAILABLE',error=str(exc),boot_guard_automatically_approved=False)
    with a.report.open('x',encoding='utf-8') as f:
        json.dump(report,f,indent=2,sort_keys=True);f.flush();os.fsync(f.fileno())
    print(json.dumps(report,indent=2))
    return 0 if report['result']=='PASS' else 2


if __name__=='__main__':
    raise SystemExit(main())
