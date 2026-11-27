#!/usr/bin/env python3
"""Offline VM boot-guard for staged DefenderOS image upgrades.

A launcher MUST call `preboot` before EACH VM start and `mark-healthy`
ONLY after independent guest readiness verification. This is host tooling,
not an in-kernel bootloader or integrated UEFI slot switch.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import uuid
from defender_recovery import hash_file, open_snapshot, require_regular, restore, sync_dir


def write_state(path: Path, data: dict) -> None:
    if not path.parent.is_dir() or path.is_symlink():
        raise ValueError('State parent must exist and state cannot be a symlink')
    temp = path.with_name(path.name + '.tmp-' + uuid.uuid4().hex)
    try:
        with temp.open('x', encoding='utf-8') as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def load_state(path: Path) -> dict:
    if path.is_symlink():
        raise ValueError('State file cannot be a symlink')
    state = json.loads(path.read_text('utf-8'))
    if state.get('schema') != 1 or state.get('phase') not in ('staging', 'pending', 'healthy', 'rolled-back'):
        raise ValueError('Invalid boot-guard state')
    for attr in ('target', 'previous', 'candidate_sha256', 'previous_sha256'):
        if not isinstance(state.get(attr), str):
            raise ValueError('Incomplete boot-guard state')
    return state


def stage(store: Path, snapshot_id: str, target: Path, state_path: Path, trusted_key: Path, limit: int) -> dict:
    if state_path.exists() or state_path.is_symlink():
        raise ValueError('Existing boot-guard state: recover/mark healthy and archive state before a new update')
    if limit < 1 or limit > 10:
        raise ValueError('Boot-attempt limit must be 1..10')
    target = require_regular(target)
    document, _, trust = open_snapshot(store, snapshot_id, trusted_key)
    if trust != 'authenticated Ed25519 manifest':
        raise ValueError('Boot candidate must be authenticated by trusted Ed25519 key')
    previous = target.with_name(target.name + '.pre-restore-' + snapshot_id)
    if previous.exists() or previous.is_symlink():
        raise ValueError('Pre-upgrade backup path already exists')
    before_sha, before_size = hash_file(target)
    state = dict(schema=1, phase='staging', target=str(target), previous=str(previous),
                 previous_sha256=before_sha, previous_size=before_size,
                 candidate_sha256=document['sha256'], snapshot_id=snapshot_id,
                 attempts=0, maximum_attempts=limit,
                 created_utc=datetime.now(timezone.utc).isoformat(),
                 note='Launcher must call preboot before every start')
    write_state(state_path, state)  # durable intent BEFORE mutation
    restore(store, snapshot_id, target, force=True, trusted_public=trusted_key)
    state['phase'] = 'pending'
    write_state(state_path, state)
    return state


def rollback(state_path: Path) -> dict:
    state = load_state(state_path)
    if state['phase'] == 'healthy':
        raise ValueError('Cannot roll back marked-healthy state automatically')
    if state['phase'] == 'rolled-back':
        return state
    target = Path(state['target'])
    previous = Path(state['previous'])
    if previous.is_symlink() or target.is_symlink():
        raise ValueError('Symlink detected in rollback paths')
    # Power loss before image replacement: staged candidate was never installed.
    if not previous.exists():
        if hash_file(require_regular(target))[0] != state['previous_sha256']:
            raise ValueError('Backup missing and target does not match original; manual recovery required')
        state['phase'] = 'rolled-back'
        write_state(state_path, state)
        return state
    if hash_file(require_regular(previous)) != (state['previous_sha256'], state['previous_size']):
        raise ValueError('Previous image failed hash verification; refusing rollback')
    failed = target.with_name(target.name + '.failed-' + state['snapshot_id'])
    if failed.exists() or failed.is_symlink():
        raise ValueError('Failed image archive already exists; manual reconciliation required')
    if target.exists():
        require_regular(target)
        os.replace(target, failed)
    try:
        os.replace(previous, target)
    except Exception:
        if failed.exists() and not target.exists():
            os.replace(failed, target)
        raise
    sync_dir(target.parent)
    state['phase'] = 'rolled-back'
    state['failed_image'] = str(failed) if failed.exists() else None
    write_state(state_path, state)
    return state


def preboot(state_path: Path) -> dict:
    state = load_state(state_path)
    if state['phase'] == 'healthy':
        return dict(status='healthy - approved to boot')
    if state['phase'] == 'rolled-back':
        return dict(status='rolled back - original approved to boot')
    if state['phase'] == 'staging':
        raise ValueError('Incomplete staging transaction: run recover before boot')
    # The guest's writable disk naturally changes after the first boot.
    # The candidate signature and hash were checked ONCE before staging;
    # rehashing mutable VM storage here would reject every legitimate reboot.
    require_regular(Path(state['target']))
    if state['attempts'] >= state['maximum_attempts']:
        rolled = rollback(state_path)
        return dict(status='attempt threshold exceeded: original image restored', phase=rolled['phase'])
    state['attempts'] += 1
    write_state(state_path, state)  # persist BEFORE starting the VM
    return dict(status='candidate authorized for single boot attempt', attempt=state['attempts'],
                maximum=state['maximum_attempts'])


def mark_healthy(state_path: Path, confirm: bool) -> dict:
    state = load_state(state_path)
    if not confirm or state['phase'] != 'pending' or state['attempts'] == 0:
        raise ValueError('After independently verifying guest boot, use --confirm-boot-verified')
    # Normal guest writes invalidate the original whole-disk SHA-256.
    # Approval here is an explicit external boot-health attestation, not a
    # cryptographic attestation of a mutable VM image.
    require_regular(Path(state['target']))
    state['phase'] = 'healthy'
    state['verified_utc'] = datetime.now(timezone.utc).isoformat()
    write_state(state_path, state)
    return state


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('stage')
    setup.add_argument('snapshot_id'); setup.add_argument('--store', required=True, type=Path)
    setup.add_argument('--target', required=True, type=Path)
    setup.add_argument('--trusted-key', required=True, type=Path)
    setup.add_argument('--state', required=True, type=Path)
    setup.add_argument('--max-attempts', type=int, default=2)
    for name in ('preboot', 'recover', 'status', 'mark-healthy'):
        a = commands.add_parser(name)
        a.add_argument('--state', required=True, type=Path)
        if name == 'mark-healthy': a.add_argument('--confirm-boot-verified', action='store_true')
    args = p.parse_args()
    try:
        if args.command == 'stage':
            result = stage(args.store, args.snapshot_id, args.target, args.state,
                           args.trusted_key, args.max_attempts)
        elif args.command == 'preboot': result = preboot(args.state)
        elif args.command == 'recover': result = rollback(args.state)
        elif args.command == 'mark-healthy': result = mark_healthy(args.state, args.confirm_boot_verified)
        else: result = load_state(args.state)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as error:
        print(f'ERROR: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
