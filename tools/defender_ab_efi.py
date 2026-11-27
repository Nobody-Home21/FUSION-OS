#!/usr/bin/env python3
"""Offline DefenderOS UEFI A/B slot manager for the matching EFI bootloader.

Operates on a STOPPED, mounted disposable ESP. A/B state is mirrored in two
24-byte records; one is replaced and directory-fsynced at each state change.
Uses Ed25519-authenticated snapshot manifests for staged kernel candidates.
No secure-boot attestation or guest health attestation is implied.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import struct
import tempfile
import zlib
from defender_recovery import (open_snapshot, hash_file, sync_dir, canonical,
                               sign_document, verify_document)

LAYOUT = struct.Struct('<IIIBBBBBBBB I')  # 3x u32, 8x u8, 1x u32 = 24
MAGIC = 0x31534244
VERSION = 1
SLOT_NAMES = {0: 'A', 1: 'B'}
HEADER = struct.Struct('<QIIQQQQIIQ')  # 64-byte kernel package header
KERNEL_MAGIC = 0x31304E52454B4644


def checksum(payload: bytes) -> int:
    state = 2166136261
    for byte in payload:
        state = ((state ^ byte) * 16777619) & 0xFFFFFFFF
    return state


def encode(state: dict) -> bytes:
    values = (MAGIC, VERSION, state['generation'], state['active'],
              state['pending'], state['attempts'], state['max_attempts'],
              state['last_good'], 0, 0, 0, 0)
    result = LAYOUT.pack(*values)
    return result[:-4] + struct.pack('<I', checksum(result[:-4]))


def decode(data: bytes) -> dict:
    if len(data) != LAYOUT.size:
        raise ValueError('Boot state must be exactly 24 bytes')
    (magic, version, generation, active, pending, attempts, maximum,
     last_good, r0, r1, r2, crc) = LAYOUT.unpack(data)
    if (magic, version) != (MAGIC, VERSION) or not 1 <= generation <= 0xFFFFFFFF or \
            active not in (0, 1) or last_good not in (0, 1) or pending not in (0, 1) or \
            not 1 <= maximum <= 10 or not 0 <= attempts <= maximum or \
            (r0, r1, r2) != (0, 0, 0) or checksum(data[:-4]) != crc:
        raise ValueError('Boot-state record invalid or torn')
    return dict(generation=generation, active=active, pending=pending,
                attempts=attempts, max_attempts=maximum, last_good=last_good)


def esp_dir(esp: Path) -> Path:
    if not esp.is_dir() or esp.is_symlink():
        raise ValueError('ESP must be a mounted real directory')
    path = esp / 'EFI' / 'DEFENDER'
    if not path.is_dir() or path.is_symlink():
        raise ValueError('Missing EFI/DEFENDER directory')
    return path


def records(esp: Path) -> tuple[dict, int]:
    root = esp_dir(esp)
    valid = []
    for index in (0, 1):
        path = root / f'BOOTSTATE.{index}'
        if path.is_symlink():
            raise ValueError('Symlinked boot state rejected')
        try:
            valid.append((decode(path.read_bytes()), index))
        except (FileNotFoundError, ValueError):
            pass
    if not valid:
        raise ValueError('No valid boot state: initialize from trusted recovery media')
    return max(valid, key=lambda row: (row[0]['generation'], -row[1]))


def _write_file(path: Path, contents: bytes) -> None:
    if path.is_symlink() or not path.parent.is_dir() or path.parent.is_symlink():
        raise ValueError('Unsafe state or kernel path')
    # EFI FAT rename is not a power-loss atomicity guarantee; mirrored records
    # and checksum ensure the loader prefers a known-valid previous copy.
    fd, name = tempfile.mkstemp(prefix='.defender-stage-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_next(esp: Path, state: dict, chosen: int) -> dict:
    state = dict(state)
    if state['generation'] >= 0xFFFFFFFF:
        raise ValueError('Boot state generation exhausted')
    state['generation'] += 1
    decode(encode(state))
    _write_file(esp_dir(esp) / f'BOOTSTATE.{1 - chosen}', encode(state))
    return state


def initialize(esp: Path, active: str = 'A', maximum: int = 3) -> dict:
    root = esp_dir(esp)
    if maximum < 1 or maximum > 10 or active not in 'AB':
        raise ValueError('Invalid initial boot policy')
    if any((root / f'BOOTSTATE.{i}').exists() or (root / f'BOOTSTATE.{i}').is_symlink()
           for i in (0, 1)):
        raise ValueError('Boot state already exists; will not overwrite')
    number = 0 if active == 'A' else 1
    state = dict(generation=1, active=number, pending=0, attempts=0,
                 max_attempts=maximum, last_good=number)
    # In absence of any valid record, loader defaults to slot A; initializing a
    # B preference must be done before starting the VM.
    _write_file(root / 'BOOTSTATE.0', encode(state))
    _write_file(root / 'BOOTSTATE.1', encode(dict(state, generation=2)))
    return dict(state, generation=2)


def verify_dki(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError('Invalid kernel package path/size')
    with path.open('rb') as source:
        header = source.read(HEADER.size)
        if len(header) != HEADER.size:
            raise ValueError('Truncated kernel package header')
        sig, version, header_size, preferred, image_bytes, entry, bss, crc, flags, reserved = HEADER.unpack(header)
        if sig != KERNEL_MAGIC or version != 1 or header_size != HEADER.size or not image_bytes or \
                image_bytes > 128 * 1024 * 1024 or entry >= image_bytes or \
                not preferred or preferred & 4095 or not flags & 1 or flags & ~0x17 or \
                path.stat().st_size != header_size + image_bytes:
            raise ValueError('Invalid DefenderKernel.dki header')
        calculated = 0
        remaining = image_bytes
        while remaining:
            block = source.read(min(1024 * 1024, remaining))
            if not block:
                raise ValueError('Truncated kernel package payload')
            calculated = zlib.crc32(block, calculated)
            remaining -= len(block)
        if calculated != crc:
            raise ValueError('Kernel package CRC mismatch')
    return dict(image_bytes=image_bytes, payload_crc32=crc, package_sha256=hash_file(path)[0])


def stage(esp: Path, store: Path, snapshot_id: str, public_key: Path) -> dict:
    state, chosen = records(esp)
    if state['pending']:
        raise ValueError('Pending update exists: confirm or roll back before staging')
    inactive = 1 - state['active']
    doc, path, trust = open_snapshot(store, snapshot_id, public_key)
    if trust != 'authenticated Ed25519 manifest':
        raise ValueError('Stage requires authenticated Ed25519 manifest')
    image = verify_dki(path)
    directory = esp_dir(esp) / f'SLOT-{SLOT_NAMES[inactive]}'
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Inactive slot directory not available')
    target = directory / 'DefenderKernel.dki'
    if target.is_symlink():
        raise ValueError('Target kernel path is a symlink')
    # Copy+hash+flush kernel bytes BEFORE publishing a new pending boot record.
    _write_file(target, path.read_bytes())
    if verify_dki(target)['package_sha256'] != doc['sha256']:
        raise ValueError('Installed candidate changed during staging')
    state.update(active=inactive, pending=1, attempts=0)
    state = write_next(esp, state, chosen)
    return dict(state, staged_slot=SLOT_NAMES[inactive], signed_snapshot=snapshot_id,
                candidate_sha256=image['package_sha256'])


def confirm(esp: Path, verified: bool) -> dict:
    if not verified:
        raise ValueError('External independent guest health verification required')
    state, chosen = records(esp)
    if not state['pending'] or state['attempts'] == 0:
        raise ValueError('No pending slot with an actual boot attempt')
    state.update(pending=0, attempts=0, last_good=state['active'])
    return write_next(esp, state, chosen)



def prepare_health_ticket(esp: Path, serial_evidence: Path, private_key: Path,
                          required_marker: str, independent_check: bool) -> dict:
    """Sign a host-verified boot observation. NOT hardware attestation.

    Requires an explicit external check and binds the image hash, attempt,
    generation, and complete serial log to one pending boot. If a new boot
    occurs, the ticket cannot be replayed against the changed generation.
    """
    if not independent_check:
        raise ValueError('Require independent operator health verification')
    if not required_marker or len(required_marker) > 128 or any(ord(c) < 32 for c in required_marker):
        raise ValueError('Provide a non-empty printable expected readiness marker')
    state, _ = records(esp)
    if not state['pending'] or state['attempts'] == 0:
        raise ValueError('No attempted pending boot to verify')
    if serial_evidence.is_symlink() or not serial_evidence.is_file() or \
            serial_evidence.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('Health evidence must be a small, regular non-symlink file')
    evidence = serial_evidence.read_bytes()
    marker = required_marker.encode('utf-8')
    if marker not in evidence:
        raise ValueError('Expected readiness marker missing from observed serial log')
    kernel_path = esp_dir(esp) / f"SLOT-{SLOT_NAMES[state['active']]}" / 'DefenderKernel.dki'
    kernel_sha = verify_dki(kernel_path)['package_sha256']
    import hashlib
    ticket = dict(format='DefenderOS.HostBootHealth', schema=1,
                  generation=state['generation'], slot=SLOT_NAMES[state['active']],
                  attempts=state['attempts'], kernel_sha256=kernel_sha,
                  evidence_sha256=hashlib.sha256(evidence).hexdigest(),
                  required_marker=required_marker, result='verified-ready')
    return sign_document(ticket, private_key)


def confirm_signed(esp: Path, ticket_file: Path, evidence_file: Path,
                   trusted_public_key: Path) -> dict:
    """Only accept a separately signed, exact-state boot result.

    Merely checking the marker in kernel-controlled telemetry is insufficient;
    the operator must independently inspect and sign the evidence. This is
    not TPM/UEFI measured boot, which remains out of scope.
    """
    state, chosen = records(esp)
    if not state['pending'] or state['attempts'] == 0:
        raise ValueError('No pending boot attempt')
    if ticket_file.is_symlink() or not ticket_file.is_file() or ticket_file.stat().st_size > 8192:
        raise ValueError('Invalid boot ticket')
    ticket = json.loads(ticket_file.read_text(encoding='utf-8'))
    if not isinstance(ticket, dict):
        raise ValueError('Boot-health ticket is not a structured document')
    from cryptography.exceptions import InvalidSignature
    try:
        if verify_document(ticket, trusted_public_key) != 'authenticated Ed25519 manifest':
            raise ValueError('Boot-health ticket lacks an authenticated signature')
    except (InvalidSignature, KeyError, TypeError) as error:
        raise ValueError('Boot-health ticket signature is invalid') from error
    signed_fields = {k: v for k, v in ticket.items() if k != 'signature'}
    required = {'format', 'schema', 'generation', 'slot', 'attempts',
                'kernel_sha256', 'evidence_sha256', 'required_marker', 'result'}
    if set(signed_fields) != required or ticket['format'] != 'DefenderOS.HostBootHealth' or \
            type(ticket['schema']) is not int or ticket['schema'] != 1 or \
            type(ticket['generation']) is not int or ticket['generation'] != state['generation'] or \
            type(ticket['attempts']) is not int or ticket['attempts'] != state['attempts'] or \
            ticket['slot'] != SLOT_NAMES[state['active']] or ticket['result'] != 'verified-ready':
        raise ValueError('Boot ticket stale or not bound to pending slot')
    if evidence_file.is_symlink() or not evidence_file.is_file() or \
            evidence_file.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('Boot evidence file is missing or unsafe')
    import hashlib
    evidence = evidence_file.read_bytes()
    if hashlib.sha256(evidence).hexdigest() != ticket['evidence_sha256'] or \
            not isinstance(ticket['required_marker'], str) or \
            ticket['required_marker'].encode('utf-8') not in evidence:
        raise ValueError('Boot evidence hash or readiness marker mismatch')
    kernel_path = esp_dir(esp) / f"SLOT-{SLOT_NAMES[state['active']]}" / 'DefenderKernel.dki'
    if verify_dki(kernel_path)['package_sha256'] != ticket['kernel_sha256']:
        raise ValueError('Booted kernel package differs from verified ticket')
    state.update(pending=0, attempts=0, last_good=state['active'])
    confirmed = write_next(esp, state, chosen)
    return dict(confirmed, authentication='independently signed host evidence',
                kernel_sha256=ticket['kernel_sha256'])

def rollback(esp: Path) -> dict:
    state, chosen = records(esp)
    if not state['pending']:
        raise ValueError('No pending update')
    state.update(active=state['last_good'], pending=0, attempts=0)
    return write_next(esp, state, chosen)


def emulate_preboot(esp: Path) -> dict:
    """Offline test oracle; actual selection executes inside DefenderBoot EFI."""
    state, chosen = records(esp)
    if not state['pending']:
        return dict(slot=SLOT_NAMES[state['active']], state=state)
    if state['attempts'] >= state['max_attempts']:
        state.update(active=state['last_good'], pending=0, attempts=0)
    else:
        state['attempts'] += 1
    state = write_next(esp, state, chosen)
    return dict(slot=SLOT_NAMES[state['active']], state=state)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--esp', type=Path, required=True)
    sub = p.add_subparsers(dest='command', required=True)
    init = sub.add_parser('initialize'); init.add_argument('--active', choices=['A', 'B'], default='A')
    init.add_argument('--max-attempts', type=int, default=3)
    s = sub.add_parser('stage'); s.add_argument('--store', type=Path, required=True)
    s.add_argument('--snapshot-id', required=True); s.add_argument('--trusted-key', type=Path, required=True)
    c = sub.add_parser('confirm'); c.add_argument('--confirm-boot-verified', action='store_true')
    health = sub.add_parser('sign-health-ticket')
    health.add_argument('--serial-evidence', type=Path, required=True)
    health.add_argument('--private-key', type=Path, required=True)
    health.add_argument('--ready-marker', required=True)
    health.add_argument('--independently-verified', action='store_true')
    health.add_argument('--output', type=Path, required=True)
    signed = sub.add_parser('confirm-signed')
    signed.add_argument('--ticket', type=Path, required=True)
    signed.add_argument('--evidence', type=Path, required=True)
    signed.add_argument('--trusted-key', type=Path, required=True)
    sub.add_parser('rollback'); sub.add_parser('status')
    sub.add_parser('simulate-preboot')
    a = p.parse_args()
    try:
        if a.command == 'initialize': result = initialize(a.esp, a.active, a.max_attempts)
        elif a.command == 'stage': result = stage(a.esp, a.store, a.snapshot_id, a.trusted_key)
        elif a.command == 'confirm': raise ValueError('Use confirm-signed with independently authenticated boot evidence')
        elif a.command == 'confirm-signed':
            result = confirm_signed(a.esp, a.ticket, a.evidence, a.trusted_key)
        elif a.command == 'sign-health-ticket':
            result = prepare_health_ticket(a.esp, a.serial_evidence, a.private_key,
                                           a.ready_marker, a.independently_verified)
            if a.output.is_symlink() or a.output.exists():
                raise ValueError('Refuse to overwrite existing boot-health ticket')
            _write_file(a.output, canonical(result))
        elif a.command == 'rollback': result = rollback(a.esp)
        elif a.command == 'simulate-preboot': result = emulate_preboot(a.esp)
        else: result = records(a.esp)[0]
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as error:
        p.exit(1, f'ERROR: {error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
