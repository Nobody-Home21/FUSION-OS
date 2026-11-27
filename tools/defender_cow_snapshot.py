#!/usr/bin/env python3
"""Test-image implementation of DefenderOS DCS1/DCE1 512-byte-sector COW.

Works ONLY on ordinary, disposable disk-image FILES. It cannot freeze live
filesystems or replace the in-guest recovery backend. Device IDs are supplied
explicitly to match the kernel's block-device registration identities.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct

SECTOR = 512
MAX_RECORDS = 2048
SUPER = 0x31534344
ENTRY = 0x31454344
FORMAT = 1
STORE_SECTORS = MAX_RECORDS * 2 + 2


def disk(path: Path, writable: bool) -> int:
    flags = (os.O_RDWR if writable else os.O_RDONLY) | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('Only ordinary test disk-image files are accepted')
    if os.fstat(fd).st_size % SECTOR:
        os.close(fd)
        raise ValueError('Disk image must have whole 512-byte sectors')
    fcntl.flock(fd, fcntl.LOCK_EX if writable else fcntl.LOCK_SH)
    return fd


def sector_read(fd: int, index: int) -> bytes:
    if index < 0:
        raise ValueError('Negative sector index')
    data = os.pread(fd, SECTOR, index * SECTOR)
    if len(data) != SECTOR:
        raise ValueError('Short sector read')
    return data


def sector_write(fd: int, index: int, data: bytes):
    if len(data) != SECTOR:
        raise ValueError('Sector payload must be exactly 512 bytes')
    if index < 0 or (index + 1) * SECTOR > os.fstat(fd).st_size:
        raise ValueError('Sector outside image')
    if os.pwrite(fd, data, index * SECTOR) != SECTOR:
        raise OSError('Short sector write')
    os.fsync(fd)


def superblock(source_id: int, backing_id: int, source_sectors: int) -> bytes:
    return (struct.pack('<IIQQQ', SUPER, FORMAT, source_id, backing_id, source_sectors)
            + bytes(SECTOR - 32))


def record_header(sequence: int, source_sector: int, original: bytes) -> bytes:
    content = struct.pack('<IIQ', ENTRY, sequence, source_sector) + hashlib.sha256(original).digest()
    return content + bytes(SECTOR - len(content))


def scan(src: int, back: int, source_id: int, backing_id: int) -> dict[int, int]:
    expected = superblock(source_id, backing_id, os.fstat(src).st_size // SECTOR)
    if sector_read(back, 0) != expected:
        raise ValueError('Snapshot superblock does not match source and backing identities')
    records: dict[int, int] = {}
    for i in range(MAX_RECORDS):
        h = sector_read(back, 1 + 2 * i)
        if h == bytes(SECTOR):
            return records
        magic, sequence, source_sector = struct.unpack_from('<IIQ', h)
        if magic != ENTRY or sequence != i + 1 or h[48:] != bytes(SECTOR - 48):
            raise ValueError(f'Torn or invalid COW record at entry {i}; do not write source')
        if source_sector >= os.fstat(src).st_size // SECTOR or source_sector in records:
            raise ValueError('Duplicate or out-of-range COW source sector')
        if hashlib.sha256(sector_read(back, 2 + 2 * i)).digest() != h[16:48]:
            raise ValueError('COW original sector digest mismatch')
        records[source_sector] = i
    raise ValueError('COW backing log full; write protection required')


def validate_different(src: int, back: int):
    a, b = os.fstat(src), os.fstat(back)
    if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
        raise ValueError('Backing and source are the same file')
    if b.st_size < STORE_SECTORS * SECTOR:
        raise ValueError('Backing store too small for snapshot limit')


def initialize(source: Path, backing: Path, source_id: int, backing_id: int):
    src = disk(source, False)
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        back = os.open(backing, flags, 0o600)
        try:
            fcntl.flock(back, fcntl.LOCK_EX)
            os.ftruncate(back, STORE_SECTORS * SECTOR)
            validate_different(src, back)
            sector_write(back, 1, bytes(SECTOR))
            sector_write(back, 0, superblock(source_id, backing_id, os.fstat(src).st_size // SECTOR))
        finally:
            os.close(back)
    finally:
        os.close(src)


def snapshot_write(source: Path, backing: Path, source_id: int, backing_id: int,
                   index: int, data: bytes, crash_at: str | None = None):
    src = disk(source, True)
    try:
        back = disk(backing, True)
        try:
            validate_different(src, back)
            records = scan(src, back, source_id, backing_id)
            if index < 0 or index >= os.fstat(src).st_size // SECTOR:
                raise ValueError('Source sector out of range')
            if index not in records:
                if len(records) >= MAX_RECORDS - 1:
                    raise ValueError('Snapshot store full; source write refused')
                ordinal = len(records)
                original = sector_read(src, index)
                sector_write(back, 1 + 2 * (ordinal + 1), bytes(SECTOR))
                if crash_at == 'sentinel':
                    raise RuntimeError('simulated power cut: sentinel persisted')
                sector_write(back, 2 + 2 * ordinal, original)
                if crash_at == 'data':
                    raise RuntimeError('simulated power cut: original persisted')
                sector_write(back, 1 + 2 * ordinal, record_header(ordinal + 1, index, original))
                if crash_at == 'header':
                    raise RuntimeError('simulated power cut: record persisted')
            sector_write(src, index, data)
            if crash_at == 'source':
                raise RuntimeError('simulated power cut: source persisted')
        finally:
            os.close(back)
    finally:
        os.close(src)


def inspect(source: Path, backing: Path, source_id: int, backing_id: int):
    src, back = disk(source, False), disk(backing, False)
    try:
        validate_different(src, back)
        records = scan(src, back, source_id, backing_id)
        return {'format': 'DCS1', 'captured_sectors': len(records),
                'source_sectors': os.fstat(src).st_size // SECTOR,
                'remaining_capacity': MAX_RECORDS - 1 - len(records),
                'digest_verified': True}
    finally:
        os.close(back); os.close(src)


def materialize(source: Path, backing: Path, output: Path, source_id: int, backing_id: int):
    if output.exists() or output.is_symlink():
        raise ValueError('Refusing to overwrite an existing recovery output')
    src, back = disk(source, False), disk(backing, False)
    try:
        validate_different(src, back)
        records = scan(src, back, source_id, backing_id)
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        out = os.open(output, flags, 0o600)
        try:
            with os.fdopen(os.dup(src), 'rb') as fsrc, os.fdopen(os.dup(out), 'wb') as fdst:
                shutil.copyfileobj(fsrc, fdst, 1024 * 1024)
                fdst.flush(); os.fsync(fdst.fileno())
            for index, ordinal in records.items():
                sector_write(out, index, sector_read(back, 2 + 2 * ordinal))
            os.fsync(out)
        except BaseException:
            os.close(out)
            output.unlink(missing_ok=True)
            raise
        else:
            os.close(out)
    finally:
        os.close(back); os.close(src)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', required=True, type=Path)
    p.add_argument('--backing', required=True, type=Path)
    p.add_argument('--source-id', required=True, type=lambda s: int(s, 0))
    p.add_argument('--backing-id', required=True, type=lambda s: int(s, 0))
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('create')
    sub.add_parser('verify')
    w = sub.add_parser('write-sector')
    w.add_argument('sector', type=int)
    w.add_argument('sector_file', type=Path)
    w.add_argument('--inject-cut', choices=['sentinel', 'data', 'header', 'source'])
    restore = sub.add_parser('materialize')
    restore.add_argument('output', type=Path)
    a = p.parse_args()
    try:
        if a.command == 'create':
            initialize(a.source, a.backing, a.source_id, a.backing_id)
            result = inspect(a.source, a.backing, a.source_id, a.backing_id)
        elif a.command == 'verify':
            result = inspect(a.source, a.backing, a.source_id, a.backing_id)
        elif a.command == 'write-sector':
            payload = a.sector_file.read_bytes()
            snapshot_write(a.source, a.backing, a.source_id, a.backing_id,
                           a.sector, payload, a.inject_cut)
            result = inspect(a.source, a.backing, a.source_id, a.backing_id)
        else:
            materialize(a.source, a.backing, a.output, a.source_id, a.backing_id)
            result = {'snapshot_image': str(a.output)}
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        p.exit(1, f'ERROR: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())
