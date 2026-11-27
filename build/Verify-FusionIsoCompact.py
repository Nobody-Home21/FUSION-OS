#!/usr/bin/env python3
"""Read back signed compact runtime bytes directly from the final ISO9660 image.

No multi-GB temporary extraction, mounting, filesystem privilege, or special
ISO readback paths. Uses Joliet or the ISO9660 primary directory records and
supports split/multi-extent regular files. Fails closed on malformed extents.
"""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

SECTOR = 2048


class IsoReader:
    def __init__(self, path: Path):
        self.source = path.open('rb')
        self.bytes = path.stat().st_size
        self.root = None
        self.joliet = False
        primary = None
        for sector in range(16, 48):
            self.source.seek(sector * SECTOR)
            desc = self.source.read(SECTOR)
            if len(desc) != SECTOR or desc[1:6] != b'CD001' or desc[6] != 1:
                raise ValueError('invalid ISO9660 volume descriptor')
            if desc[0] == 1:
                primary = desc[156:]
            elif desc[0] == 2 and desc[88:91] in (b'%/@', b'%/C', b'%/E'):
                self.joliet = True
                self.root = desc[156:]
                break
            elif desc[0] == 255:
                break
        if self.root is None:
            self.root = primary
            self.joliet = False
        if self.root is None:
            raise ValueError('no supported ISO9660 root directory')

    @staticmethod
    def record(data: bytes):
        if len(data) < 34 or data[0] != len(data) or data[32] == 0:
            raise ValueError('invalid ISO9660 directory record')
        n = data[32]
        if 33 + n > len(data):
            raise ValueError('truncated ISO9660 name')
        return (int.from_bytes(data[2:6], 'little'),
                int.from_bytes(data[10:14], 'little'), data[25], data[33:33 + n])

    def entries(self, record):
        start, length, flags, _ = self.record(record[:record[0]])
        if not flags & 2 or start * SECTOR + length > self.bytes:
            raise ValueError('ISO9660 directory extent invalid')
        self.source.seek(start * SECTOR)
        directory = self.source.read(length)
        pos = 0
        entries = []
        while pos < length:
            n = directory[pos]
            if n == 0:
                pos = ((pos // SECTOR) + 1) * SECTOR
                continue
            if pos + n > length or (pos % SECTOR) + n > SECTOR:
                raise ValueError('ISO9660 record crosses directory extent')
            rec = directory[pos:pos + n]
            extent, count, flag, raw = self.record(rec)
            if raw not in (b'\x00', b'\x01'):
                try:
                    name = raw.decode('utf-16-be') if self.joliet else raw.decode('ascii')
                except (UnicodeDecodeError, ValueError):
                    raise ValueError('invalid ISO9660 filename encoding')
                name = name.split(';', 1)[0]
                entries.append((name, rec))
            pos += n
        return entries

    def resolve(self, name: str):
        if not name.startswith('/') or name.endswith('/') or '..' in name.split('/'):
            raise ValueError('unsafe ISO lookup')
        current = self.root
        parts = name.strip('/').split('/')
        for i, part in enumerate(parts):
            candidates = [rec for key, rec in self.entries(current) if key == part]
            if not candidates:
                raise ValueError(f'ISO file missing: {name}')
            if i < len(parts) - 1:
                if len(candidates) != 1 or not (candidates[0][25] & 2):
                    raise ValueError('ISO directory ambiguous or invalid')
                current = candidates[0]
            else:
                if any(r[25] & 2 for r in candidates):
                    raise ValueError('expected ISO regular file, found directory')
                # ISO9660 multi-extent file: 0x80 on all but the last segment.
                if any(bool(r[25] & 0x80) != (j < len(candidates) - 1)
                       for j, r in enumerate(candidates)):
                    raise ValueError('malformed ISO multi-extent sequence')
                return candidates
        raise ValueError('empty ISO file path')

    def digest(self, path: str):
        result = hashlib.sha256()
        total = 0
        for record in self.resolve(path):
            start, length, flags, _ = self.record(record)
            if length <= 0 or start * SECTOR + length > self.bytes:
                raise ValueError(f'ISO file extent outside image: {path}')
            self.source.seek(start * SECTOR)
            remaining = length
            while remaining:
                data = self.source.read(min(4 * 1024 * 1024, remaining))
                if not data:
                    raise ValueError('short read in ISO file extent')
                result.update(data)
                total += len(data)
                remaining -= len(data)
        return result.hexdigest(), total

    def read_small(self, path: str, maximum: int = 32 * 1024 * 1024) -> bytes:
        records = self.resolve(path)
        total = sum(self.record(record)[1] for record in records)
        if total <= 0 or total > maximum:
            raise ValueError(f'ISO metadata outside bounded size: {path}')
        result = bytearray()
        for record in records:
            start, length, flags, _ = self.record(record)
            if start * SECTOR + length > self.bytes:
                raise ValueError(f'ISO extent outside image: {path}')
            self.source.seek(start * SECTOR)
            chunk = self.source.read(length)
            if len(chunk) != length:
                raise ValueError('short metadata read in ISO')
            result.extend(chunk)
        return bytes(result)

    def close(self):
        self.source.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--iso', type=Path, required=True)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--catalog', type=Path, required=True)
    p.add_argument('--trusted-cert', type=Path,
                   help='out-of-band X.509 trust anchor for CMS manifest validation')
    args = p.parse_args()
    iso = IsoReader(args.iso)
    try:
        for name, local in (('COMPAT-RUNTIME.SQFS', args.image),
                            ('COMPAT-RUNTIME.CATALOG.json', args.catalog)):
            actual, size = iso.digest('/INSTALL/PACKAGES/' + name)
            expected = hashlib.sha256(local.read_bytes()).hexdigest() if name.endswith('.json') else hash_file(local)
            if actual != expected or size != local.stat().st_size:
                raise ValueError(f'ISO payload readback SHA-256 mismatch: {name}')
            print(f'[ISO] PASS compact archive readback: {name} ({size:,} bytes)', flush=True)
        if args.trusted_cert:
            if not args.trusted_cert.is_file():
                raise ValueError('out-of-band trusted certificate not found')
            manifest = iso.read_small('/INSTALL/PAYLOAD.MANIFEST')
            signature = iso.read_small('/INSTALL/PAYLOAD.MANIFEST.p7s')
            lines = manifest.decode('utf-8').splitlines()
            entries = {}
            for line in lines:
                key, sep, target = line.partition('  ')
                if (not sep or len(key) != 64 or any(c not in '0123456789abcdef' for c in key)
                    or not target.startswith('INSTALL/') or target in entries):
                    raise ValueError('invalid or duplicate signed ISO manifest record')
                entries[target] = key
            for name, local in (('COMPAT-RUNTIME.SQFS', args.image),
                                ('COMPAT-RUNTIME.CATALOG.json', args.catalog)):
                path = 'INSTALL/PACKAGES/' + name
                if entries.get(path) != hash_file(local):
                    raise ValueError(f'compressed payload not bound to signed manifest: {name}')
            with tempfile.TemporaryDirectory(prefix='fusion-compact-cms-') as tmp:
                manifest_path = Path(tmp) / 'PAYLOAD.MANIFEST'
                sig_path = Path(tmp) / 'PAYLOAD.MANIFEST.p7s'
                manifest_path.write_bytes(manifest)
                sig_path.write_bytes(signature)
                cmd = ['openssl', 'cms', '-verify', '-binary', '-inform', 'DER',
                       '-in', str(sig_path), '-content', str(manifest_path),
                       '-CAfile', str(args.trusted_cert), '-purpose', 'any', '-out', '/dev/null']
                try:
                    verification = subprocess.run(cmd, capture_output=True, text=True)
                except OSError as exc:
                    raise ValueError(f'OpenSSL CMS verifier unavailable: {exc}')
                if verification.returncode:
                    raise ValueError('signed ISO payload failed external X.509 trust validation: ' +
                                     verification.stderr.strip()[:250])
            print('[ISO] PASS: detached CMS manifest verified against out-of-band trust anchor.', flush=True)
    finally:
        iso.close()


def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit(f'FUSION OS compact ISO verification failed: {exc}')
