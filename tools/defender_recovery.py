#!/usr/bin/env python3
"""DefenderOS offline image snapshots, integrity verification, and safe restore.

This operates on STOPPED VM regular image files, not a running OS or disk.
Optional Ed25519 manifest signatures authenticate a snapshot; SHA-256 alone
provides integrity error detection, NOT publisher identity.
"""
from __future__ import annotations
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

CHUNK = 1024 * 1024
VERSION = 1


def require_regular(path: Path) -> Path:
    path = path.resolve(strict=True)
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('Only ordinary offline image files are supported')
    return path


def hash_file(path: Path) -> tuple[str, int]:
    digest, total = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while block := stream.read(CHUNK):
            digest.update(block)
            total += len(block)
    return digest.hexdigest(), total


def sync_dir(path: Path) -> None:
    if os.name == 'nt':
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_sync(source: Path, target: Path) -> tuple[str, int]:
    digest, copied = hashlib.sha256(), 0
    with source.open('rb') as data, target.open('xb') as output:
        while block := data.read(CHUNK):
            output.write(block)
            digest.update(block)
            copied += len(block)
        output.flush()
        os.fsync(output.fileno())
    return digest.hexdigest(), copied


def canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def signing_keys():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError('Install cryptography to use signed backups') from exc
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def sign_document(document: dict, private_pem: Path) -> dict:
    serialization, _, _ = signing_keys()
    private = serialization.load_pem_private_key(private_pem.read_bytes(), password=None)
    if not hasattr(private, 'sign') or private.__class__.__name__ != 'Ed25519PrivateKey':
        raise ValueError('A PEM Ed25519 private key is required')
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    result = dict(document)
    result['signature'] = dict(algorithm='Ed25519',
        key_id=hashlib.sha256(public).hexdigest(),
        value=base64.b64encode(private.sign(canonical(document))).decode('ascii'))
    return result


def verify_document(document: dict, trusted_public: Path | None) -> str:
    signature = document.get('signature')
    if not signature:
        if trusted_public:
            raise ValueError('Snapshot is unsigned but a trusted key was required')
        return 'unsigned - checksum only'
    if trusted_public is None:
        return 'signature present but NOT authenticated - provide --trusted-key'
    serialization, _, _ = signing_keys()
    public = serialization.load_pem_public_key(trusted_public.read_bytes())
    key_data = public.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    if signature.get('algorithm') != 'Ed25519' or signature.get('key_id') != hashlib.sha256(key_data).hexdigest():
        raise ValueError('Signing key mismatch')
    unsigned = {key: value for key, value in document.items() if key != 'signature'}
    public.verify(base64.b64decode(signature['value'], validate=True), canonical(unsigned))
    return 'authenticated Ed25519 manifest'


def snapshot(store: Path, source: Path, label: str, private: Path | None = None) -> dict:
    source = require_regular(source)
    store = store.resolve()
    store.mkdir(parents=True, exist_ok=True)
    name = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:12]
    folder = store / name
    folder.mkdir(mode=0o700)
    image = folder / 'disk.img'
    try:
        before = source.stat()
        digest, copied = copy_sync(source, image)
        source_digest, current_size = hash_file(source)  # catches source changes during snapshot
        after = source.stat()
        if (digest != source_digest or before.st_size != copied or current_size != copied or
                before.st_mtime_ns != after.st_mtime_ns or before.st_ino != after.st_ino):
            raise ValueError('Source changed during snapshot; stop the VM before retrying')
        document = dict(format='DefenderOS.OfflineSnapshot', schema=VERSION, snapshot_id=name,
                        created_utc=datetime.now(timezone.utc).isoformat(),
                        source_name=source.name, image_file='disk.img', bytes=copied,
                        sha256=digest, label=label)
        if private:
            document = sign_document(document, private)
        temp = folder / 'manifest.json.tmp'
        with temp.open('x', encoding='utf-8') as handle:
            json.dump(document, handle, sort_keys=True, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(folder / 'manifest.json')
        sync_dir(folder)
        sync_dir(store)
        return document
    except Exception:
        shutil.rmtree(folder)
        raise


def open_snapshot(store: Path, snapshot_id: str, trusted_public: Path | None = None) -> tuple[dict, Path, str]:
    # Only IDs generated by our tool; prevent path traversal through user input
    if '/' in snapshot_id or '\\' in snapshot_id or snapshot_id.startswith('.') or len(snapshot_id) > 64:
        raise ValueError('Invalid snapshot identifier')
    folder = store.resolve() / snapshot_id
    manifest = folder / 'manifest.json'
    document = json.loads(manifest.read_text('utf-8'))
    if document.get('format') != 'DefenderOS.OfflineSnapshot' or document.get('schema') != VERSION or document.get('snapshot_id') != snapshot_id:
        raise ValueError('Unknown snapshot manifest or mismatched identifier')
    if document.get('image_file') != 'disk.img' or not isinstance(document.get('bytes'), int) or document['bytes'] < 0:
        raise ValueError('Invalid snapshot content metadata')
    image = require_regular(folder / 'disk.img')
    if image.parent != folder.resolve():
        raise ValueError('Snapshot image escapes snapshot folder')
    trust = verify_document(document, trusted_public)
    actual, size = hash_file(image)
    if size != document['bytes'] or actual != document.get('sha256'):
        raise ValueError('Snapshot content hash mismatch')
    return document, image, trust


def restore(store: Path, snapshot_id: str, target: Path, force: bool = False,
            trusted_public: Path | None = None) -> dict:
    document, image, trust = open_snapshot(store, snapshot_id, trusted_public)
    target = target.absolute()
    if target.is_symlink():
        raise ValueError('Refusing to overwrite a symlink')
    if target.exists():
        require_regular(target)
        if not force:
            raise ValueError('Existing target requires explicit --force (VM must be stopped)')
    elif not target.parent.is_dir():
        raise ValueError('Target parent directory does not exist')
    temp = target.with_name(target.name + '.defender-restore-' + uuid.uuid4().hex[:10] + '.tmp')
    previous = target.with_name(target.name + '.pre-restore-' + snapshot_id)
    if previous.exists():
        raise ValueError('Pre-restore backup already exists; choose another restore target')
    moved_old = False
    try:
        digest, copied = copy_sync(image, temp)
        if digest != document['sha256'] or copied != document['bytes'] or hash_file(temp) != (digest, copied):
            raise ValueError('Restored staging image verification failed')
        if target.exists():
            os.replace(target, previous)  # retain prior image for manual recovery
            moved_old = True
        try:
            os.replace(temp, target)
        except Exception:
            if moved_old:
                os.replace(previous, target)
            raise
        sync_dir(target.parent)
        return {'status': 'restored offline image', 'target': str(target),
                'previous_image': str(previous) if moved_old else None,
                'sha256': digest, 'trust': trust}
    finally:
        temp.unlink(missing_ok=True)


def inspect_fat(image: Path, repair: bool, output: Path | None) -> dict:
    image = require_regular(image)
    executable = shutil.which('fsck.fat') or shutil.which('dosfsck')
    if executable is None:
        raise RuntimeError('fsck.fat is unavailable on this host')
    if not repair:
        completed = subprocess.run([executable, '-n', str(image)], capture_output=True, text=True, timeout=300)
        return {'exit_code': completed.returncode, 'stdout': completed.stdout, 'stderr': completed.stderr,
                'read_only': True}
    if output is None or output.exists():
        raise ValueError('Repair requires a NEW --output file path, never the source image')
    copied, _ = copy_sync(image, output)
    try:
        completed = subprocess.run([executable, '-a', str(output)], capture_output=True, text=True, timeout=300)
        repaired_hash, repaired_size = hash_file(output)
        return {'exit_code': completed.returncode, 'stdout': completed.stdout, 'stderr': completed.stderr,
                'original_sha256': copied, 'repaired_sha256': repaired_hash,
                'bytes': repaired_size, 'output': str(output), 'original_unchanged': True}
    except Exception:
        output.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    make = commands.add_parser('create', help='Snapshot a stopped VM image')
    make.add_argument('image', type=Path)
    make.add_argument('--store', type=Path, required=True)
    make.add_argument('--label', default='manual restore point')
    make.add_argument('--sign-key', type=Path)
    verify = commands.add_parser('verify')
    verify.add_argument('id'); verify.add_argument('--store', type=Path, required=True)
    verify.add_argument('--trusted-key', type=Path)
    ls = commands.add_parser('list'); ls.add_argument('--store', type=Path, required=True)
    recovery = commands.add_parser('restore', help='Restore to offline image file, preserving old as pre-restore')
    recovery.add_argument('id'); recovery.add_argument('--store', type=Path, required=True)
    recovery.add_argument('--target', type=Path, required=True)
    recovery.add_argument('--trusted-key', type=Path)
    recovery.add_argument('--force', action='store_true')
    check = commands.add_parser('fat-check', help='Check a FAT volume image offline (not a partitioned disk image)')
    check.add_argument('image', type=Path); check.add_argument('--repair', action='store_true')
    check.add_argument('--output', type=Path)
    keys = commands.add_parser('generate-keys', help='Create separate offline signing and trusted public keys')
    keys.add_argument('--private', type=Path, required=True); keys.add_argument('--public', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == 'create':
            result = snapshot(args.store, args.image, args.label, args.sign_key)
        elif args.action == 'verify':
            result, _, trust = open_snapshot(args.store, args.id, args.trusted_key)
            result = {'snapshot_id': result['snapshot_id'], 'status': 'verified', 'trust': trust,
                      'sha256': result['sha256'], 'bytes': result['bytes']}
        elif args.action == 'restore':
            result = restore(args.store, args.id, args.target, args.force, args.trusted_key)
        elif args.action == 'fat-check':
            result = inspect_fat(args.image, args.repair, args.output)
        elif args.action == 'list':
            result = []
            if args.store.exists():
                for path in sorted(args.store.iterdir()):
                    if path.is_dir() and (path / 'manifest.json').exists():
                        try:
                            document = json.loads((path / 'manifest.json').read_text('utf-8'))
                            result.append({'id': path.name, 'label': document.get('label'), 'bytes': document.get('bytes')})
                        except (ValueError, OSError):
                            result.append({'id': path.name, 'error': 'invalid manifest'})
        else:
            serialization, Ed25519PrivateKey, _ = signing_keys()
            if args.private.exists() or args.public.exists():
                raise ValueError('Key files already exist; refusing overwrite')
            private = Ed25519PrivateKey.generate()
            args.private.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            os.chmod(args.private, 0o600)
            args.public.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))
            result = {'private': str(args.private), 'public': str(args.public)}
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
