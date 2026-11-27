#!/usr/bin/env python3
"""FUSION OS SquashFS/Zstandard runtime image builder and offline verifier.

This is a host-side authoring/extraction utility, NOT a freestanding kernel
SquashFS decoder. A compact installer requires a certified guest extractor.
Never change or remove any file in the existing verified runtime source.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile

SCHEMA = 'fusionos-compact-runtime-v1'
IMAGE_NAME = 'COMPAT-RUNTIME.SQFS'
CATALOG_NAME = 'COMPAT-RUNTIME.CATALOG.json'
EPOCH = 1784419200


def fail(message: str):
    raise ValueError(message)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def validate_relative(value: object) -> str:
    if not isinstance(value, str) or not value or '\\' in value or '\n' in value or '\r' in value or '\0' in value:
        fail('invalid runtime relative path')
    p = PurePosixPath(value)
    if p.is_absolute() or any(x in ('', '.', '..') for x in value.split('/')) or p.as_posix() != value:
        fail(f'unsafe runtime path: {value!r}')
    if not value.startswith(('SYSTEM/', 'CONFIG/', 'PROGRAMDATA/', 'SHARES/', 'SPOOL/', 'USERS/', 'TEMP/')):
        fail(f'unapproved runtime root: {value!r}')
    return value


def validate_tree(source: Path, *, hashes: bool = True) -> dict:
    root = source.resolve(strict=True)
    if not root.is_dir():
        fail('runtime source must be a directory')
    manifest_file = root / 'SYSTEM/RUNTIME/runtime-manifest.json'
    sidecar = root / 'SYSTEM/RUNTIME/runtime-manifest.sha256'
    if not manifest_file.is_file() or not sidecar.is_file():
        fail('verified runtime manifest and SHA-256 sidecar are required')
    actual = sha256(manifest_file)
    claimed = sidecar.read_text(encoding='ascii').split()[0].lower()
    if len(claimed) != 64 or claimed != actual:
        fail('runtime manifest sidecar mismatch')
    manifest = json.loads(manifest_file.read_text(encoding='utf-8'))
    if manifest.get('schema') != 4 or manifest.get('architecture') != 'x86_64':
        fail('unsupported runtime schema or architecture')
    records = manifest.get('files')
    if not isinstance(records, list) or not records:
        fail('empty/incomplete runtime file inventory')
    expected = {}
    total = 0
    for item in records:
        name = validate_relative(item.get('path'))
        if name in expected:
            fail(f'duplicate runtime file: {name}')
        digest = item.get('sha256')
        size = item.get('bytes')
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdefABCDEF' for c in digest):
            fail(f'invalid SHA-256 in runtime manifest: {name}')
        if type(size) is not int or size < 0:
            fail(f'invalid runtime file size: {name}')
        expected[name] = (size, digest.lower())
        total += size
    extras = {'SYSTEM/RUNTIME/runtime-manifest.json', 'SYSTEM/RUNTIME/runtime-manifest.sha256'}
    found = set()
    metadata_hash = hashlib.sha256()
    root_stat = root.stat()
    metadata_hash.update(f'root {stat.S_IMODE(root_stat.st_mode)} {root_stat.st_uid} {root_stat.st_gid} {root_stat.st_mtime_ns}\n'.encode())
    for dirname, directories, files in os.walk(root, topdown=True, followlinks=False):
        for entry in sorted(directories + files):
            path = Path(dirname) / entry
            info = path.lstat()
            mode = info.st_mode
            if stat.S_ISLNK(mode) or not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                fail(f'special file or symlink in runtime source: {path}')
            kind = 'd' if stat.S_ISDIR(mode) else 'f'
            metadata_hash.update((f'{kind} {path.relative_to(root).as_posix()} '
                f'{stat.S_IMODE(mode)} {info.st_uid} {info.st_gid} {info.st_size if kind == "f" else 0} '
                f'{info.st_mtime_ns}\n').encode('utf-8'))
        for filename in files:
            path = Path(dirname) / filename
            name = path.relative_to(root).as_posix()
            if name not in expected and name not in extras:
                fail(f'unmanifested runtime file: {name}')
            if name in found:
                fail(f'duplicate runtime file during walk: {name}')
            found.add(name)
            if name in expected:
                size, digest = expected[name]
                if path.stat().st_size != size:
                    fail(f'runtime file size mismatch: {name}')
                if hashes and sha256(path) != digest:
                    fail(f'runtime file SHA-256 mismatch: {name}')
    if found != set(expected) | extras:
        fail(f'runtime inventory missing files: {len((set(expected) | extras) - found)}')
    inventory_hash = hashlib.sha256()
    for name, (size, digest) in sorted(expected.items()):
        inventory_hash.update(f'{digest} {size} {name}\n'.encode('utf-8'))
    return {'runtimeManifestSha256': actual, 'fileInventorySha256': inventory_hash.hexdigest(),
            'sourceMetadataSha256': metadata_hash.hexdigest(),
            'fileCount': len(expected) + len(extras), 'sourceBytes': total + manifest_file.stat().st_size + sidecar.stat().st_size,
            'manifestFileCount': len(expected)}


def checked_image(image: Path, catalog: Path, *, require_tool=True) -> dict:
    data = json.loads(catalog.read_text(encoding='utf-8'))
    if data.get('schema') != SCHEMA or data.get('format') != 'squashfs-v4' or data.get('compression') != 'zstd':
        fail('invalid/unsupported compact payload catalog')
    if data.get('archive') != IMAGE_NAME or data.get('archiveSha256') != sha256(image):
        fail('compressed payload SHA-256 mismatch')
    if data.get('archiveBytes') != image.stat().st_size or image.stat().st_size < 96:
        fail('compressed payload file size mismatch')
    with image.open('rb') as src:
        if src.read(4) != b'hsqs':
            fail('compressed image is not SquashFS v4')
        src.seek(28)
        if int.from_bytes(src.read(2), 'little') != 4:
            fail('unsupported SquashFS major version')
        src.seek(20)
        if int.from_bytes(src.read(2), 'little') != 6:
            fail('expected SquashFS Zstandard compressor id 6')
    if require_tool:
        tool = shutil.which('unsquashfs')
        if tool is None:
            fail('unsquashfs required to verify compressed payload (install squashfs-tools in WSL)')
        command = subprocess.run([tool, '-stat', str(image)], capture_output=True, text=True)
        if command.returncode:
            fail('unsquashfs could not parse image: ' + command.stderr.strip()[:400])
    return data


def cat_member(image: Path, name: str) -> bytes:
    tool = shutil.which('unsquashfs')
    if not tool:
        fail('unsquashfs not installed')
    result = subprocess.run([tool, '-cat', str(image), name], capture_output=True)
    if result.returncode:
        fail(f'unable to read compressed runtime member: {name}')
    return result.stdout


def build(args):
    source = args.source.resolve(strict=True)
    image, catalog = args.image, args.catalog
    image.parent.mkdir(parents=True, exist_ok=True)
    catalog.parent.mkdir(parents=True, exist_ok=True)
    if image.parent.resolve() != catalog.parent.resolve():
        fail('image and catalog must share one output directory for atomic/cache handling')
    # A cache hit still requires every source file to match the vendor manifest;
    # this avoids reuse of stale images against tampered runtime sources.
    source_info = validate_tree(source, hashes=True)
    if image.is_file() and catalog.is_file() and not args.force:
        try:
            prior = checked_image(image, catalog)
            if (prior['runtimeManifestSha256'] == source_info['runtimeManifestSha256']
                and prior['fileInventorySha256'] == source_info['fileInventorySha256']
                and prior.get('sourceMetadataSha256') == source_info['sourceMetadataSha256']):
                print('[COMPACT] CACHE HIT: checked source, SquashFS image SHA-256, and catalog all match.')
                return prior
        except (ValueError, OSError, json.JSONDecodeError):
            pass
    compressor = shutil.which('mksquashfs')
    if not compressor or not shutil.which('unsquashfs'):
        fail('mksquashfs and unsquashfs required (WSL: sudo apt-get install squashfs-tools)')
    with tempfile.TemporaryDirectory(prefix='.fusion-compact-', dir=image.parent) as temp:
        tempdir = Path(temp)
        tmp_image = tempdir / IMAGE_NAME
        cmd = [compressor, str(source), str(tmp_image), '-noappend', '-no-progress',
               '-comp', 'zstd', '-Xcompression-level', str(args.level),
               '-b', str(args.block_size), '-processors', str(args.processors),
               '-mkfs-time', str(args.epoch)]
        print('[COMPACT] Creating SquashFS/Zstandard; duplicate file blocks and hardlinks are handled by mksquashfs.', flush=True)
        subprocess.run(cmd, check=True)
        if tmp_image.stat().st_size >= 4294967296:
            fail('compressed archive exceeds the current FUSION OS ISO9660 file-size ABI (4 GiB); '
                 'increase compression or introduce a certified multi-part reader before making compact media')
        temp_catalog = tempdir / CATALOG_NAME
        result = {**source_info, 'schema': SCHEMA, 'format': 'squashfs-v4', 'compression': 'zstd',
                  'archive': IMAGE_NAME, 'archiveBytes': tmp_image.stat().st_size,
                  'archiveSha256': sha256(tmp_image), 'blockBytes': args.block_size,
                  'compressionLevel': args.level, 'imageRoot': '/', 'installationRoot': '/',
                  'sourceFilesHaveNoSymlinks': True, 'sourceDateEpoch': args.epoch}
        temp_catalog.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        checked_image(tmp_image, temp_catalog)
        source_manifest = source / 'SYSTEM/RUNTIME/runtime-manifest.json'
        if hashlib.sha256(cat_member(tmp_image, 'SYSTEM/RUNTIME/runtime-manifest.json')).hexdigest() != sha256(source_manifest):
            fail('round-trip compressed runtime manifest differs from the source')
        # Read and verify at least one non-metadata payload file from inside the image.
        manifest = json.loads(source_manifest.read_text(encoding='utf-8'))
        candidate = min(manifest['files'], key=lambda item: item['path'])
        if hashlib.sha256(cat_member(tmp_image, candidate['path'])).hexdigest() != candidate['sha256'].lower():
            fail('compressed payload sample round-trip mismatch')
        os.replace(tmp_image, image)
        os.replace(temp_catalog, catalog)
        print(f"[COMPACT] Image: {result['archiveBytes']:,} bytes from {source_info['sourceBytes']:,} runtime bytes.")
        return result


def verify(args):
    data = checked_image(args.image, args.catalog)
    digest = hashlib.sha256(cat_member(args.image, 'SYSTEM/RUNTIME/runtime-manifest.json')).hexdigest()
    if digest != data['runtimeManifestSha256']:
        fail('SquashFS runtime manifest member SHA-256 mismatch')
    if getattr(args, 'source', None):
        src = validate_tree(args.source, hashes=True)
        if src['runtimeManifestSha256'] != data['runtimeManifestSha256'] or src['fileInventorySha256'] != data['fileInventorySha256']:
            fail('compressed image does not match verified source inventory')
    print('[COMPACT] PASS: archive digest, SquashFS superblock, and internal runtime manifest verified.')
    return data


def extract(args):
    data = verify(args)
    destination = args.destination.absolute()
    if destination.exists():
        fail('destination already exists; refusing to overwrite or merge into existing files')
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Use a sibling staging directory; never extract untrusted archive entries
    # directly into an existing system tree.
    with tempfile.TemporaryDirectory(prefix='.fusion-runtime-extract-', dir=destination.parent) as work:
        stage = Path(work) / 'runtime'
        command = ['unsquashfs', '-no-progress', '-processors', str(args.processors),
                   '-dest', str(stage), str(args.image)]
        subprocess.run(command, check=True)
        inspected = validate_tree(stage, hashes=True)
        if inspected['runtimeManifestSha256'] != data['runtimeManifestSha256'] or inspected['fileInventorySha256'] != data['fileInventorySha256']:
            fail('unpacked file inventory differs from signed catalog')
        # directory is promoted only after *every* runtime file has been hashed.
        os.replace(stage, destination)
        print(f'[COMPACT] PASS: expanded {inspected["fileCount"]} files with full SHA-256 verification to {destination}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest='command', required=True)
    b = subs.add_parser('build')
    b.add_argument('--source', type=Path, required=True)
    b.add_argument('--image', type=Path, required=True)
    b.add_argument('--catalog', type=Path, required=True)
    b.add_argument('--level', type=int, default=15, choices=range(1, 23), metavar='1..22')
    b.add_argument('--block-size', type=int, default=262144, choices=(65536, 131072, 262144, 524288, 1048576))
    b.add_argument('--processors', type=int, default=4)
    b.add_argument('--epoch', type=int, default=EPOCH)
    b.add_argument('--force', action='store_true')
    v = subs.add_parser('verify')
    v.add_argument('--image', type=Path, required=True)
    v.add_argument('--catalog', type=Path, required=True)
    v.add_argument('--source', type=Path)
    e = subs.add_parser('extract')
    e.add_argument('--image', type=Path, required=True)
    e.add_argument('--catalog', type=Path, required=True)
    e.add_argument('--destination', type=Path, required=True)
    e.add_argument('--processors', type=int, default=4)
    args = p.parse_args()
    if getattr(args, 'processors', 1) < 1 or getattr(args, 'processors', 1) > 64:
        p.error('--processors must be in range 1..64')
    try:
        if args.command == 'build': build(args)
        elif args.command == 'verify': verify(args)
        else: extract(args)
    except (ValueError, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        raise SystemExit(f'FUSION OS compact runtime: {exc}')


if __name__ == '__main__':
    main()
