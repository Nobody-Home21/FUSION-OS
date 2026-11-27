#!/usr/bin/env python3
"""DefenderOS Native App SDK: offline authenticated .dapp bundles.

This is an independent host-side developer and installer workflow. It does
NOT change the kernel's existing DPK2 HMAC trust model, sandbox applications,
or make any permissions enforceable by the running DefenderOS kernel.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from defender_recovery import canonical, signing_keys, sync_dir

FORMAT = 'DefenderOS.NativeAppBundle'
MAX_FILES = 2048
MAX_UNPACKED = 1024 * 1024 * 1024
API_VERSION = 1
CAPABILITIES = frozenset({'filesystem.read', 'filesystem.write', 'network.client',
                          'clipboard', 'notifications', 'audio.playback'})


def validate_id(value: str) -> None:
    if not re.fullmatch(r'[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+', value) or len(value) > 96:
        raise ValueError('App ID must be reverse DNS lowercase, e.g. com.example.editor')


def normalized_path(value: str) -> str:
    path = PurePosixPath(value)
    if ('\\' in value or '\x00' in value or path.is_absolute() or '..' in path.parts or
            value.startswith('./') or value.startswith('/') or ':' in value or not path.parts or
            str(path) != value or any(part in ('', '.', '..') for part in value.split('/'))):
        raise ValueError(f'Unsafe or noncanonical archive path: {value!r}')
    if len(value) >= 240 or not value.isascii():
        raise ValueError('Payload paths must be ASCII and fit Fusion OS VFS limits')
    forbidden = {'con', 'prn', 'aux', 'nul', 'clock$'} | {f'com{i}' for i in range(1, 10)} | {f'lpt{i}' for i in range(1, 10)}
    for part in value.split('/'):
        if (len(part) > 63 or part.endswith(('.', ' ')) or
                not re.fullmatch(r'[A-Za-z0-9._-]+', part) or
                part.split('.')[0].casefold() in forbidden):
            raise ValueError(f'Nonportable Fusion OS filename: {part!r}')
    return value


def manifest_from_tree(directory: Path, app_id: str, version: str, entrypoint: str,
                       capabilities: list[str]) -> dict:
    validate_id(app_id)
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?', version):
        raise ValueError('Version must use semantic X.Y.Z format')
    entrypoint = normalized_path(entrypoint)
    if any(value not in CAPABILITIES for value in capabilities):
        raise ValueError('Unknown requested capability')
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Input must be a real application directory')
    listing: list[dict] = []
    total = 0
    case_names = set()
    for parent, dirs, files in os.walk(directory, followlinks=False):
        dirs.sort(); files.sort()
        for name in dirs:
            if (Path(parent) / name).is_symlink():
                raise ValueError('App payload may not contain symlinks')
        for name in files:
            path = Path(parent) / name
            if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
                raise ValueError('Only regular files are allowed in application packages')
            relative = normalized_path(path.relative_to(directory).as_posix())
            if relative == '.package-manifest.json':
                raise ValueError('Reserved metadata name cannot be shipped in payload')
            if relative.casefold() in case_names:
                raise ValueError('Filename case collision on a case-insensitive target volume')
            case_names.add(relative.casefold())
            if path.stat().st_size > MAX_UNPACKED - total:
                raise ValueError('Application payload exceeds size limit')
            data = path.read_bytes()
            total += len(data)
            if total > MAX_UNPACKED or len(listing) >= MAX_FILES:
                raise ValueError('Application archive exceeds file or byte limits')
            listing.append(dict(path=relative, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    if not listing or not any(item['path'] == entrypoint for item in listing):
        raise ValueError('Entrypoint file must exist in application tree')
    return dict(format=FORMAT, schema=1, api_version=API_VERSION,
                id=app_id, version=version, entrypoint=entrypoint,
                requested_capabilities=sorted(set(capabilities)), files=listing)


def sign_manifest(manifest: dict, key: Path) -> dict:
    serialization, Ed25519PrivateKey, _ = signing_keys()
    private = serialization.load_pem_private_key(key.read_bytes(), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError('Only Ed25519 signing keys are supported')
    public = private.public_key().public_bytes(serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)
    return dict(algorithm='Ed25519', key_id=hashlib.sha256(public).hexdigest(),
                signature=base64.b64encode(private.sign(canonical(manifest))).decode('ascii'))


def make_bundle(source: Path, archive: Path, app_id: str, version: str,
                entrypoint: str, requested: list[str], sign_key: Path) -> dict:
    if archive.exists() or archive.is_symlink():
        raise ValueError('Refusing to overwrite an existing package')
    source = source.resolve()
    manifest = manifest_from_tree(source, app_id, version, entrypoint, requested)
    signature = sign_manifest(manifest, sign_key)
    try:
        with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_STORED,
                             allowZip64=False) as z:
            for name, data in (('manifest.json', canonical(manifest)),
                               ('signature.json', canonical(signature))):
                z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data)
            for item in manifest['files']:
                data = (source / item['path']).read_bytes()
                if hashlib.sha256(data).hexdigest() != item['sha256'] or len(data) != item['size']:
                    raise ValueError('Source changed during packaging')
                z.writestr(zipfile.ZipInfo('payload/' + item['path'], (2020, 1, 1, 0, 0, 0)), data)
        return dict(bundle=str(archive), id=app_id, version=version,
                    publisher_key=signature['key_id'], files=len(manifest['files']))
    except BaseException:
        archive.unlink(missing_ok=True)
        raise


def verify_bundle(archive: Path, trusted_public: Path) -> dict:
    serialization, _, Ed25519PublicKey = signing_keys()
    public = serialization.load_pem_public_key(trusted_public.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError('Expected Ed25519 public key')
    key_raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with zipfile.ZipFile(archive, 'r') as z:
        infos = z.infolist()
        names = [i.filename for i in infos]
        if len(names) != len(set(names)) or len(infos) > MAX_FILES + 2:
            raise ValueError('Duplicate names or too many files')
        if 'manifest.json' not in names or 'signature.json' not in names:
            raise ValueError('Manifest/signature missing')
        if any(i.is_dir() or (i.external_attr >> 16) & 0o170000 == stat.S_IFLNK for i in infos):
            raise ValueError('Directory or symlink archive entry rejected')
        if any(i.file_size > MAX_UNPACKED or i.compress_size > MAX_UNPACKED for i in infos):
            raise ValueError('Archive member exceeds allowed size')
        if sum(i.file_size for i in infos) > MAX_UNPACKED:
            raise ValueError('Archive exceeds maximum unpacked size')
        if z.getinfo('manifest.json').file_size > 2 * 1024 * 1024 or z.getinfo('signature.json').file_size > 16 * 1024:
            raise ValueError('Package metadata is unexpectedly large')
        manifest = json.loads(z.read('manifest.json'))
        signature = json.loads(z.read('signature.json'))
        if manifest.get('format') != FORMAT or manifest.get('schema') != 1 or manifest.get('api_version') != API_VERSION:
            raise ValueError('Unsupported native app manifest/ABI')
        if canonical(manifest) != z.read('manifest.json'):
            raise ValueError('Noncanonical manifest encoding')
        validate_id(manifest['id'])
        if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?', manifest['version']):
            raise ValueError('Bad package version')
        if signature.get('algorithm') != 'Ed25519' or signature.get('key_id') != hashlib.sha256(key_raw).hexdigest():
            raise ValueError('Package signer does not match trusted key')
        public.verify(base64.b64decode(signature['signature'], validate=True), canonical(manifest))
        capabilities = manifest.get('requested_capabilities')
        if not isinstance(capabilities, list) or any(c not in CAPABILITIES for c in capabilities):
            raise ValueError('Invalid requested capabilities')
        items = manifest.get('files')
        if not isinstance(items, list) or not items or len(items) > MAX_FILES:
            raise ValueError('Missing/invalid package file list')
        expected = {'manifest.json', 'signature.json'}
        names_normalized = set()
        total = 0
        for item in items:
            name = normalized_path(item['path'])
            member = 'payload/' + name
            if member.casefold() in names_normalized:
                raise ValueError('Case-insensitive path collision')
            names_normalized.add(member.casefold())
            expected.add(member)
            if not isinstance(item['size'], int) or item['size'] < 0:
                raise ValueError('Bad file size')
            if member not in names or z.getinfo(member).file_size != item['size']:
                raise ValueError('Package file missing or size mismatch')
            digest = hashlib.sha256()
            size = 0
            with z.open(member) as src:
                while data := src.read(1024 * 1024):
                    size += len(data)
                    if size > item['size'] or total + size > MAX_UNPACKED:
                        raise ValueError('Package payload exceeds declared size')
                    digest.update(data)
            total += size
            if size != item['size'] or digest.hexdigest() != item['sha256']:
                raise ValueError('Package SHA-256 content mismatch')
        if set(names) != expected or manifest['entrypoint'] not in {f['path'] for f in items}:
            raise ValueError('Unexpected content or missing entrypoint')
        return manifest


def install(archive: Path, trusted_public: Path, root: Path, replace: bool) -> dict:
    # Offline extraction only. NO execution and NO kernel registry modification.
    manifest = verify_bundle(archive, trusted_public)
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Install root must already exist and not be a symlink')
    destination = root / (manifest['id'] + '-' + manifest['version'])
    backup = root / (destination.name + '.previous')
    if destination.is_symlink() or backup.is_symlink() or backup.exists():
        raise ValueError('Unsafe/stale destination or backup')
    if destination.exists() and not replace:
        raise ValueError('Application version already exists; --replace to preserve current as .previous')
    stage = Path(tempfile.mkdtemp(prefix='.dapp-stage-', dir=root))
    try:
        with zipfile.ZipFile(archive) as z:
            for item in manifest['files']:
                name = normalized_path(item['path'])
                target = stage.joinpath(*PurePosixPath(name).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                length = 0
                with z.open('payload/' + name) as src, target.open('xb') as out:
                    while chunk := src.read(1024 * 1024):
                        length += len(chunk)
                        if length > item['size']:
                            raise ValueError('Unpacked file exceeds declared size')
                        out.write(chunk)
                        digest.update(chunk)
                    out.flush(); os.fsync(out.fileno())
                if length != item['size'] or digest.hexdigest() != item['sha256']:
                    raise ValueError('Staged file failed content verification')
            metadata = stage / '.package-manifest.json'
            metadata.write_bytes(canonical(manifest))
        # ZIP is independently re-verified after staging to detect source changes.
        verify_bundle(archive, trusted_public)
        if destination.exists():
            os.replace(destination, backup)
        try:
            os.replace(stage, destination)
        except Exception:
            if backup.exists() and not destination.exists():
                os.replace(backup, destination)
            raise
        sync_dir(root)
        return dict(status='installed to offline directory (not registered in Fusion OS)',
                    path=str(destination), previous=str(backup) if backup.exists() else None,
                    requested_capabilities=manifest['requested_capabilities'],
                    enforced_capabilities=False)
    finally:
        if stage.exists(): shutil.rmtree(stage)


def rollback(root: Path, app_id: str, version: str) -> dict:
    """Offline manual rollback of an installed app, retaining the failed tree."""
    validate_id(app_id)
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?', version):
        raise ValueError('Invalid version')
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Invalid app install root')
    destination = root / f'{app_id}-{version}'
    previous = root / (destination.name + '.previous')
    failed = root / (destination.name + '.failed')
    if any(p.is_symlink() for p in (destination, previous, failed)):
        raise ValueError('Symlink path refused')
    if not destination.is_dir() or not previous.is_dir() or failed.exists():
        raise ValueError('Missing current/previous app or failed archive already exists')
    os.replace(destination, failed)
    try:
        os.replace(previous, destination)
    except Exception:
        os.replace(failed, destination)
        raise
    sync_dir(root)
    return dict(status='offline application directory rolled back',
                restored=str(destination), failed_version=str(failed))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest='action', required=True)
    pack = commands.add_parser('pack')
    pack.add_argument('--source', type=Path, required=True)
    pack.add_argument('--output', type=Path, required=True)
    pack.add_argument('--id', required=True)
    pack.add_argument('--version', required=True)
    pack.add_argument('--entrypoint', required=True)
    pack.add_argument('--capability', action='append', default=[])
    pack.add_argument('--sign-key', type=Path, required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('bundle', type=Path)
    verify.add_argument('--trusted-key', required=True, type=Path)
    put = commands.add_parser('install')
    put.add_argument('bundle', type=Path)
    put.add_argument('--trusted-key', required=True, type=Path)
    put.add_argument('--root', required=True, type=Path)
    put.add_argument('--replace', action='store_true')
    back = commands.add_parser('rollback')
    back.add_argument('--root', required=True, type=Path)
    back.add_argument('--id', required=True)
    back.add_argument('--version', required=True)
    args = p.parse_args()
    try:
        if args.action == 'pack':
            report = make_bundle(args.source, args.output, args.id, args.version,
                                 args.entrypoint, args.capability, args.sign_key)
        elif args.action == 'verify':
            manifest = verify_bundle(args.bundle, args.trusted_key)
            report = dict(status='authenticated', id=manifest['id'],
                          version=manifest['version'], files=len(manifest['files']))
        elif args.action == 'install':
            report = install(args.bundle, args.trusted_key, args.root, args.replace)
        else:
            report = rollback(args.root, args.id, args.version)
        print(json.dumps(report, indent=2))
        return 0
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
