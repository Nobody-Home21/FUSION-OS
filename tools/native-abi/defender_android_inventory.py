#!/usr/bin/env python3
"""Safe, read-only Android APK native-dependency inventory.

No APK installation/execution, DEX interpretation, or signature validation.
ZIP metadata inspection identifies native ELF libraries and CPU ABI needs;
Android API/framework dependencies still require an independent runtime.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

MAX_ENTRIES = 10000
MAX_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024
MAX_ONE_ENTRY = 128 * 1024 * 1024
MAX_RATIO = 5000
ANDROID_ABIS = {'x86', 'x86_64', 'arm64-v8a', 'armeabi-v7a', 'riscv64', 'armeabi', 'mips', 'mips64'}
DEX_NAME = re.compile(r'classes([2-9][0-9]*)?\.dex\Z')


def inspect_apk(apk_path: Path) -> dict:
    if apk_path.is_symlink() or not apk_path.is_file() or apk_path.stat().st_size > 1024 * 1024 * 1024:
        raise ValueError('APK must be an ordinary file under 1 GiB')
    abis: dict[str, list[str]] = {}
    dex: list[str] = []
    manifest = False
    resources = False
    total = 0
    names: set[str] = set()
    with zipfile.ZipFile(apk_path) as apk:
        entries = apk.infolist()
        if not entries or len(entries) > MAX_ENTRIES:
            raise ValueError('Unreasonable APK entry count')
        for entry in entries:
            name = entry.filename
            path = PurePosixPath(name)
            if not name or name.startswith('/') or '\\' in name or ':' in name or \
                    any(part in ('', '..', '.') for part in name.strip('/').split('/')) or \
                    entry.flag_bits & 1:
                raise ValueError('Unsafe or encrypted APK entry')
            if name in names:
                raise ValueError('Duplicate APK ZIP entry')
            names.add(name)
            mode = (entry.external_attr >> 16) & 0xffff
            if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError('APK special file or symbolic link forbidden')
            if entry.file_size > MAX_ONE_ENTRY:
                raise ValueError('Oversize APK entry')
            total += entry.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError('APK uncompressed content exceeds safety limit')
            if entry.file_size and entry.file_size > MAX_RATIO * max(1, entry.compress_size):
                raise ValueError('Excessive archive expansion ratio')
            if entry.is_dir():
                continue
            if name == 'AndroidManifest.xml':
                manifest = True
            elif name == 'resources.arsc':
                resources = True
            elif DEX_NAME.fullmatch(name):
                dex.append(name)
                with apk.open(entry) as stream:
                    magic = stream.read(8)
                if len(magic) != 8 or magic[:4] != b'dex\n' or magic[7] != 0 or \
                        not all(48 <= x <= 57 for x in magic[4:7]):
                    raise ValueError('Invalid Android DEX magic')
            elif len(path.parts) == 3 and path.parts[0] == 'lib' and \
                    path.parts[1] in ANDROID_ABIS and path.name.endswith('.so'):
                abis.setdefault(path.parts[1], []).append(path.name)
                with apk.open(entry) as stream:
                    if stream.read(4) != b'\x7fELF':
                        raise ValueError('APK native library has invalid ELF header')
    if not manifest or not dex:
        raise ValueError('APK requires AndroidManifest.xml and at least one validated classes.dex')
    return {
        'format': 'DefenderOS.AndroidDependencyInventory', 'schema': 1,
        'apk_name': apk_path.name, 'android_manifest': manifest,
        'compiled_resources': resources, 'dex_files': sorted(dex),
        'native_libraries_by_abi': {k: sorted(v) for k, v in sorted(abis.items())},
        'independent_android_runtime_required': True,
        'signature_authenticated': False,
        'executable_on_defenderos': False,
        'note': 'Inventory only. Android ART, Binder, JNI, APIs and application isolation are not provided.'
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    a = parser.parse_args()
    try:
        print(json.dumps(inspect_apk(a.apk), sort_keys=True, indent=2))
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError) as error:
        parser.exit(1, f'REJECTED: {error}\n')


if __name__ == '__main__':
    main()
