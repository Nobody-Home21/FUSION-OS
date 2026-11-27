#!/usr/bin/env python3
"""Signable manifest of a FUSION OS ISO INSTALL tree without duplicating runtime bytes.

Input payload is grafted under ISO /INSTALL; the overlay is the staged /INSTALL
folder.  Strict collision rejection protects xorriso's mapping and ensures that
hashed data corresponds to exactly one source path.  No source files are changed.
"""

import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys

EXCLUDED_NAMES = frozenset({'PAYLOAD.MANIFEST', 'PAYLOAD.MANIFEST.p7s'})


def iter_regular_files(root: Path):
    for parent, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        for dirname in dirnames:
            path = Path(parent) / dirname
            mode = os.lstat(path).st_mode
            if not stat.S_ISDIR(mode):
                raise ValueError(f'ISO source contains an unsupported directory entry: {path}')
        for name in filenames:
            path = Path(parent) / name
            mode = os.lstat(path).st_mode
            if not stat.S_ISREG(mode):
                raise ValueError(f'ISO source contains a symlink or special file: {path}')
            yield path.relative_to(root).as_posix(), path


def collect(root: Path, *, input_payload=False):
    result = {}
    if root.is_dir():
        for name, path in iter_regular_files(root):
            if path.name in EXCLUDED_NAMES:
                if input_payload:
                    raise ValueError(f'input runtime carries stale payload-signing metadata: {name}; '
                                     'regenerate the ISO with an unsigned runtime directory')
                continue
            if name in result:
                raise ValueError(f'duplicate ISO source path: {name}')
            result[name] = path
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--overlay-dir', required=True, type=Path)
    parser.add_argument('--payload-dir', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--summary', type=Path)
    parser.add_argument('--extra-file', action='append', default=[], metavar='RELATIVE=HOSTFILE',
                        help='Grafted regular file hashed without copying it into the stage')
    args = parser.parse_args()
    if not args.overlay_dir.is_dir():
        parser.error('overlay directory not found')
    if args.payload_dir is not None and not args.payload_dir.is_dir():
        parser.error('payload directory not found')
    try:
        staged = collect(args.overlay_dir)
        source = collect(args.payload_dir, input_payload=True) if args.payload_dir else {}
        extras = {}
        for item in args.extra_file:
            name, separator, file_name = item.partition('=')
            if not separator or not name or name.startswith('/') or '\\' in name or any(
                    part in ('', '.', '..') for part in name.split('/')):
                raise ValueError(f'unsafe extra ISO graft declaration: {item!r}')
            source_file = Path(file_name)
            if not source_file.is_file() or source_file.is_symlink() or source_file.stat().st_size == 0:
                raise ValueError(f'non-regular or missing graft source: {file_name}')
            if name in extras or name in staged or name in source:
                raise ValueError(f'duplicate graft path: {name}')
            extras[name] = source_file
        source = {**source, **extras}
        # Reject both same-path file collisions and file-versus-directory
        # conflicts. Directory-to-directory merges remain safe.
        duplicates = sorted(set(staged) & set(source), key=lambda s: s.encode('utf-8'))
        if not duplicates:
            source_names, stage_names = set(source), set(staged)
            for name in source_names:
                components = name.split('/')
                if any('/'.join(components[:n]) in stage_names for n in range(1, len(components))):
                    duplicates.append(name)
            for name in stage_names:
                components = name.split('/')
                if any('/'.join(components[:n]) in source_names for n in range(1, len(components))):
                    duplicates.append(name)
        if duplicates:
            shown = ', '.join(duplicates[:5])
            raise ValueError(f'payload/installer file collisions ({len(duplicates)}): {shown}; '
                             'refusing ambiguous xorriso graft instead of signing a different file')
        records = {**source, **staged}
        total_bytes = 0
        with args.output.open('w', encoding='utf-8', newline='\n') as writer:
            for i, name in enumerate(sorted(records, key=lambda s: (b'INSTALL/' + s.encode('utf-8'))), 1):
                path = records[name]
                h = hashlib.sha256()
                with path.open('rb') as fh:
                    for chunk in iter(lambda: fh.read(8 * 1024 * 1024), b''):
                        h.update(chunk)
                        total_bytes += len(chunk)
                # Compatible with GNU sha256sum relative to the ISO root.
                if '\\' in name or '\n' in name or '\r' in name:
                    raise ValueError(f'unsupported ISO manifest filename: {name!r}')
                writer.write(f'{h.hexdigest()}  INSTALL/{name}\n')
        if args.summary:
            import json
            args.summary.write_text(json.dumps({'files': len(records), 'payloadBytes': total_bytes,
                                                'sourceFiles': len(source), 'graftedExtraFiles': len(extras), 'stageFiles': len(staged)})+'\n')
        print(f'[ISO] Signed payload inventory: {len(records)} files, {total_bytes:,} bytes; '
              f'{len(source)} files read directly from verified runtime (no second copy).', flush=True)
    except (ValueError, OSError) as exc:
        raise SystemExit(f'FUSION OS ISO manifest preparation failed: {exc}')


if __name__ == '__main__':
    main()
