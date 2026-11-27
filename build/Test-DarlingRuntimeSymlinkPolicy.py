#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from DarlingRuntimeSymlinkPolicy import (
    DARLING_OPTIONAL_DANGLING_LINKS,
    DARLING_RUNTIME_BINDINGS,
    classify_darling_optional_dangling_link,
    classify_darling_runtime_binding,
    resolve_darling_link_target,
    resolve_darling_terminal_path,
)


def load_module(filename: str, module_name: str):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise SystemExit(f'cannot load {filename}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_installer():
    return load_module('Install-DarlingRuntime.py', 'install_darling_runtime')


def make_link(root: Path, relative: str, target: str) -> Path:
    link = root / relative
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)
    return link


def write_minimal_elf(path: Path, *, elf_class: int, machine: int, elf_type: int = 2) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    ident = b"\x7fELF" + bytes((elf_class, 1, 1, 0)) + bytes(8)
    if elf_class == 1:
        header = struct.pack(
            "<16sHHIIIIIHHHHHH",
            ident, elf_type, machine, 1, 0, 0, 0, 0, 52, 0, 0, 40, 0, 0,
        )
    else:
        header = struct.pack(
            "<16sHHIQQQIHHHHHH",
            ident, elf_type, machine, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0,
        )
    path.write_bytes(header)


def optional_link_target(suffix: tuple[str, ...], expected_relative: tuple[str, ...]) -> str:
    if suffix == ("usr", "share", "man", "man1", "more.1"):
        return "less.1"
    return "/" + "/".join(expected_relative)


def main() -> int:
    base = '/usr/libexec/darling'
    for suffix, (target, reason, object_kind) in DARLING_RUNTIME_BINDINGS.items():
        absolute = base + '/' + '/'.join(suffix)
        record = classify_darling_runtime_binding(absolute, target)
        if record is None or record['reason'] != reason or record['object_kind'] != object_kind:
            raise SystemExit(f'approved Darling binding was not classified: {absolute}')
        try:
            classify_darling_runtime_binding(absolute, target + '.wrong')
        except ValueError:
            pass
        else:
            raise SystemExit(f'wrong Darling target was accepted: {absolute}')

    if len(DARLING_OPTIONAL_DANGLING_LINKS) != 32:
        raise SystemExit('Darling optional dangling-link policy does not cover all 32 reported aliases')
    for suffix, (expected_relative, reason, capability) in DARLING_OPTIONAL_DANGLING_LINKS.items():
        absolute = base + '/' + '/'.join(suffix)
        target = optional_link_target(suffix, expected_relative)
        expected_resolved = base + '/' + '/'.join(expected_relative)
        record = classify_darling_optional_dangling_link(
            absolute, target, resolved_target=expected_resolved
        )
        if record is None or record['reason'] != reason or record['capability'] != capability:
            raise SystemExit(f'approved Darling optional alias was not classified: {absolute}')
        if record['resolved_target'] != expected_resolved:
            raise SystemExit(f'Darling optional alias resolved outside its prefix: {absolute}')
        try:
            classify_darling_optional_dangling_link(
                absolute, target + '.wrong', resolved_target=expected_resolved
            )
        except ValueError:
            pass
        else:
            raise SystemExit(f'wrong Darling optional alias target was accepted: {absolute}')

    # Absolute links inside a Darling prefix must resolve inside that prefix,
    # not against the outer extraction root.
    ruby_link = base + '/usr/bin/ruby'
    ruby_target = '/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby'
    if resolve_darling_link_target(ruby_link, ruby_target) != base + ruby_target:
        raise SystemExit('Darling prefix-absolute link resolution is incorrect')

    installer = load_installer()
    with tempfile.TemporaryDirectory(prefix='defender-darling-policy-') as td:
        root = Path(td)
        links = {
            'usr/libexec/darling/Volumes/DarlingEmulatedDrive': '/',
            'usr/libexec/darling/dev': '/Volumes/SystemRoot/dev',
            'usr/libexec/darling/private/var/run/syslog': '/dev/log',
            'usr/libexec/darling/private/etc/mtab': '/proc/self/mounts',
            'usr/libexec/darling/private/etc/machine-id': '/Volumes/SystemRoot/etc/machine-id',
            'usr/libexec/darling/private/etc/nsswitch.conf': '/Volumes/SystemRoot/etc/nsswitch.conf',
            'usr/libexec/darling/private/etc/localtime': '/Volumes/SystemRoot/etc/localtime',
            'usr/libexec/darling/usr/share/zoneinfo': '/Volumes/SystemRoot/usr/share/zoneinfo',
        }
        for relative, target in links.items():
            make_link(root, relative, target)
        internal_target = root / 'usr/libexec/darling/private/tmp'
        internal_target.mkdir(parents=True)
        make_link(root, 'usr/libexec/darling/tmp', 'private/tmp')
        audit = installer.audit_darling_symlinks(root)
        records = audit['runtime_bindings']
        if len(records) != len(links):
            raise SystemExit('installer did not inventory the complete Darling binding set')
        if audit['pruned_optional_links']:
            raise SystemExit('valid Darling binding audit reported optional omissions')

        stager = load_module('Stage-UniversalRuntimeRoot.py', 'stage_universal_runtime_root')
        class PlannerStub:
            deferred_runtime_links = {
                record['path']: {**record, 'component': 'darwin', 'root': 'darwin-root', 'materialized_as': record['path']}
                for record in records
            }
        image = root / 'staged-image'
        descriptor = stager.write_darling_binding_descriptor(image, PlannerStub())
        if descriptor is None or not descriptor.is_file() or descriptor.is_symlink():
            raise SystemExit('Darling binding descriptor was not emitted as a regular file')
        if any(path.is_symlink() for path in image.rglob('*')):
            raise SystemExit('Darling binding descriptor introduced a staged symlink')

    # Reproduce the complete 32-link failure set and require a single audit to
    # prune every exact optional alias while retaining unknown-link rejection.
    with tempfile.TemporaryDirectory(prefix='defender-darling-optional-') as td:
        root = Path(td)
        created: list[Path] = []
        for suffix, (expected_relative, _reason, _capability) in DARLING_OPTIONAL_DANGLING_LINKS.items():
            relative = 'usr/libexec/darling/' + '/'.join(suffix)
            target = optional_link_target(suffix, expected_relative)
            created.append(make_link(root, relative, target))
        audit = installer.audit_darling_symlinks(root)
        optional = audit['pruned_optional_links']
        if len(optional) != 32:
            raise SystemExit(f'installer pruned {len(optional)} optional Darling aliases; expected 32')
        if any(link.exists() or link.is_symlink() for link in created):
            raise SystemExit('installer left an approved dangling Darling alias behind')
        if len({record['path'] for record in optional}) != 32:
            raise SystemExit('optional Darling alias inventory is incomplete or duplicated')

    # If a prefix-absolute provider exists, the link is valid and must not be
    # pruned merely because its target starts with /System.
    with tempfile.TemporaryDirectory(prefix='defender-darling-prefix-absolute-') as td:
        root = Path(td)
        provider = root / 'usr/libexec/darling/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby'
        provider.parent.mkdir(parents=True, exist_ok=True)
        provider.write_text('ruby-provider\n', encoding='utf-8')
        link = make_link(root, 'usr/libexec/darling/usr/bin/ruby', ruby_target)
        audit = installer.audit_darling_symlinks(root)
        if audit['pruned_optional_links'] or not link.is_symlink():
            raise SystemExit('existing Darling prefix-absolute provider was incorrectly pruned')

    # Framework executable aliases terminate through both a final framework
    # symlink and an intermediate Versions/Current directory symlink. The
    # canonical provider must be compared after resolving the complete chain.
    with tempfile.TemporaryDirectory(prefix='defender-darling-kerberos-framework-') as td:
        root = Path(td)
        framework = root / 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework'
        provider = framework / 'Versions/A/Kerberos'
        provider.parent.mkdir(parents=True, exist_ok=True)
        provider.write_text('kerberos-provider\n', encoding='utf-8')
        make_link(root, 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Versions/Current', 'A')
        make_link(root, 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Kerberos', 'Versions/Current/Kerberos')
        kerberos_links = []
        for name in (
            'libcom_err.dylib', 'libdes425.dylib', 'libgssapi_krb5.dylib',
            'libk5crypto.dylib', 'libkrb4.dylib', 'libkrb5.dylib',
            'libkrb524.dylib', 'libkrb5support.dylib',
        ):
            kerberos_links.append(make_link(
                root, 'usr/libexec/darling/usr/lib/' + name,
                '/System/Library/Frameworks/Kerberos.framework/Kerberos'
            ))
        terminal_path, terminal_absolute = resolve_darling_terminal_path(
            root, '/usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Kerberos'
        )
        if terminal_absolute != '/usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Versions/A/Kerberos':
            raise SystemExit('Kerberos framework chain did not resolve to its canonical versioned provider')
        if terminal_path.read_text(encoding='utf-8') != 'kerberos-provider\n':
            raise SystemExit('Kerberos framework canonical provider content was not resolved')
        audit = installer.audit_darling_symlinks(root)
        if audit['pruned_optional_links']:
            raise SystemExit('present Kerberos framework providers were incorrectly pruned')
        if not all(link.is_symlink() for link in kerberos_links):
            raise SystemExit('present Kerberos compatibility aliases were mutated')

    # Repair a cache partially pruned by an older failed normalizer. more.1 is
    # still present, less.1 is already absent, and the exact policy graph must
    # recover the terminal less/less.nro provider path without another failure.
    with tempfile.TemporaryDirectory(prefix='defender-darling-partial-cache-') as td:
        root = Path(td)
        more_link = make_link(
            root, 'usr/libexec/darling/usr/share/man/man1/more.1', 'less.1'
        )
        audit = installer.audit_darling_symlinks(root)
        records = audit['pruned_optional_links']
        if len(records) != 1 or records[0]['path'] != '/usr/libexec/darling/usr/share/man/man1/more.1':
            raise SystemExit('partially normalized more.1 cache was not repaired deterministically')
        if records[0]['resolved_target'] != '/usr/libexec/darling/usr/share/man/man1/less/less.nro':
            raise SystemExit('partially normalized more.1 cache lost its canonical terminal target')
        if more_link.exists() or more_link.is_symlink():
            raise SystemExit('repaired more.1 cache alias was not pruned')

    # Exact production regression: eight Kerberos compatibility aliases resolve
    # through Framework/Versions/Current while more.1 points at a less.1 alias
    # already removed by an older cached normalization. The audit must retain
    # all present Kerberos aliases and repair only more.1 in one pass.
    with tempfile.TemporaryDirectory(prefix='defender-darling-nine-link-production-') as td:
        root = Path(td)
        framework = root / 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework'
        provider = framework / 'Versions/A/Kerberos'
        provider.parent.mkdir(parents=True, exist_ok=True)
        provider.write_text('kerberos-provider\n', encoding='utf-8')
        make_link(root, 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Versions/Current', 'A')
        make_link(root, 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework/Kerberos', 'Versions/Current/Kerberos')
        kerberos_links = []
        for name in (
            'libcom_err.dylib', 'libdes425.dylib', 'libgssapi_krb5.dylib',
            'libk5crypto.dylib', 'libkrb4.dylib', 'libkrb5.dylib',
            'libkrb524.dylib', 'libkrb5support.dylib',
        ):
            kerberos_links.append(make_link(
                root, 'usr/libexec/darling/usr/lib/' + name,
                '/System/Library/Frameworks/Kerberos.framework/Kerberos'
            ))
        more_link = make_link(
            root, 'usr/libexec/darling/usr/share/man/man1/more.1', 'less.1'
        )
        audit = installer.audit_darling_symlinks(root)
        records = audit['pruned_optional_links']
        if len(records) != 1 or records[0]['path'] != '/usr/libexec/darling/usr/share/man/man1/more.1':
            raise SystemExit('exact nine-link production regression did not normalize atomically')
        if not all(link.is_symlink() for link in kerberos_links):
            raise SystemExit('exact nine-link regression mutated present Kerberos aliases')
        if more_link.exists() or more_link.is_symlink():
            raise SystemExit('exact nine-link regression did not repair cached more.1')

    # Existing providers must also have the expected object type. A directory
    # cannot satisfy a file alias merely because the path exists.
    with tempfile.TemporaryDirectory(prefix='defender-darling-provider-kind-') as td:
        root = Path(td)
        provider = root / 'usr/libexec/darling/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby'
        provider.mkdir(parents=True, exist_ok=True)
        make_link(root, 'usr/libexec/darling/usr/bin/ruby', ruby_target)
        try:
            installer.audit_darling_symlinks(root)
        except SystemExit as exc:
            if 'not a regular file' not in str(exc):
                raise SystemExit('wrong-kind provider rejection lacked the expected diagnostic')
        else:
            raise SystemExit('installer accepted a directory as a Darling file alias provider')

    with tempfile.TemporaryDirectory(prefix='defender-darling-negative-') as td:
        root = Path(td)
        unexpected_root = make_link(root, 'usr/libexec/darling/unexpected-root', '/')
        try:
            installer.audit_darling_symlinks(root)
        except SystemExit as exc:
            if 'unapproved Darling install-root binding' not in str(exc):
                raise SystemExit('installer root-link rejection lacked the expected diagnostic')
        else:
            raise SystemExit('installer accepted an arbitrary Darling link to /')
        unexpected_root.unlink()

        loop_one = make_link(root, 'usr/libexec/darling/loop-one', 'loop-two')
        loop_two = make_link(root, 'usr/libexec/darling/loop-two', 'loop-one')
        try:
            installer.audit_darling_symlinks(root)
        except SystemExit as exc:
            if 'symlink loop' not in str(exc):
                raise SystemExit('installer symlink-loop rejection lacked the expected diagnostic')
        else:
            raise SystemExit('installer accepted a Darling symlink loop')
        loop_one.unlink()
        loop_two.unlink()

        bad_one = make_link(root, 'usr/libexec/darling/bad-one', '/missing/one')
        bad_two = make_link(root, 'usr/libexec/darling/bad-two', '/missing/two')
        try:
            installer.audit_darling_symlinks(root)
        except SystemExit as exc:
            message = str(exc)
            if 'bad-one' not in message or 'bad-two' not in message or '2 defect(s)' not in message:
                raise SystemExit('installer symlink audit did not aggregate all defects')
        else:
            raise SystemExit('installer accepted unknown dangling Darling links')
        bad_one.unlink()
        bad_two.unlink()

    # Pruning is transactional: an unrelated defect must leave all approved
    # optional aliases untouched so a failed audit never mutates the source.
    with tempfile.TemporaryDirectory(prefix='defender-darling-transactional-') as td:
        root = Path(td)
        less_link = make_link(
            root, 'usr/libexec/darling/usr/share/man/man1/less.1', 'less/less.nro'
        )
        more_link = make_link(
            root, 'usr/libexec/darling/usr/share/man/man1/more.1', 'less.1'
        )
        bad_link = make_link(root, 'usr/libexec/darling/usr/bin/unknown-alias', 'missing-provider')
        try:
            installer.audit_darling_symlinks(root)
        except SystemExit as exc:
            if 'unknown-alias' not in str(exc):
                raise SystemExit('transactional audit failure lacked the unknown-link diagnostic')
        else:
            raise SystemExit('transactional audit accepted an unknown dangling link')
        if not less_link.is_symlink() or not more_link.is_symlink() or not bad_link.is_symlink():
            raise SystemExit('failed Darling audit mutated the source before validation completed')

    # Darling's mldr32 is a legitimate ELF32 EM_386 host helper. The installer
    # inventories it only inside a recognized Darling prefix and rejects a
    # 32-bit executable anywhere else.
    with tempfile.TemporaryDirectory(prefix='defender-darling-elf-abi-') as td:
        root = Path(td)
        write_minimal_elf(
            root / 'usr/libexec/darling/usr/libexec/darling/mldr',
            elf_class=2, machine=62,
        )
        write_minimal_elf(
            root / 'usr/libexec/darling/usr/libexec/darling/mldr32',
            elf_class=1, machine=3,
        )
        inventory = installer.audit_darling_elf_architectures(root)
        if inventory.get('x86_64_files') != 1 or inventory.get('i386_files') != 1:
            raise SystemExit('Darling ELF architecture inventory did not classify mldr/mldr32')
        bad = root / 'tmp/mldr32'
        write_minimal_elf(bad, elf_class=1, machine=3)
        try:
            installer.audit_darling_elf_architectures(root)
        except SystemExit as exc:
            if '/tmp/mldr32' not in str(exc):
                raise SystemExit('Darling ELF architecture audit omitted bad i386 path')
        else:
            raise SystemExit('Darling ELF architecture audit accepted i386 outside its prefix')

    # Exercise the real --normalize-existing CLI, including cached source-record
    # upgrade, durable normalization provenance, and one-pass pruning of the
    # complete reported 32-link set.
    with tempfile.TemporaryDirectory(prefix='defender-darling-normalize-cli-') as td:
        root = Path(td)
        darling = root / 'usr/bin/darling'
        server = root / 'usr/libexec/darling/darlingserver'
        darling.parent.mkdir(parents=True, exist_ok=True)
        server.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2('/bin/true', darling)
        shutil.copy2('/bin/true', server)
        for suffix, (expected_relative, _reason, _capability) in DARLING_OPTIONAL_DANGLING_LINKS.items():
            link = root / 'usr/libexec/darling' / Path(*suffix)
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(optional_link_target(suffix, expected_relative))
        source_record = root / 'usr/share/defender/darling-runtime-source.json'
        source_record.parent.mkdir(parents=True, exist_ok=True)
        source_record.write_text(json.dumps({
            'schema': 'defenderos-darling-runtime-source-v1',
            'source': 'cached-test-root',
            'packages': [],
        }) + '\n', encoding='utf-8')
        completed = subprocess.run([
            sys.executable, str(Path(__file__).with_name('Install-DarlingRuntime.py')),
            '--normalize-existing', '--destination', str(root),
        ], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if completed.returncode != 0:
            raise SystemExit('normalize-existing CLI failed: ' + completed.stderr)
        normalization = json.loads(
            (root / 'usr/share/defender/darling-runtime-normalization.json').read_text(encoding='utf-8')
        )
        upgraded_source = json.loads(source_record.read_text(encoding='utf-8'))
        if normalization.get('schema') != 'defenderos-darling-runtime-normalization-v2':
            raise SystemExit('normalize-existing CLI did not emit v2 normalization provenance')
        if upgraded_source.get('schema') != 'defenderos-darling-runtime-source-v2':
            raise SystemExit('normalize-existing CLI did not upgrade cached source provenance')
        if len(normalization.get('pruned_optional_symlinks', [])) != 32:
            raise SystemExit('normalize-existing CLI did not prune the complete 32-link set')

    print('Darling runtime symlink policy passed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
