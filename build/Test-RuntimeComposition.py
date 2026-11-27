#!/usr/bin/env python3
from __future__ import annotations
import json
import os
import shutil
import struct
import tempfile
from pathlib import Path, PurePosixPath

from RuntimeComposition import RootSpec, RuntimePlanner, transactional_directory
from DarlingRuntimeSymlinkPolicy import DARLING_OPTIONAL_DANGLING_LINKS


def copy_file(source: Path, root: Path, absolute: str) -> None:
    target = root.joinpath(*Path(absolute.lstrip('/')).parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)


def write_minimal_elf64(path: Path, machine: int, elf_type: int = 1, elf_class: int = 2) -> None:
    """Write a header-only ELF64 file sufficient for readelf policy tests."""
    path.parent.mkdir(parents=True, exist_ok=True)
    ident = b"\x7fELF" + bytes((elf_class, 1, 1, 0)) + bytes(8)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, elf_type, machine, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0,
    )
    path.write_bytes(header)


def main() -> int:
    true_path = Path('/bin/true')
    false_path = Path('/bin/false')
    if not true_path.is_file() or not false_path.is_file():
        raise SystemExit('host test requires /bin/true and /bin/false')
    with tempfile.TemporaryDirectory(prefix='defender-runtime-composition-') as td:
        base = Path(td)
        darwin = base / 'darwin'
        analysis = base / 'analysis'
        copy_file(true_path, darwin, '/usr/bin/darling')
        copy_file(true_path, darwin, '/usr/libexec/darling/darlingserver')
        mldr32_path = darwin / 'usr/libexec/darling/usr/libexec/darling/mldr32'
        write_minimal_elf64(mldr32_path, machine=3, elf_type=2, elf_class=1)
        copy_file(true_path, darwin, '/usr/lib/darling/plugins/sample.so')
        # Reproduce Darling's complete installed prefix symlink contract.
        # Internal package links are materialized as regular content. Exact
        # host-namespace links are deferred to Darling's live prefix and never
        # copied as symlinks into the DefenderOS fat image.
        internal_static = darwin / 'usr/libexec/darling/private/etc/static.conf'
        internal_static.parent.mkdir(parents=True, exist_ok=True)
        internal_static.write_text('darling-static\n', encoding='utf-8')
        private_var = darwin / 'usr/libexec/darling/private/var/lib/state.txt'
        private_var.parent.mkdir(parents=True, exist_ok=True)
        private_var.write_text('state\n', encoding='utf-8')
        private_tmp = darwin / 'usr/libexec/darling/private/tmp'
        private_tmp.mkdir(parents=True, exist_ok=True)
        (darwin / 'usr/libexec/darling/etc').symlink_to('private/etc')
        (darwin / 'usr/libexec/darling/var').symlink_to('private/var')
        (darwin / 'usr/libexec/darling/tmp').symlink_to('private/tmp')

        external_bindings = {
            '/usr/lib/darling/Volumes/SystemRoot': '/',
            '/usr/libexec/darling/Volumes/DarlingEmulatedDrive': '/',
            '/usr/libexec/darling/Volumes/SystemRoot': '/',
            '/usr/libexec/darling/dev': '/Volumes/SystemRoot/dev',
            '/usr/libexec/darling/var/run/syslog': '/dev/log',
            '/usr/libexec/darling/private/etc/mtab': '/proc/self/mounts',
            '/usr/libexec/darling/private/etc/machine-id': '/Volumes/SystemRoot/etc/machine-id',
            '/usr/libexec/darling/private/etc/nsswitch.conf': '/Volumes/SystemRoot/etc/nsswitch.conf',
            '/usr/libexec/darling/private/etc/localtime': '/Volumes/SystemRoot/etc/localtime',
            '/usr/libexec/darling/usr/share/zoneinfo': '/Volumes/SystemRoot/usr/share/zoneinfo',
        }
        for absolute, target in external_bindings.items():
            link = darwin.joinpath(*Path(absolute.lstrip('/')).parts)
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)

        darwin_root_spec = RootSpec('darwin-root', darwin, 'darwin', 30)
        if darwin_root_spec.source('/') != darwin.resolve():
            raise SystemExit('virtual runtime root did not map to the physical Darwin root')
        planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            darwin_root_spec,
        ], analysis)
        planner.preflight_runtime_symlinks([
            ('darwin', 'darwin-root', '/usr/lib/darling'),
            ('darwin', 'darwin-root', '/usr/libexec/darling'),
        ])
        planner.add_file('darwin', 'darwin-root', '/usr/bin/darling', 'test-seed')
        planner.add_file('darwin', 'darwin-root', '/usr/bin/darling', 'equivalent-second-reference')
        planner.add_file('darwin', 'darwin-root', '/usr/libexec/darling/darlingserver', 'test-seed')
        planner.add_tree('darwin', 'darwin-root', '/usr/lib/darling', plugin_tree=True)
        planner.add_tree('darwin', 'darwin-root', '/usr/libexec/darling', plugin_tree=True)
        planner.process_elf_queue()
        planner.write_reports()
        mldr32_record = planner.files.get('/usr/libexec/darling/usr/libexec/darling/mldr32')
        if mldr32_record is None or mldr32_record.elf_classification != 'host-i386':
            raise SystemExit('Darling mldr32 was not admitted as controlled host-i386 ELF')
        non_host_records = json.loads((analysis / 'non-host-elf-assets.json').read_text(encoding='utf-8'))
        if any(item.get('destination') == '/usr/libexec/darling/usr/libexec/darling/mldr32' for item in non_host_records):
            raise SystemExit('Darling host-i386 loader was misclassified as a non-host ELF asset')
        if not any(edge['name'] == 'libc.so.6' and edge['resolution'] in {'shared-linux-abi', 'shared-linux-owned'}
                   for edge in planner.edges):
            raise SystemExit('Darling libc dependency did not resolve through shared Linux ABI')
        if not planner.plugins:
            raise SystemExit('ELF plug-in inventory was not populated')
        if not planner.deduplications:
            raise SystemExit('equivalent-file deduplication provenance was not populated')
        if planner.unresolved or planner.path_collisions or planner.soname_collisions:
            raise SystemExit('unexpected graph defects in valid synthetic composition')
        for absolute, target in external_bindings.items():
            record = planner.deferred_runtime_links.get(absolute)
            if record is None or record.get('target') != target:
                raise SystemExit(f'Darling live-prefix binding was not deferred: {absolute}')
        staged = base / 'darwin-staged-image'
        planner.stage_files(staged)
        staged_linux_root = staged / 'SYSTEM/RUNTIME/LINUX'
        if any(path.is_symlink() for path in staged.rglob('*')):
            raise SystemExit('Darling composition left symbolic links in the staged image')
        if not (staged_linux_root / 'usr/libexec/darling/etc/static.conf').is_file():
            raise SystemExit('internal Darling directory link was not materialized as regular content')
        if not (staged_linux_root / 'usr/libexec/darling/var/lib/state.txt').is_file():
            raise SystemExit('internal Darling var link was not materialized as regular content')
        for absolute in external_bindings:
            staged_binding = staged_linux_root.joinpath(*Path(absolute.lstrip('/')).parts)
            if staged_binding.exists() or staged_binding.is_symlink():
                raise SystemExit(f'deferred Darling binding leaked into staged image: {absolute}')
        symlink_report = json.loads((analysis / 'symlink-report.json').read_text(encoding='utf-8'))
        if len(symlink_report.get('deferred_runtime_bindings', [])) < len(external_bindings):
            raise SystemExit('complete Darling live-prefix binding provenance was not reported')

        # Reproduce every optional dangling alias reported by the official
        # Darling release bundle. One preflight must accept all exact entries,
        # the planner must omit all 32 with provenance, and no symlink may reach
        # the final image.
        optional_root = base / 'darwin-optional-aliases'
        for suffix, (expected_relative, _reason, _capability) in DARLING_OPTIONAL_DANGLING_LINKS.items():
            link = optional_root / 'usr/libexec/darling' / Path(*suffix)
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(
                'less.1' if suffix == ('usr', 'share', 'man', 'man1', 'more.1')
                else '/' + '/'.join(expected_relative)
            )
        optional_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', optional_root, 'darwin', 30),
        ], base / 'darwin-optional-analysis')
        optional_planner.preflight_runtime_symlinks([
            ('darwin', 'darwin-root', '/usr/libexec/darling')
        ])
        optional_planner.add_tree('darwin', 'darwin-root', '/usr/libexec/darling', plugin_tree=True)
        if len(optional_planner.omitted_links) != 32:
            raise SystemExit(
                f'Darling optional alias staging omitted {len(optional_planner.omitted_links)} links; expected 32'
            )
        optional_planner.write_reports()
        optional_staged = base / 'darwin-optional-staged'
        optional_planner.stage_files(optional_staged)
        if any(path.is_symlink() for path in optional_staged.rglob('*')):
            raise SystemExit('optional Darling aliases leaked into the staged image')
        optional_report = json.loads(
            (base / 'darwin-optional-analysis/symlink-report.json').read_text(encoding='utf-8')
        )
        if len(optional_report.get('omitted_optional', [])) != 32:
            raise SystemExit('Darling optional alias provenance report is incomplete')

        # Absolute paths below a Darling prefix are absolute inside that prefix.
        # A present /System provider must be materialized, not misclassified as
        # an outer-root dangling link.
        prefix_root = base / 'darwin-prefix-absolute'
        provider = prefix_root / 'usr/libexec/darling/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby'
        provider.parent.mkdir(parents=True, exist_ok=True)
        provider.write_text('ruby-provider\n', encoding='utf-8')
        ruby_alias = prefix_root / 'usr/libexec/darling/usr/bin/ruby'
        ruby_alias.parent.mkdir(parents=True, exist_ok=True)
        ruby_alias.symlink_to('/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby')
        prefix_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', prefix_root, 'darwin', 30),
        ], base / 'darwin-prefix-analysis')
        prefix_planner.preflight_runtime_symlinks([
            ('darwin', 'darwin-root', '/usr/libexec/darling')
        ])
        prefix_planner.add_tree('darwin', 'darwin-root', '/usr/libexec/darling', plugin_tree=False)
        prefix_staged = base / 'darwin-prefix-staged'
        prefix_planner.stage_files(prefix_staged)
        materialized_ruby = prefix_staged / 'SYSTEM/RUNTIME/LINUX/usr/libexec/darling/usr/bin/ruby'
        if materialized_ruby.read_text(encoding='utf-8') != 'ruby-provider\n':
            raise SystemExit('Darling prefix-absolute provider was not materialized at the alias path')

        # Kerberos compatibility aliases resolve through a framework executable
        # link and an intermediate Versions/Current directory link. Composition
        # must compare and materialize the canonical terminal provider.
        kerberos_root = base / 'darwin-kerberos-framework'
        kerberos_framework = kerberos_root / 'usr/libexec/darling/System/Library/Frameworks/Kerberos.framework'
        kerberos_provider = kerberos_framework / 'Versions/A/Kerberos'
        kerberos_provider.parent.mkdir(parents=True, exist_ok=True)
        kerberos_provider.write_text('kerberos-provider\n', encoding='utf-8')
        (kerberos_framework / 'Versions/Current').symlink_to('A')
        (kerberos_framework / 'Kerberos').symlink_to('Versions/Current/Kerberos')
        kerberos_aliases = (
            'libcom_err.dylib', 'libdes425.dylib', 'libgssapi_krb5.dylib',
            'libk5crypto.dylib', 'libkrb4.dylib', 'libkrb5.dylib',
            'libkrb524.dylib', 'libkrb5support.dylib',
        )
        for name in kerberos_aliases:
            alias = kerberos_root / 'usr/libexec/darling/usr/lib' / name
            alias.parent.mkdir(parents=True, exist_ok=True)
            alias.symlink_to('/System/Library/Frameworks/Kerberos.framework/Kerberos')
        kerberos_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', kerberos_root, 'darwin', 30),
        ], base / 'darwin-kerberos-analysis')
        kerberos_planner.preflight_runtime_symlinks([
            ('darwin', 'darwin-root', '/usr/libexec/darling')
        ])
        kerberos_planner.add_tree(
            'darwin', 'darwin-root', '/usr/libexec/darling', plugin_tree=False
        )
        kerberos_staged = base / 'darwin-kerberos-staged'
        kerberos_planner.stage_files(kerberos_staged)
        for name in kerberos_aliases:
            materialized = kerberos_staged / 'SYSTEM/RUNTIME/LINUX/usr/libexec/darling/usr/lib' / name
            if materialized.read_text(encoding='utf-8') != 'kerberos-provider\n':
                raise SystemExit(f'Kerberos framework alias was not canonically materialized: {name}')
        if any(path.is_symlink() for path in kerberos_staged.rglob('*')):
            raise SystemExit('Kerberos framework composition left staged symlinks')

        # Composition must also repair a cached tree already partially pruned by
        # an older normalizer: more.1 survives while less.1 is absent.
        partial_root = base / 'darwin-partial-cache'
        partial_more = partial_root / 'usr/libexec/darling/usr/share/man/man1/more.1'
        partial_more.parent.mkdir(parents=True, exist_ok=True)
        partial_more.symlink_to('less.1')
        partial_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', partial_root, 'darwin', 30),
        ], base / 'darwin-partial-analysis')
        partial_planner.preflight_runtime_symlinks([
            ('darwin', 'darwin-root', '/usr/libexec/darling')
        ])
        partial_planner.add_tree(
            'darwin', 'darwin-root', '/usr/libexec/darling', plugin_tree=False
        )
        if len(partial_planner.omitted_links) != 1:
            raise SystemExit('partially normalized more.1 cache was not omitted by composition')
        partial_record = partial_planner.omitted_links[0]
        if partial_record.get('resolved_target') != '/usr/libexec/darling/usr/share/man/man1/less/less.nro':
            raise SystemExit('partial more.1 cache lost canonical terminal provenance')

        # An exact approved binding path with the wrong literal target fails.
        wrong_target_root = base / 'darwin-wrong-target'
        wrong_target = wrong_target_root / 'usr/libexec/darling/dev'
        wrong_target.parent.mkdir(parents=True, exist_ok=True)
        wrong_target.symlink_to('/tmp/dev')
        wrong_target_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', wrong_target_root, 'darwin', 30),
        ], base / 'wrong-target-analysis')
        try:
            wrong_target_planner.preflight_runtime_symlinks([
                ('darwin', 'darwin-root', '/usr/libexec/darling')
            ])
        except RuntimeError as exc:
            if '/usr/libexec/darling/dev' not in str(exc):
                raise SystemExit('wrong-target diagnostic omitted the affected Darling path')
        else:
            raise SystemExit('Darling binding with a wrong literal target was accepted')

        # Unknown dangling links are aggregated in one preflight error instead
        # of surfacing one-by-one during repeated full builds.
        aggregate_root = base / 'darwin-aggregate-defects'
        defect_one = aggregate_root / 'usr/libexec/darling/bad-one'
        defect_two = aggregate_root / 'usr/libexec/darling/bad-two'
        defect_one.parent.mkdir(parents=True, exist_ok=True)
        defect_one.symlink_to('/missing/one')
        defect_two.symlink_to('/missing/two')
        aggregate_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', aggregate_root, 'darwin', 30),
        ], base / 'aggregate-analysis')
        try:
            aggregate_planner.preflight_runtime_symlinks([
                ('darwin', 'darwin-root', '/usr/libexec/darling')
            ])
        except RuntimeError as exc:
            message = str(exc)
            if 'bad-one' not in message or 'bad-two' not in message or '2 defect(s)' not in message:
                raise SystemExit('runtime symlink preflight did not aggregate all defects')
        else:
            raise SystemExit('unknown dangling Darling symlinks passed preflight')

        # A root link from any other runtime kind remains fail-closed.
        foreign_root = base / 'foreign-root-link'
        foreign_link = foreign_root / 'data/root-link'
        foreign_link.parent.mkdir(parents=True, exist_ok=True)
        foreign_link.symlink_to('/')
        foreign_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('foreign-root', foreign_root, 'windows', 20),
        ], base / 'foreign-root-link-analysis')
        try:
            foreign_planner.preflight_runtime_symlinks([
                ('windows', 'foreign-root', '/data')
            ])
        except RuntimeError:
            pass
        else:
            raise SystemExit('non-Darwin runtime symlink to / was accepted')

        # i386 is a controlled Darling/Linux multilib ABI, not a global
        # architecture exception. Unapproved Darwin paths and Android i386 ELF
        # remain fail-closed.
        unapproved_i386_root = base / 'darwin-unapproved-i386'
        unapproved_i386 = unapproved_i386_root / 'tmp/mldr32'
        write_minimal_elf64(unapproved_i386, machine=3, elf_type=2, elf_class=1)
        unapproved_i386_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', unapproved_i386_root, 'darwin', 30),
        ], base / 'darwin-unapproved-i386-analysis')
        try:
            unapproved_i386_planner.add_file(
                'darwin', 'darwin-root', '/tmp/mldr32', 'negative-i386-location'
            )
        except RuntimeError as exc:
            if 'outside approved multilib/Darling trees' not in str(exc):
                raise SystemExit('unapproved Darling i386 diagnostic was not specific')
        else:
            raise SystemExit('unapproved Darling i386 ELF path was accepted')

        linux_i386_root = base / 'linux-i386'
        linux_i386_lib = linux_i386_root / 'lib32/libc.so.6'
        write_minimal_elf64(linux_i386_lib, machine=3, elf_type=3, elf_class=1)
        linux_i386_planner = RuntimePlanner([
            RootSpec('linux-rootfs', linux_i386_root, 'linux', 10),
        ], base / 'linux-i386-analysis')
        linux_i386_record = linux_i386_planner.add_file(
            'darwin', 'linux-rootfs', '/lib32/libc.so.6', 'i386-shared-abi'
        )
        if linux_i386_record.elf_classification != 'host-i386':
            raise SystemExit('approved Linux multilib i386 dependency was rejected')

        architecture_preflight_root = base / 'darwin-architecture-preflight'
        write_minimal_elf64(
            architecture_preflight_root / 'usr/libexec/darling/bad-arm',
            machine=183, elf_type=2, elf_class=2,
        )
        write_minimal_elf64(
            architecture_preflight_root / 'usr/libexec/darling/bad-mips',
            machine=8, elf_type=2, elf_class=2,
        )
        architecture_preflight = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', architecture_preflight_root, 'darwin', 30),
        ], base / 'darwin-architecture-preflight-analysis')
        try:
            architecture_preflight.preflight_runtime_elf_architectures([
                ('darwin', 'darwin-root', '/usr/libexec/darling'),
            ])
        except RuntimeError as exc:
            message = str(exc)
            if '2 defect(s)' not in message or 'bad-arm' not in message or 'bad-mips' not in message:
                raise SystemExit('ELF architecture preflight did not aggregate all unsupported files')
        else:
            raise SystemExit('unsupported Darwin ELF architectures passed aggregate preflight')

        # Android roots contain eBPF ET_REL programs. They are kernel-VM data,
        # not host executables. Permit verified EM_BPF objects below approved
        # */etc/bpf trees regardless of filename suffix, keep them out of the
        # host dependency queue, and inventory them.
        android = base / 'android'
        android_seeds = (
            '/system/bin/init', '/system/bin/servicemanager', '/system/bin/app_process64',
            '/system/bin/dalvikvm64', '/system/bin/cmd', '/system/bin/am',
        )
        for seed in android_seeds:
            copy_file(true_path, android, seed)
        bpf_path = android / 'system/etc/bpf/bpfRingbufProg.o'
        write_minimal_elf64(bpf_path, machine=247, elf_type=1)  # EM_BPF, ET_REL
        bpf_named_path = android / 'system/etc/bpf/timeInState.bpf'
        write_minimal_elf64(bpf_named_path, machine=247, elf_type=1)
        apex_bpf_path = android / 'apex/com.android.tethering/etc/bpf/netd_shared/netd.o'
        write_minimal_elf64(apex_bpf_path, machine=247, elf_type=1)
        android_planner = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('android-root', android, 'android', 40),
        ], base / 'android-analysis')
        android_planner.add_android_atomic(
            'android', 'android-root', android_seeds, ('/system', '/apex')
        )
        android_planner.process_elf_queue()
        android_planner.write_reports()
        bpf_record = android_planner.files.get('/system/etc/bpf/bpfRingbufProg.o')
        if bpf_record is None or bpf_record.elf_classification != 'android-ebpf-relocatable-data':
            raise SystemExit('approved Android .o eBPF object was not classified as runtime data')
        named_bpf_record = android_planner.files.get('/system/etc/bpf/timeInState.bpf')
        if named_bpf_record is None or named_bpf_record.elf_classification != 'android-ebpf-relocatable-data':
            raise SystemExit('approved Android .bpf eBPF object was not classified as runtime data')
        if android_planner.edges:
            raise SystemExit('Android eBPF object was incorrectly added to the host dependency graph')
        non_host = json.loads((base / 'android-analysis/non-host-elf-assets.json').read_text(encoding='utf-8'))
        if len(non_host) != 3 or any(item.get('machine') != 'Linux BPF' for item in non_host):
            raise SystemExit('Android eBPF provenance report was not populated')
        if not any(item.get('destination') == '/system/etc/bpf/timeInState.bpf' for item in non_host):
            raise SystemExit('Android .bpf filename was omitted from non-host ELF provenance')
        if not any(item.get('destination', '').startswith('/apex/com.android.tethering/etc/bpf/') for item in non_host):
            raise SystemExit('flattened APEX eBPF object was not admitted by the data policy')

        outside_bpf = android / 'system/lib64/not-runtime-data.bpf'
        write_minimal_elf64(outside_bpf, machine=247, elf_type=1)
        rejected = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('android-root', android, 'android', 40),
        ], base / 'android-rejection-analysis')
        try:
            rejected.add_file('android', 'android-root', '/system/lib64/not-runtime-data.bpf', 'negative-test')
        except RuntimeError:
            pass
        else:
            raise SystemExit('Android eBPF object outside approved data trees was accepted')

        symlink_target = android / 'system/lib64/hiddenBpf.o'
        write_minimal_elf64(symlink_target, machine=247, elf_type=1)
        symlink_path = android / 'system/etc/bpf/escapedLink.o'
        symlink_path.symlink_to('../../lib64/hiddenBpf.o')
        try:
            rejected.add_file('android', 'android-root', '/system/etc/bpf/escapedLink.o', 'negative-test')
        except RuntimeError:
            pass
        else:
            raise SystemExit('approved-path Android eBPF symlink escaped to an unapproved target')

        executable_bpf = android / 'vendor/etc/bpf/invalidExecutable.o'
        write_minimal_elf64(executable_bpf, machine=247, elf_type=2)  # EM_BPF, ET_EXEC
        try:
            rejected.add_file('android', 'android-root', '/vendor/etc/bpf/invalidExecutable.o', 'negative-test')
        except RuntimeError:
            pass
        else:
            raise SystemExit('non-relocatable Android eBPF object was accepted')

        elf32_bpf = android / 'vendor/etc/bpf/invalidElf32.o'
        write_minimal_elf64(elf32_bpf, machine=247, elf_type=1, elf_class=1)
        try:
            rejected.add_file('android', 'android-root', '/vendor/etc/bpf/invalidElf32.o', 'negative-test')
        except RuntimeError:
            pass
        else:
            raise SystemExit('ELF32 Android eBPF object was accepted')

        arm_object = android / 'vendor/etc/bpf/notBpf.o'
        write_minimal_elf64(arm_object, machine=183, elf_type=1)  # EM_AARCH64
        try:
            rejected.add_file('android', 'android-root', '/vendor/etc/bpf/notBpf.o', 'negative-test')
        except RuntimeError:
            pass
        else:
            raise SystemExit('unsupported Android CPU architecture was accepted as eBPF data')

        # glibc belongs exclusively to the shared Linux root even if a foreign
        # runtime happens to contain a private copy.
        libc = Path('/lib/x86_64-linux-gnu/libc.so.6')
        foreign_abi = base / 'foreign-abi'
        if libc.is_file():
            copy_file(libc, foreign_abi, '/usr/lib/darling/libc.so.6')
            ownership = RuntimePlanner([
                RootSpec('linux-rootfs', Path('/'), 'linux', 10),
                RootSpec('darwin-root', foreign_abi, 'darwin', 30),
            ], base / 'ownership-analysis')
            try:
                ownership.add_file('darwin', 'darwin-root', '/usr/lib/darling/libc.so.6', 'foreign-shared-abi')
            except RuntimeError:
                pass
            else:
                raise SystemExit('foreign runtime was allowed to supply shared Linux libc SONAME')

        # The runtime is exported through a Windows/NTFS namespace. Android
        # media packages can contain case-only names with different payloads.
        # The visible path is canonicalized deterministically and every omitted
        # payload is preserved in the content-addressed portable-case vault.
        portable_root = base / 'portable-android'
        portable_pairs = (
            ('/system/product/media/audio/notifications/Arcturus.ogg',
             '/system/product/media/audio/notifications/arcturus.ogg'),
            ('/system/product/media/audio/notifications/Vega.ogg',
             '/system/product/media/audio/notifications/vega.ogg'),
            ('/system/product/media/audio/ringtones/Andromeda.ogg',
             '/system/product/media/audio/ringtones/ANDROMEDA.ogg'),
            ('/system/product/media/audio/ringtones/CanisMajor.ogg',
             '/system/product/media/audio/ringtones/CANISMAJOR.ogg'),
            ('/system/product/media/audio/ringtones/Hydra.ogg',
             '/system/product/media/audio/ringtones/hydra.ogg'),
            ('/system/product/media/audio/ringtones/Perseus.ogg',
             '/system/product/media/audio/ringtones/PERSEUS.ogg'),
            ('/system/product/media/audio/ringtones/UrsaMinor.ogg',
             '/system/product/media/audio/ringtones/URSAMINOR.ogg'),
        )
        for index, (selected_path, alternate_path) in enumerate(portable_pairs):
            for marker, relative in ((b'canonical', selected_path), (b'alternate', alternate_path)):
                target = portable_root.joinpath(*PurePosixPath(relative).parts[1:])
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'OggS' + marker + str(index).encode('ascii') + b'\n')
        portable = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('android-root', portable_root, 'android', 40),
        ], base / 'portable-analysis')
        for selected_path, alternate_path in portable_pairs:
            portable.add_file('android', 'android-root', selected_path, 'portable-test')
            portable.add_file('android', 'android-root', alternate_path, 'portable-test')
        portable.normalize_portable_paths()
        for selected_path, alternate_path in portable_pairs:
            if selected_path not in portable.files:
                raise SystemExit(f'canonical Android media spelling was not retained: {selected_path}')
            if alternate_path in portable.files:
                raise SystemExit(f'case-only Android media path was not normalized: {alternate_path}')
        if len(portable.portable_path_normalizations) != len(portable_pairs):
            raise SystemExit('portable Android media normalization provenance is incomplete')
        if len(portable.portable_case_variants) != len(portable_pairs):
            raise SystemExit('portable Android media variant vault inventory is incomplete')
        for variant in portable.portable_case_variants:
            preserved = variant.get('preserved_path')
            if not isinstance(preserved, str) or preserved not in portable.files:
                raise SystemExit('portable Android media variant was not preserved in the plan')
            preserved_record = portable.files[preserved]
            if preserved_record.digest != variant.get('sha256'):
                raise SystemExit('portable Android media variant digest drifted')
        portable.write_reports()
        portable_report = json.loads(
            (base / 'portable-analysis/portable-path-normalizations.json').read_text(encoding='utf-8')
        )
        if any(item['reason'] != 'lossless-android-ogg-case-canonicalization' for item in portable_report):
            raise SystemExit('portable Android media normalization reason is incorrect')
        variant_report = json.loads(
            (base / 'portable-analysis/portable-case-variants.json').read_text(encoding='utf-8')
        )
        if variant_report.get('schema') != 'defenderos-portable-case-map-v1' or \
                len(variant_report.get('variants', [])) != len(portable_pairs):
            raise SystemExit('portable Android media variant report is invalid')

        unsafe_root = base / 'portable-unsafe'
        for relative, payload in (('/etc/Defender.conf', b'A'), ('/etc/defender.conf', b'B')):
            target = unsafe_root.joinpath(*Path(relative.lstrip('/')).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        unsafe = RuntimePlanner([
            RootSpec('linux-rootfs', unsafe_root, 'linux', 10),
        ], base / 'portable-unsafe-analysis')
        unsafe.add_file('enterprise', 'linux-rootfs', '/etc/Defender.conf', 'portable-negative')
        unsafe.add_file('enterprise', 'linux-rootfs', '/etc/defender.conf', 'portable-negative')
        try:
            unsafe.normalize_portable_paths()
        except RuntimeError as exc:
            if 'portable runtime namespace preflight' not in str(exc):
                raise
        else:
            raise SystemExit('differing configuration case collision was not rejected')

        collision_root = base / 'collision'
        copy_file(false_path, collision_root, '/usr/bin/darling')
        collision = RuntimePlanner([
            RootSpec('linux-rootfs', Path('/'), 'linux', 10),
            RootSpec('darwin-root', darwin, 'darwin', 30),
            RootSpec('collision-root', collision_root, 'darwin', 40),
        ], base / 'collision-analysis')
        collision.add_file('darwin', 'darwin-root', '/usr/bin/darling', 'first')
        try:
            collision.add_file('darwin', 'collision-root', '/usr/bin/darling', 'second')
        except RuntimeError:
            pass
        else:
            raise SystemExit('incompatible destination collision was not rejected')

        final = base / 'final-image'
        final.mkdir()
        (final / 'old').write_text('old', encoding='utf-8')
        temporary, commit = transactional_directory(final)
        (temporary / 'new').write_text('new', encoding='utf-8')
        commit()
        if not (final / 'new').is_file() or (final / 'old').exists():
            raise SystemExit('transactional runtime replacement failed')

        summary = {
            'schema': 'defenderos-runtime-composition-test-v1',
            'files': len(planner.files),
            'edges': len(planner.edges),
            'plugins': len(planner.plugins),
            'deduplications': len(planner.deduplications),
            'shared_linux_libc_resolution': True,
            'darwin_virtual_root_mapping': True,
            'darwin_system_root_binding_deferred': True,
            'darwin_symlink_free_staging': True,
            'darwin_emulated_drive_binding_deferred': True,
            'darwin_complete_upstream_binding_set': True,
            'darwin_binding_path_allowlist': True,
            'darwin_binding_base_allowlist': True,
            'darwin_binding_literal_target_gate': True,
            'darwin_aggregate_symlink_preflight': True,
            'darwin_internal_symlink_materialization': True,
            'darwin_optional_alias_set_omitted': True,
            'darwin_multi_hop_optional_alias_resolution': True,
            'darwin_prefix_absolute_resolution': True,
            'darwin_framework_terminal_canonicalization': True,
            'darwin_partially_normalized_cache_repair': True,
            'darwin_i386_mldr32_classification': True,
            'darwin_i386_linux_multilib_dependency': True,
            'darwin_i386_path_gate': True,
            'darwin_aggregate_elf_architecture_preflight': True,
            'non_darwin_root_link_rejection': True,
            'foreign_shared_abi_rejection': True,
            'collision_rejection': True,
            'portable_android_media_case_canonicalization': True,
            'portable_android_media_case_variant_vault': True,
            'portable_android_media_case_corpus': 7,
            'portable_case_collision_fail_closed': True,
            'android_ebpf_data_classification': True,
            'android_ebpf_path_gate': True,
            'android_ebpf_filename_independent_gate': True,
            'android_apex_ebpf_path_gate': True,
            'android_ebpf_relocatable_gate': True,
            'android_ebpf_elf64_gate': True,
            'android_ebpf_resolved_path_gate': True,
            'unsupported_android_cpu_rejection': True,
            'transactional_commit': True,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
