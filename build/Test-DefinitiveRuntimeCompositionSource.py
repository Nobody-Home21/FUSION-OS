#!/usr/bin/env python3
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
required = [
    'build/RuntimeComposition.py',
    'build/DarlingRuntimeSymlinkPolicy.py',
    'build/Test-DarlingRuntimeSymlinkPolicy.py',
    'build/Stage-UniversalRuntimeRoot.py',
    'build/Preflight-UniversalRuntimeComposition.sh',
    'build/Test-RuntimeComposition.py',
    'build/Test-KernelCompatibilityContracts.py',
    'build/Publish-RuntimeAnalysisReports.py',
    'build/Test-RuntimeAnalysisReportPublication.py',
    'build/Run-RuntimeSmokeTests.py',
    'build/Run-IsolatedRuntimeCommand.sh',
    'build/Test-RuntimeSmokeTests.py',
    'build/Transfer-UniversalRuntimeImage.py',
    'build/Test-UniversalRuntimeTransfer.py',
    'build/Test-CompleteRuntimeComposition.ps1',
    'build/Test-RuntimeBuildReproducibility.ps1',
    'build/Test-DefenderRuntimeCertification.ps1',
]
missing = [name for name in required if not (ROOT / name).is_file()]
if missing:
    raise SystemExit('missing definitive runtime-composition files: ' + ', '.join(missing))
stager = (ROOT / 'build/Stage-UniversalRuntimeRoot.py').read_text(encoding='utf-8')
core = (ROOT / 'build/RuntimeComposition.py').read_text(encoding='utf-8')
build_all = (ROOT / 'build/Build-AllRuntimeEngines.sh').read_text(encoding='utf-8')
provider_windows = (ROOT / 'build/Build-WindowsRuntimeProviders.sh').read_text(encoding='utf-8')
provider_mac = (ROOT / 'build/Build-MacRuntimeProviders.sh').read_text(encoding='utf-8')
preflight = (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
runtime_builder = (ROOT / 'build/Build-RuntimeEngines-WSL.sh').read_text(encoding='utf-8')
report_publisher = (ROOT / 'build/Publish-RuntimeAnalysisReports.py').read_text(encoding='utf-8')
policy = json.loads((ROOT / 'ports/universal-runtime/vendor.lock.json').read_text(encoding='utf-8'))
darling_policy = (ROOT / 'build/DarlingRuntimeSymlinkPolicy.py').read_text(encoding='utf-8')
checks = {
    'isolated_stage_closure_removed': 'def stage_closure(' not in stager,
    'multi_root_planner_active': 'RuntimePlanner' in stager and 'shared-linux-owned' in core,
    'lazy_dependency_fallback_index': 'def root_index(self, root: RootSpec, name: str)' in core and 'rglob(name)' in core,
    'plugin_elf_scan_active': 'runtime-data-plugin' in core and 'plugin-report.json' in core,
    'transactional_staging_active': 'transactional_directory' in stager,
    'loader_verification_active': 'verify_loaders' in stager,
    'loader_lists_dependencies': '"--list"' in core,
    'deduplication_provenance': 'deduplications.json' in core,
    'soname_provider_inventory': 'soname-providers.json' in core,
    'reproducible_root_provenance': 'physical_path_recorded' in core and '"path": str(root.path)' not in core,
    'universal_stage_runs_before_provider_builds': build_all.index('Build-UniversalRuntimeBundle.sh') < build_all.index('Build-WindowsRuntimeProviders.sh'),
    'provider_packaging_explicit': 'DEFENDER_PROVIDER_PACKAGE_MODE' in provider_windows and 'DEFENDER_PROVIDER_PACKAGE_MODE' in provider_mac,
    'runtime_analysis_report_persistence': (
        'PREFLIGHT_ANALYSIS=$(mktemp -d' in preflight
        and 'Publish-RuntimeAnalysisReports.py' in preflight
        and 'preserves_unrelated_reports' in report_publisher
        and runtime_builder.find('Build-AllRuntimeEngines.sh') >= 0
        and runtime_builder.find('Build-AllRuntimeEngines.sh') < runtime_builder.find('Preflight-UniversalRuntimeComposition.sh')
        and 'runtime-analysis-publication-self-test.json' in preflight
    ),
    'policy_schema_6': policy.get('schema') == 6,
    'policy_multi_root_gate': policy.get('release_requirements', {}).get('multi_root_dependency_graph_required') is True,
    'policy_plugin_gate': policy.get('release_requirements', {}).get('plugin_elf_closure_required') is True,
    'policy_non_host_elf_gate': policy.get('release_requirements', {}).get('non_host_elf_asset_inventory_required') is True,
    'root_ownership_gate': 'SHARED_LINUX_OWNED_NAMES' in core and 'root-ownership.json' in core,
    'android_ebpf_asset_policy': all(marker in core for marker in (
        'ELF_CLASS_64', 'ELF_MACHINE_BPF', 'ANDROID_BPF_MACHINES', 'ANDROID_BPF_FIXED_DATA_PREFIXES',
        'ANDROID_BPF_ELF_CLASSIFICATION', 'non-host-elf-assets.json',
        'Filename extensions are not a security boundary',
        'parts[1] == "apex"', 'ELF_TYPE_RELOCATABLE',
    )),
    'darwin_root_namespace_symlink_policy': all(marker in core for marker in (
        'classify_darling_runtime_binding', 'defer_darling_runtime_binding',
        'preflight_runtime_symlinks', 'deferred_runtime_bindings', 'if absolute == "/"',
    )),
    'darwin_runtime_binding_symlink_policy': (
        all(marker in darling_policy for marker in (
            'DARLING_INSTALL_BASES', 'DARLING_RUNTIME_BINDINGS', 'DarlingEmulatedDrive',
            '/Volumes/SystemRoot/dev', '/proc/self/mounts', '/dev/log',
            'deferred-to-darling-live-prefix',
        ))
        and 'write_darling_binding_descriptor' in stager
        and 'darling-runtime-bindings.json' in stager
        and policy.get('release_requirements', {}).get('darling_runtime_binding_inventory_required') is True
    ),
    'darwin_optional_alias_policy': (
        all(marker in darling_policy for marker in (
            'DARLING_OPTIONAL_DANGLING_LINKS',
            'DARLING_OPTIONAL_FIRST_HOP_TARGETS',
            'classify_darling_optional_dangling_link',
            'resolved_target',
            'resolve_darling_link_target',
            'omitted-optional-package-alias',
        ))
        and 'omitted_optional_symlinks' in stager
        and policy.get('release_requirements', {}).get('darling_optional_link_inventory_required') is True
    ),
    'darwin_i386_host_elf_policy': (
        all(marker in core for marker in (
            'ELF_CLASS_32', 'ELF_MACHINE_I386', 'HOST_I386_ELF_CLASSIFICATION',
            'HOST_ELF_CLASSIFICATIONS', 'GENERIC_LIBRARY_DIRS_I386',
            'approved_i386_elf_path', 'dependency_candidate_compatible',
            'preflight_runtime_elf_architectures',
        ))
        and policy.get('release_requirements', {}).get('darling_i386_host_elf_inventory_required') is True
        and 'Darling mldr32 was not admitted as controlled host-i386 ELF' in (ROOT / 'build/Test-RuntimeComposition.py').read_text(encoding='utf-8')
    ),
    'darwin_terminal_canonicalization_policy': (
        all(marker in darling_policy for marker in (
            'resolve_darling_terminal_path',
            'canonicalize_optional_policy_target',
            'canonical_expected_target',
            'Darling live-prefix binding cannot satisfy a package alias',
        ))
        and 'classify_darling_optional' in core
        and 'darwin_framework_terminal_canonicalization' in (ROOT / 'build/Test-RuntimeComposition.py').read_text(encoding='utf-8')
        and 'defender-darling-partial-cache-' in (ROOT / 'build/Test-DarlingRuntimeSymlinkPolicy.py').read_text(encoding='utf-8')
    ),
    'isolated_runtime_smoke_namespace_policy': (
        all(marker in (ROOT / 'build/Run-RuntimeSmokeTests.py').read_text(encoding='utf-8') for marker in (
            'private-mount-pid-namespace-v1', 'namespace_command', 'wine_runtime_tree_defects',
            'WINEPREFIX', 'expected_output_matched', 'failure_summary',
        ))
        and all(marker in (ROOT / 'build/Run-IsolatedRuntimeCommand.sh').read_text(encoding='utf-8') for marker in (
            'mount --make-rprivate /', 'mount -t proc', 'mount --bind', 'dev/shm',
            'refusing to use the host root', 'chroot',
        ))
        and all(marker in (ROOT / 'build/Test-RuntimeSmokeTests.py').read_text(encoding='utf-8') for marker in (
            'isolated-namespace-probe', 'namespace-probe-ok', 'wine_version_probe_passes',
        ))
        and all('--integration' in (ROOT / relative).read_text(encoding='utf-8') for relative in (
            'build/Preflight-UniversalRuntimeComposition.sh', 'build/Build-Everything.ps1',
        ))
        and 'util-linux' in (ROOT / 'build/Bootstrap-WSLBuildEnvironment.sh').read_text(encoding='utf-8')
        and policy.get('release_requirements', {}).get('isolated_runtime_smoke_namespace_required') is True
    ),
    'portable_runtime_case_namespace_policy': (
        all(marker in core for marker in (
            'PORTABLE_CASE_INSENSITIVE_RESOURCE_PREFIXES',
            'portable_path_key',
            'normalize_portable_paths',
            'portable-path-normalizations.json',
            'lossless-android-ogg-case-canonicalization',
            'PORTABLE_CASE_VAULT_PREFIX',
            'portable-case-variants.json',
            'portable runtime namespace preflight',
        ))
        and 'planner.normalize_portable_paths()' in stager
        and 'portable_path_normalizations' in stager
        and 'write_portable_case_descriptor' in stager
        and 'portable_case_variants' in stager
        and all(marker in (ROOT / 'build/Test-RuntimeComposition.py').read_text(encoding='utf-8') for marker in (
            'portable_android_media_case_canonicalization',
            'portable_android_media_case_variant_vault',
            'portable_case_collision_fail_closed',
        ))
        and policy.get('release_requirements', {}).get('portable_case_namespace_required') is True
        and policy.get('release_requirements', {}).get('portable_case_variant_vault_required') is True
    ),
    'portable_directory_namespace_policy': (
        all(marker in core for marker in (
            'PORTABLE_CASE_INSENSITIVE_DIRECTORY_PREFIXES',
            'PORTABLE_DIRECTORY_MAP_SCHEMA',
            'portable_directory_normalizations',
            'portable runtime directory preflight',
            'case-insensitive-static-resource-directory-merge',
            'portable-directory-normalizations.json',
            'lossless-static-resource-case-canonicalization',
        ))
        and all(marker in stager for marker in (
            'validate_portable_staged_namespace',
            'directory_normalization_count',
            'portable_directory_normalizations',
        ))
        and all(marker in (ROOT / 'build/Test-PortableDirectoryNamespace.py').read_text(encoding='utf-8') for marker in (
            'cmap_directory_case_merge',
            'directory_subtree_content_preserved',
            'staged_directory_namespace_casefold_unique',
            'unsafe_executable_directory_collision_rejected',
        ))
        and 'Test-PortableDirectoryNamespace.py' in (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
        and 'Test-PortableDirectoryNamespace.py' in (ROOT / 'build/Build-Everything.ps1').read_text(encoding='utf-8')
        and policy.get('release_requirements', {}).get('portable_directory_namespace_required') is True
    ),
    'windows_portable_path_namespace_policy': (
        all(marker in core for marker in (
            'WINDOWS_PATH_MAP_SCHEMA',
            'windows_path_normalizations',
            'Windows portable path preflight',
            'reversible-win32-component-escaping',
            'windows-path-normalizations.json',
            'WINDOWS_DOCUMENTATION_MARKERS',
            'source_has_executable_signature',
            'normalized_static_resource_mode',
        ))
        and all(marker in stager for marker in (
            'write_windows_path_descriptor',
            'windows-path-map.json',
            'windows_relative_path_defects',
            'windows_path_normalizations',
        ))
        and all(marker in (ROOT / 'build/WindowsPathPolicy.py').read_text(encoding='utf-8') for marker in (
            'WINDOWS_INVALID_COMPONENT_CHARACTERS',
            'WINDOWS_RESERVED_DEVICE_STEMS',
            'encode_windows_component',
            'windows_relative_path_defects',
        ))
        and all(marker in (ROOT / 'build/Test-WindowsPortablePathNamespace.py').read_text(encoding='utf-8') for marker in (
            'app_cpan_colon_path_normalized',
            'reserved_device_name_normalized',
            'trailing_dot_space_normalized',
            'unsafe_executable_path_rejected',
            'darling_executable_bit_manpage_corpus_1617_normalized',
            'normalized_documentation_execute_bits_removed',
            'binary_executable_signatures_in_documentation_rejected',
        ))
        and 'Test-WindowsPortablePathNamespace.py' in (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
        and 'Test-WindowsPortablePathNamespace.py' in (ROOT / 'build/Build-Everything.ps1').read_text(encoding='utf-8')
        and policy.get('release_requirements', {}).get('windows_path_namespace_required') is True
    ),
    'windows_documentation_mode_normalization_policy': (
        all(marker in core for marker in (
            'WINDOWS_DOCUMENTATION_MARKERS',
            'source_has_executable_signature',
            'normalized_static_resource_mode',
            'original_mode',
            'normalized_mode',
        ))
        and all(marker in (ROOT / 'build/Test-WindowsPortablePathNamespace.py').read_text(encoding='utf-8') for marker in (
            'darling_executable_bit_manpage_corpus_1617_normalized',
            'normalized_documentation_execute_bits_removed',
            'executable_signature_in_documentation_rejected',
            'binary_executable_signatures_in_documentation_rejected',
        ))
        and policy.get('release_requirements', {}).get('windows_documentation_mode_normalization_required') is True
    ),
    'portable_case_variant_vault_policy': (
        all(marker in core for marker in (
            'PORTABLE_CASE_VAULT_PREFIX',
            'portable_case_vault_destination',
            'lossless-android-ogg-case-canonicalization',
            'portable-case-variants.json',
            'exact-case-sidecar-preserved',
        ))
        and all(marker in stager for marker in (
            'write_portable_case_descriptor',
            'portable-case-map.json',
            'portable_case_variants',
        ))
        and all(marker in (ROOT / 'build/Test-RuntimeComposition.py').read_text(encoding='utf-8') for marker in (
            'portable_android_media_case_variant_vault',
            'portable_android_media_case_corpus',
            'preserved_path',
        ))
        and all(marker in (ROOT / 'build/Test-PortableCaseVariantVault.py').read_text(encoding='utf-8') for marker in (
            'exact_seven_collision_corpus',
            'all_alternate_payloads_preserved',
            'staged_namespace_casefold_unique',
        ))
        and 'Test-PortableCaseVariantVault.py' in (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
        and 'Test-PortableCaseVariantVault.py' in (ROOT / 'build/Build-Everything.ps1').read_text(encoding='utf-8')
        and policy.get('release_requirements', {}).get('portable_case_variant_vault_required') is True
    ),
    'transactional_runtime_export_integrity_policy': (
        all(marker in (ROOT / 'build/Transfer-UniversalRuntimeImage.py').read_text(encoding='utf-8') for marker in (
            'manifest-driven-transactional-cross-filesystem-v1',
            'source_reverified_before_commit',
            'destination_reverified_after_commit',
            'case-insensitive duplicate universal runtime file path',
        ))
        and all(marker in (ROOT / 'build/Build-RuntimeEngines-WSL.sh').read_text(encoding='utf-8') for marker in (
            'Transfer-UniversalRuntimeImage.py', 'universal-runtime-transfer.json', "--exclude '/image/'",
        ))
        and 'final staged runtime manifest verification failed' in stager
        and all(marker in (ROOT / 'build/Build-Everything.ps1').read_text(encoding='utf-8') for marker in (
            'universal-runtime-transfer.json', 'manifest-driven-transactional-cross-filesystem-v1',
            'source_reverified_before_commit', 'destination_reverified_after_commit',
        ))
        and 'Test-UniversalRuntimeTransfer.py' in (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
        and 'runtime-transfer-self-test.json' in (ROOT / 'build/Preflight-UniversalRuntimeComposition.sh').read_text(encoding='utf-8')
        and 'defenderos-universal-runtime-transfer-regression-v1' in (ROOT / 'build/Test-UniversalRuntimeTransfer.py').read_text(encoding='utf-8')
        and 'file=sys.stderr' in (ROOT / 'build/Test-UniversalRuntimeTransfer.py').read_text(encoding='utf-8')
        and all(marker in (ROOT / 'build/UniversalRuntimeIntegrity.ps1').read_text(encoding='utf-8') for marker in (
            'Universal runtime payload integrity found', 'expected {1} bytes, actual {2} bytes',
        ))
        and policy.get('release_requirements', {}).get('transactional_runtime_export_required') is True
    ),
    'certification_gate_available': (ROOT / 'build/Test-DefenderRuntimeCertification.ps1').is_file(),
    'reproducibility_gate_available': (ROOT / 'build/Test-RuntimeBuildReproducibility.ps1').is_file(),
}
failed = [name for name, passed in checks.items() if not passed]
if failed:
    raise SystemExit('definitive runtime-composition source checks failed: ' + ', '.join(failed))
print(json.dumps({'schema': 'defenderos-definitive-composition-source-v1', 'checks': checks}, indent=2, sort_keys=True))
