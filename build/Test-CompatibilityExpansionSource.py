#!/usr/bin/env python3
"""Fail-closed source consistency checks for Fusion OS 0.61 expansion."""
from __future__ import annotations
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures: list[str] = []

def fail(message: str) -> None:
    failures.append(message)

def read(relative: str) -> str:
    path = ROOT / relative
    if not path.is_file():
        fail(f"missing source file: {relative}")
        return ""
    return path.read_text(encoding="utf-8")

stage_text = read("build/Stage-UniversalRuntimeRoot.py")
try:
    stage_tree = ast.parse(stage_text)
except SyntaxError as exc:
    fail(f"Stage-UniversalRuntimeRoot.py syntax error: {exc}")
    stage_tree = ast.Module(body=[], type_ignores=[])

assignments: dict[str, object] = {}
for node in stage_tree.body:
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                try:
                    assignments[target.id] = ast.literal_eval(node.value)
                except (ValueError, TypeError):
                    pass

seeds = assignments.get("COMPONENT_SEEDS")
if not isinstance(seeds, dict):
    fail("COMPONENT_SEEDS could not be parsed")
    seeds = {}
expected_components = {
    "windows", "android", "darwin", "desktop", "gpu", "audio", "camera",
    "usb", "enterprise", "printing", "samba", "nfs", "netatalk", "ftp",
}
missing_components = sorted(expected_components - set(seeds))
if missing_components:
    fail("missing staged components: " + ", ".join(missing_components))

vendor_path = ROOT / "ports/universal-runtime/vendor.lock.json"
try:
    vendor = json.loads(vendor_path.read_text(encoding="utf-8"))
except Exception as exc:
    fail(f"vendor.lock.json invalid: {exc}")
    vendor = {}
if vendor.get("schema") != 6:
    fail(f"vendor lock schema must be 6, got {vendor.get('schema')!r}")
records = {r.get("name"): r for r in vendor.get("components", []) if isinstance(r, dict)}
for name, required in seeds.items():
    record = records.get(name)
    if record is None:
        fail(f"vendor lock missing component: {name}")
    elif tuple(record.get("required_executables", [])) != tuple(required):
        fail(f"vendor executable allowlist drift: {name}")

launcher = read("ports/universal-runtime/service/defender_universal_launcher.c")
launcher_aliases = set(re.findall(r'\{\s*"([A-Z0-9]+\.DEXE)"\s*,', launcher))
stager_alias_match = re.search(r"ALIASES\s*=\s*\((.*?)\n\)", stage_text, re.S)
stager_aliases = set(re.findall(r'"([A-Z0-9]+\.DEXE)"', stager_alias_match.group(1) if stager_alias_match else ""))
required_aliases = {
    "WINRT.DEXE", "MSIRUN.DEXE", "LINUXRT.DEXE", "ANDROID.DEXE", "DARWIN.DEXE",
    "GUIRT.DEXE", "AUDIOD.DEXE", "CAMERAD.DEXE", "USBD.DEXE", "IDENTITYD.DEXE",
    "GPUCLI.DEXE", "AUDIOCLI.DEXE", "CAMERACLI.DEXE", "USBCLI.DEXE", "DOMAINCLI.DEXE",
}
for label, aliases in (("launcher", launcher_aliases), ("stager", stager_aliases)):
    missing = sorted(required_aliases - aliases)
    if missing:
        fail(f"{label} missing aliases: " + ", ".join(missing))
if launcher_aliases != stager_aliases:
    fail("launcher/stager alias drift: " + ", ".join(sorted(launcher_aliases ^ stager_aliases)))

service_text = read("src/Defender.Kernel/DefenderUniversalServiceRuntime.cs")
service_aliases = set(re.findall(r'image\s*=\s*"SYSTEM/SVC/([A-Z0-9]+\.DEXE)"', service_text))
missing_service_aliases = sorted(service_aliases - launcher_aliases)
if missing_service_aliases:
    fail("service registry references unavailable aliases: " + ", ".join(missing_service_aliases))

role_source = read("src/Defender.Kernel/ChromiumCompatibility.cs")
enum_match = re.search(r"enum\s+ChromiumProcessRole(?:\s*:\s*[A-Za-z0-9_]+)?\s*\{(.*?)\n\}", role_source, re.S)
roles = set(re.findall(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*=", enum_match.group(1) if enum_match else "", re.M))
role_refs: set[str] = set()
for path in (ROOT / "src/Defender.Kernel").glob("*.cs"):
    role_refs.update(re.findall(r"ChromiumProcessRole\.([A-Za-z][A-Za-z0-9_]*)", path.read_text(encoding="utf-8")))
unknown_roles = sorted(role_refs - roles)
if unknown_roles:
    fail("unknown ChromiumProcessRole references: " + ", ".join(unknown_roles))
for role in ("GraphicsRuntimeService", "AudioRuntimeService", "CameraRuntimeService", "UsbRuntimeService", "EnterpriseIdentityService"):
    if role not in roles:
        fail(f"missing expansion role: {role}")

required_configs = {
    "weston.ini", "pipewire.conf", "usbguard-daemon.conf", "rules.conf",
    "sssd.conf", "krb5.conf",
}
config_dir = ROOT / "ports/universal-runtime/config"
missing_configs = sorted(name for name in required_configs if not (config_dir / name).is_file())
if missing_configs:
    fail("missing expansion configuration: " + ", ".join(missing_configs))

bootstrap = read("build/Bootstrap-WSLBuildEnvironment.sh")
required_packages = {
    "wine64", "msitools", "weston", "xwayland", "mesa-vulkan-drivers",
    "pipewire", "wireplumber", "v4l-utils", "libcamera-tools", "usbguard",
    "cups-filters", "printer-driver-all", "realmd", "sssd-ad", "adcli",
    "krb5-user", "winbind", "libnss-sss", "libpam-sss",
    "linux-tools-common", "util-linux",
}
missing_packages = sorted(package for package in required_packages if not re.search(rf"(?<![-\w]){re.escape(package)}(?![-\w])", bootstrap))
if missing_packages:
    fail("bootstrap package set incomplete: " + ", ".join(missing_packages))


# The staged-root smoke gate must execute through a private mount/PID namespace.
# A plain chroot does not provide the procfs and minimal device interfaces needed
# by Wine's loader, so the source contract requires the namespace runner, a
# deterministic environment, cleanup, and a pre-build integration probe.
smoke_text = read("build/Run-RuntimeSmokeTests.py")
smoke_runner = read("build/Run-IsolatedRuntimeCommand.sh")
for marker in (
    "private-mount-pid-namespace-v1",
    "namespace_command",
    "wine_runtime_tree_defects",
    "expected_output_matched",
    "failure_summary",
    "/tmp/defender-wine-smoke-prefix",
):
    if marker not in smoke_text:
        fail(f"runtime smoke-test controller is missing marker: {marker}")
for marker in (
    "mount --make-rprivate /",
    "mount -t proc",
    "mount --bind",
    "dev/shm",
    "refusing to use the host root",
    "chroot",
):
    if marker not in smoke_runner:
        fail(f"isolated runtime command runner is missing marker: {marker}")
if '"isolated_runtime_smoke_namespace_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require the isolated smoke namespace")
smoke_tests = read("build/Test-RuntimeSmokeTests.py")
for marker in (
    "isolated-namespace-probe",
    "namespace-probe-ok",
    "wine_version_probe_passes",
    "failure_diagnostics_preserved",
):
    if marker not in smoke_tests:
        fail(f"runtime smoke-test regressions are missing marker: {marker}")
for relative in ("build/Preflight-UniversalRuntimeComposition.sh", "build/Build-Everything.ps1"):
    integration_text = read(relative)
    if "Test-RuntimeSmokeTests.py" not in integration_text or "--integration" not in integration_text:
        fail(f"runtime smoke namespace integration probe is not wired into {relative}")

# The universal runtime crosses from the dedicated WSL ext4 build tree into
# the Windows source tree.  The transfer must be manifest-driven and
# transactional; a generic rsync size/mtime quick-check cannot serve as the
# release integrity boundary.
transfer_text = read("build/Transfer-UniversalRuntimeImage.py")
transfer_tests = read("build/Test-UniversalRuntimeTransfer.py")
for marker in (
    "manifest-driven-transactional-cross-filesystem-v1",
    "source_reverified_before_commit",
    "destination_reverified_after_commit",
    "case-insensitive duplicate universal runtime file path",
    "failed to transfer manifested runtime file after",
):
    if marker not in transfer_text:
        fail(f"universal runtime transfer implementation is missing marker: {marker}")
for marker in (
    "stale-destination-length-repaired",
    "source-manifest-drift-detected",
    "windows-casefold-collision-rejected",
    "failed-transfer-preserves-committed-destination",
):
    if marker not in transfer_tests:
        fail(f"universal runtime transfer regressions are missing marker: {marker}")
for marker in (
    'import sys',
    'file=sys.stderr',
    'defenderos-universal-runtime-transfer-regression-v1',
    'print(json.dumps({',
):
    if marker not in transfer_tests:
        fail(f"universal runtime transfer JSON output contract is missing marker: {marker}")
for marker in (
    'print("stale-destination-length-repaired")',
    'print("source-manifest-drift-detected")',
    'print("windows-casefold-collision-rejected")',
    'print("failed-transfer-preserves-committed-destination")',
    'print("transactional-export-report-written")',
):
    if marker in transfer_tests:
        fail(f"universal runtime transfer diagnostic still contaminates stdout: {marker}")
runtime_builder = read("build/Build-RuntimeEngines-WSL.sh")
preflight_text = read("build/Preflight-UniversalRuntimeComposition.sh")
report_publisher = read("build/Publish-RuntimeAnalysisReports.py")
for marker in (
    "Transfer-UniversalRuntimeImage.py",
    "universal-runtime-transfer.json",
    "--exclude '/image/'",
):
    if marker not in runtime_builder:
        fail(f"WSL runtime export is missing marker: {marker}")
if runtime_builder.find("Build-AllRuntimeEngines.sh") < 0 or         runtime_builder.find("Build-AllRuntimeEngines.sh") > runtime_builder.find("Preflight-UniversalRuntimeComposition.sh"):
    fail("runtime composition preflight must publish reports after the final runtime build")
for marker in (
    "PREFLIGHT_ANALYSIS=$(mktemp -d",
    "Publish-RuntimeAnalysisReports.py",
    "runtime-analysis-publication-self-test.json",
):
    if marker not in preflight_text:
        fail(f"runtime composition preflight is missing report-persistence marker: {marker}")
for marker in (
    "preserves_unrelated_reports",
    "duplicate runtime analysis report name",
    "runtime analysis report is invalid JSON",
):
    if marker not in report_publisher:
        fail(f"runtime analysis publisher is missing integrity marker: {marker}")
if '"transactional_runtime_export_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require transactional runtime export")
if "final staged runtime manifest verification failed" not in stage_text:
    fail("universal runtime stager does not verify the completed manifest snapshot before commit")
master_build = read("build/Build-Everything.ps1")
for marker in (
    "universal-runtime-transfer.json",
    "manifest-driven-transactional-cross-filesystem-v1",
    "source_reverified_before_commit",
    "destination_reverified_after_commit",
):
    if marker not in master_build:
        fail(f"master build does not enforce runtime export attestation marker: {marker}")
if "Test-UniversalRuntimeTransfer.py" not in read("build/Preflight-UniversalRuntimeComposition.sh"):
    fail("runtime transfer regression is not wired into universal runtime preflight")
runtime_integrity = read("build/UniversalRuntimeIntegrity.ps1")
for marker in (
    "Universal runtime payload integrity found",
    "expected {1} bytes, actual {2} bytes",
    "SHA-256 mismatch: {0}",
):
    if marker not in runtime_integrity:
        fail(f"Windows runtime integrity validator is missing aggregate diagnostic marker: {marker}")

# The ext4 composition graph must be normalized into one deterministic
# case-insensitive namespace before any Windows/NTFS export takes place.
portable_composition_text = read("build/RuntimeComposition.py")
for marker in (
    "PORTABLE_CASE_INSENSITIVE_RESOURCE_PREFIXES",
    "portable_path_key",
    "normalize_portable_paths",
    "portable-path-normalizations.json",
    "portable-case-variants.json",
    "PORTABLE_CASE_VAULT_PREFIX",
    "lossless-android-ogg-case-canonicalization",
    "portable runtime namespace preflight",
):
    if marker not in portable_composition_text:
        fail(f"portable runtime namespace implementation is missing marker: {marker}")
for marker in (
    "planner.normalize_portable_paths()",
    "portable_path_normalizations",
    "write_portable_case_descriptor",
    "portable_case_variants",
):
    if marker not in stage_text:
        fail(f"universal runtime stager is missing portable namespace marker: {marker}")
composition_tests = read("build/Test-RuntimeComposition.py")
for marker in (
    "portable_android_media_case_canonicalization",
    "portable_android_media_case_variant_vault",
    "portable_android_media_case_corpus",
    "portable_case_collision_fail_closed",
    "Arcturus.ogg",
    "Vega.ogg",
    "Andromeda.ogg",
    "CanisMajor.ogg",
    "Hydra.ogg",
    "Perseus.ogg",
    "UrsaMinor.ogg",
):
    if marker not in composition_tests:
        fail(f"portable runtime namespace regressions are missing marker: {marker}")
vendor_policy_text = read("ports/universal-runtime/vendor.lock.json")
if '"portable_case_namespace_required": true' not in vendor_policy_text:
    fail("vendor runtime policy does not require portable case-namespace normalization")
if '"portable_case_variant_vault_required": true' not in vendor_policy_text:
    fail("vendor runtime policy does not require portable case-variant preservation")
portable_vault_test = read("build/Test-PortableCaseVariantVault.py")
for marker in (
    "exact_seven_collision_corpus",
    "all_alternate_payloads_preserved",
    "staged_namespace_casefold_unique",
):
    if marker not in portable_vault_test:
        fail(f"portable case-variant regression is missing marker: {marker}")
if "Test-PortableCaseVariantVault.py" not in read("build/Preflight-UniversalRuntimeComposition.sh"):
    fail("portable case-variant regression is not wired into universal runtime preflight")
if "Test-PortableCaseVariantVault.py" not in read("build/Build-Everything.ps1"):
    fail("portable case-variant regression is not wired into the master build")

# Directory components that differ only by case must be normalized before
# staging so Windows/NTFS never sees CMap and cmap as competing directories.
for marker in (
    "PORTABLE_CASE_INSENSITIVE_DIRECTORY_PREFIXES",
    "PORTABLE_DIRECTORY_MAP_SCHEMA",
    "portable_directory_normalizations",
    "portable runtime directory preflight",
    "case-insensitive-static-resource-directory-merge",
    "portable-directory-normalizations.json",
    "lossless-static-resource-case-canonicalization",
):
    if marker not in portable_composition_text:
        fail(f"portable directory namespace implementation is missing marker: {marker}")
for marker in (
    "validate_portable_staged_namespace",
    "directory_normalization_count",
    "portable_directory_normalizations",
):
    if marker not in stage_text:
        fail(f"universal runtime stager is missing portable directory marker: {marker}")
portable_directory_test = read("build/Test-PortableDirectoryNamespace.py")
for marker in (
    "cmap_directory_case_merge",
    "directory_subtree_content_preserved",
    "differing_child_variant_vaulted",
    "staged_directory_namespace_casefold_unique",
    "unsafe_executable_directory_collision_rejected",
):
    if marker not in portable_directory_test:
        fail(f"portable directory regression is missing marker: {marker}")
if '"portable_directory_namespace_required": true' not in vendor_policy_text:
    fail("vendor runtime policy does not require portable directory normalization")
if "Test-PortableDirectoryNamespace.py" not in read("build/Preflight-UniversalRuntimeComposition.sh"):
    fail("portable directory regression is not wired into universal runtime preflight")
if "Test-PortableDirectoryNamespace.py" not in read("build/Build-Everything.ps1"):
    fail("portable directory regression is not wired into the master build")

# Every runtime path crossing the ext4-to-NTFS boundary must already obey
# Win32 component rules. Static documentation resources are translated with
# reversible escaping; executable and operational paths remain fail-closed.
windows_path_policy = read("build/WindowsPathPolicy.py")
for marker in (
    "WINDOWS_INVALID_COMPONENT_CHARACTERS",
    "WINDOWS_RESERVED_DEVICE_STEMS",
    "encode_windows_component",
    "windows_relative_path_defects",
):
    if marker not in windows_path_policy:
        fail(f"Windows portable path policy is missing marker: {marker}")
for marker in (
    "WINDOWS_PATH_MAP_SCHEMA",
    "windows_path_normalizations",
    "Windows portable path preflight",
    "reversible-win32-component-escaping",
    "windows-path-normalizations.json",
    "WINDOWS_DOCUMENTATION_MARKERS",
    "source_has_executable_signature",
    "normalized_static_resource_mode",
):
    if marker not in portable_composition_text:
        fail(f"runtime composition is missing Windows path marker: {marker}")
for marker in (
    "write_windows_path_descriptor",
    "windows-path-map.json",
    "windows_relative_path_defects",
    "windows_path_normalizations",
):
    if marker not in stage_text:
        fail(f"universal runtime stager is missing Windows path marker: {marker}")
windows_path_test = read("build/Test-WindowsPortablePathNamespace.py")
for marker in (
    "app_cpan_colon_path_normalized",
    "reversible_win32_component_escaping",
    "reserved_device_name_normalized",
    "trailing_dot_space_normalized",
    "unsafe_executable_path_rejected",
    "darling_executable_bit_manpage_corpus_1617_normalized",
    "normalized_documentation_execute_bits_removed",
    "binary_executable_signatures_in_documentation_rejected",
):
    if marker not in windows_path_test:
        fail(f"Windows portable path regression is missing marker: {marker}")
if '"windows_path_namespace_required": true' not in vendor_policy_text:
    fail("vendor runtime policy does not require Windows path normalization")
if '"windows_documentation_mode_normalization_required": true' not in vendor_policy_text:
    fail("vendor runtime policy does not require documentation permission normalization")
if "Test-WindowsPortablePathNamespace.py" not in read("build/Preflight-UniversalRuntimeComposition.sh"):
    fail("Windows path regression is not wired into universal runtime preflight")
if "Test-WindowsPortablePathNamespace.py" not in read("build/Build-Everything.ps1"):
    fail("Windows path regression is not wired into the master build")
for marker in (
    "Get-DefenderWindowsPortablePathDefects",
    "Get-DefenderWindowsPortablePathKey",
    "reserved-device-name",
    "forbidden-character",
):
    if marker not in runtime_integrity:
        fail(f"Windows runtime integrity validator is missing path marker: {marker}")

# Ubuntu 26.04 does not publish a standalone package named `usbip`;
# linux-tools-common owns /usr/bin/usbip and /usr/bin/usbipd.
package_block_match = re.search(r"PACKAGES=\((.*?)\n\)", bootstrap, re.S)
package_block = package_block_match.group(1) if package_block_match else ""
if re.search(r"(?<![-\w])usbip(?![-\w])", package_block):
    fail("invalid standalone Ubuntu package dependency: usbip; use linux-tools-common")
for required_usbip_file in ("/usr/bin/usbip", "/usr/bin/usbipd"):
    if required_usbip_file not in bootstrap:
        fail(f"bootstrap does not validate USB/IP command: {required_usbip_file}")


# Darling release packages may install the host server into a bin directory.
# The bootstrap must discover the x86-64 ELF and materialize DefenderOS' stable
# canonical path instead of assuming an upstream package layout.
darling_installer = read("build/Install-DarlingRuntime.py")
for marker in (
    "PREFERRED_SERVER_PATHS",
    "--normalize-existing",
    "darlingserver_source_path",
    "/usr/libexec/darling/darlingserver",
    "/usr/bin/darlingserver",
):
    if marker not in darling_installer:
        fail(f"Darling runtime normalizer is missing marker: {marker}")
acquire_dependencies = read("build/Acquire-CompatibilityDependencies-WSL.sh")
if acquire_dependencies.count("--normalize-existing") < 2:
    fail("Darling runtime normalization is not applied to override and cached roots")
if 'version_arguments = {"debugfs": ("-V",)}' not in bootstrap:
    fail("debugfs version probing must use -V rather than unsupported --version")

# Android OCI roots can contain dangling links to source-kernel module trees
# and absent device-specific partitions. The stager and normalizer must share
# one fail-closed classifier; product/system_ext/framework links remain fatal.
android_preparer = read("build/Prepare-AndroidRuntimeRoot.sh")
android_policy = read("build/AndroidRuntimeSymlinkPolicy.py")
composition_text = read("build/RuntimeComposition.py")
for marker in (
    "classify_optional_dangling_link",
    "target = os.readlink(source_path)",
    "self.omitted_links.append",
):
    if marker not in composition_text:
        fail(f"Android runtime composition engine is missing symlink-policy marker: {marker}")

# Android images also carry eBPF ET_REL objects. They are kernel-VM data and
# must be admitted only from fixed Android/APEX BPF trees while all other
# non-x86 ELF architectures remain fail-closed.
for marker in (
    "ELF_CLASS_64",
    "ELF_MACHINE_BPF",
    "ANDROID_BPF_MACHINES",
    "ANDROID_BPF_FIXED_DATA_PREFIXES",
    "ANDROID_BPF_ELF_CLASSIFICATION",
    "non-host-elf-assets.json",
    "Filename extensions are not a security boundary",
    'parts[1] == "apex"',
    'ELF_TYPE_RELOCATABLE',
):
    if marker not in composition_text:
        fail(f"Android runtime composition engine is missing eBPF policy marker: {marker}")
if '"non_host_elf_asset_inventory_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require the non-host ELF asset inventory")

# Darling intentionally builds mldr32 and 32-bit libraries when TARGET_i386 is
# enabled. Admit that ABI only inside explicit Darling and Linux multilib trees,
# preserve architecture-matched dependency closure, and inventory it as host ELF.
for marker in (
    "ELF_CLASS_32",
    "ELF_MACHINE_I386",
    "HOST_I386_ELF_CLASSIFICATION",
    "HOST_ELF_CLASSIFICATIONS",
    "GENERIC_LIBRARY_DIRS_I386",
    "approved_i386_elf_path",
    "dependency_candidate_compatible",
    "preflight_runtime_elf_architectures",
    "runtime ELF architecture preflight found",
):
    if marker not in composition_text:
        fail(f"Darling i386 runtime composition policy is missing marker: {marker}")
if '"darling_i386_host_elf_inventory_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require Darling i386 host ELF inventory")

# Darling packages contain exact host-namespace bindings that exist only in a
# live Darling prefix. The composer must inventory and defer those exact links,
# materialize ordinary internal package symlinks as regular content, aggregate
# every unknown defect in preflight, and leave the fat image symlink-free.
darling_policy_text = read("build/DarlingRuntimeSymlinkPolicy.py")
for marker in (
    'DARLING_INSTALL_BASES',
    'DARLING_RUNTIME_BINDINGS',
    'DarlingEmulatedDrive',
    '/Volumes/SystemRoot/dev',
    '/proc/self/mounts',
    '/dev/log',
    'deferred-to-darling-live-prefix',
    'DARLING_OPTIONAL_DANGLING_LINKS',
    'DARLING_OPTIONAL_FIRST_HOP_TARGETS',
    'classify_darling_optional_dangling_link',
    'resolved_target',
    'resolve_darling_link_target',
    'resolve_darling_terminal_path',
    'canonicalize_optional_policy_target',
    'canonical_expected_target',
    'omitted-optional-package-alias',
):
    if marker not in darling_policy_text:
        fail(f"Darling runtime symlink policy is missing marker: {marker}")
for marker in (
    'classify_darling_runtime_binding',
    'defer_darling_runtime_binding',
    'preflight_runtime_symlinks',
    'deferred_runtime_bindings',
    'if absolute == "/"',
):
    if marker not in composition_text:
        fail(f"Darwin runtime composition engine is missing binding-policy marker: {marker}")
for marker in (
    'write_darling_binding_descriptor',
    'darling-runtime-bindings.json',
    'universal runtime image contains symbolic links after materialization',
):
    if marker not in read("build/Stage-UniversalRuntimeRoot.py"):
        fail(f"universal runtime stager is missing Darling binding marker: {marker}")
if '"darling_runtime_binding_inventory_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require Darling binding inventory")
if '"darling_optional_link_inventory_required": true' not in read("ports/universal-runtime/vendor.lock.json"):
    fail("vendor runtime policy does not require Darling optional-link inventory")
if not (ROOT / 'build/Test-DarlingRuntimeSymlinkPolicy.py').is_file():
    fail("Darling runtime symlink policy regression test is missing")
darling_policy_tests = read('build/Test-DarlingRuntimeSymlinkPolicy.py')
for marker in ('defender-darling-nine-link-production-', 'Kerberos.framework/Versions/Current', 'defender-darling-partial-cache-'):
    if marker not in darling_policy_tests:
        fail(f'Darling runtime symlink policy tests are missing terminal-canonicalization marker: {marker}')
for marker in (
    'pruned_optional_symlinks',
    'defenderos-darling-runtime-normalization-v2',
    'write_normalization_record',
    'prune_candidates',
    'verified_targets',
    'resolve_darling_terminal_path',
    'darling_optional_expected_target',
):
    if marker not in read('build/Install-DarlingRuntime.py'):
        fail(f"Darling runtime normalizer is missing marker: {marker}")
for marker in (
    'darling-runtime-normalization.json',
    'defenderos-darling-runtime-source-v2',
):
    if marker not in read('build/Acquire-CompatibilityDependencies-WSL.sh'):
        fail(f"Darling acquisition pipeline is missing marker: {marker}")

composition_tests = read("build/Test-RuntimeComposition.py")
for marker in (
    "android_ebpf_data_classification",
    "android_ebpf_filename_independent_gate",
    "android_apex_ebpf_path_gate",
    "android_ebpf_resolved_path_gate",
    "android_ebpf_elf64_gate",
    "unsupported_android_cpu_rejection",
):
    if marker not in composition_tests:
        fail(f"runtime composition tests are missing Android eBPF regression marker: {marker}")
for marker in (
    "darwin_virtual_root_mapping",
    "darwin_system_root_binding_deferred",
    "darwin_emulated_drive_binding_deferred",
    "darwin_complete_upstream_binding_set",
    "darwin_symlink_free_staging",
    "darwin_internal_symlink_materialization",
    "darwin_aggregate_symlink_preflight",
    "darwin_binding_path_allowlist",
    "darwin_binding_base_allowlist",
    "darwin_binding_literal_target_gate",
    "darwin_optional_alias_set_omitted",
    "darwin_multi_hop_optional_alias_resolution",
    "darwin_prefix_absolute_resolution",
    "darwin_framework_terminal_canonicalization",
    "darwin_partially_normalized_cache_repair",
    "non_darwin_root_link_rejection",
):
    if marker not in composition_tests:
        fail(f"runtime composition tests are missing Darwin runtime-binding regression marker: {marker}")
for marker in (
    "AndroidRuntimeSymlinkPolicy.py",
    "pruned_optional_dangling_symlinks",
    "defenderos-android-runtime-source-v2",
):
    if marker not in android_preparer:
        fail(f"Android runtime normalizer is missing symlink-policy marker: {marker}")
for marker in (
    "OPTIONAL_PARTITION_SOURCE_PREFIXES",
    "OPTIONAL_PARTITION_TARGET_PREFIXES",
    "/odm",
    "/vendor/odm",
    "android-optional-partition-payload-not-present",
    "android-kernel-module-tree-not-present",
    "Product and system_ext are",
):
    if marker not in android_policy:
        fail(f"shared Android symlink policy is missing marker: {marker}")

for required_text, relative in (
    ("pam_sss.so", "build/Stage-UniversalRuntimeRoot.py"),
    ("pam_winbind.so", "build/Stage-UniversalRuntimeRoot.py"),
    ("passwd: files sss winbind", "build/Stage-UniversalRuntimeRoot.py"),
    ("LaunchWindowsInstaller", "src/Defender.Kernel/DefenderUniversalApplicationRuntime.cs"),
    ("msirun FILE.MSI", "src/Defender.Kernel/DefenderKernel.cs"),
    ("Test-CompatibilityExpansion.ps1", "build/Build-Everything.ps1"),
    ("Test-AndroidRuntimeSymlinkPolicy.py", "build/Build-Everything.ps1"),
):
    if required_text not in read(relative):
        fail(f"missing integration marker {required_text!r} in {relative}")

# Ensure no container engine is invoked by production build scripts.
for path in (ROOT / "build").rglob("*"):
    if path.is_file() and path.suffix.lower() in {".ps1", ".sh", ".py", ".cmd"}:
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in (r"(^|[;&|\s])docker(?:\.exe)?\s", r"\bdocker\s+(?:build|run|pull|compose)\b"):
            if re.search(pattern, text, re.I | re.M):
                fail(f"container engine invocation found: {path.relative_to(ROOT)}")
                break

if failures:
    print("Fusion OS 0.61 source validation FAILED", file=sys.stderr)
    for item in failures:
        print(f" - {item}", file=sys.stderr)
    raise SystemExit(1)
print("Fusion OS 0.61 source validation passed.")
print(f"Components: {len(seeds)}")
print(f"Launcher aliases: {len(launcher_aliases)}")
print(f"Process roles: {len(roles)}")
