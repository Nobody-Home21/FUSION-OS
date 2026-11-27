#!/usr/bin/env python3
"""Plan, verify, and transactionally stage the Fusion OS universal runtime."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import NoReturn

BUILD_DIR = Path(__file__).resolve().parent
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))
from RuntimeComposition import RootSpec, RuntimePlanner, fail, sha256, transactional_directory
from WindowsPathPolicy import windows_relative_key, windows_relative_path_defects

BASE_SEEDS: tuple[str, ...] = ()
COMPONENT_SEEDS: dict[str, tuple[str, ...]] = {
    "samba": ("/usr/sbin/smbd", "/usr/bin/smbclient"),
    "nfs": ("/usr/bin/ganesha.nfsd", "/usr/bin/nfs-ls", "/usr/bin/nfs-cat", "/usr/bin/nfs-cp"),
    "netatalk": ("/usr/sbin/atalkd", "/usr/sbin/afpd"),
    "ftp": ("/usr/sbin/vsftpd", "/usr/bin/curl"),
    "printing": ("/usr/sbin/cupsd", "/usr/sbin/ippeveprinter", "/usr/bin/lp", "/usr/bin/lpstat"),
    "desktop": ("/usr/bin/weston", "/usr/bin/Xwayland"),
    "gpu": ("/usr/bin/vulkaninfo", "/usr/bin/glxinfo"),
    "audio": ("/usr/bin/pipewire", "/usr/bin/wpctl", "/usr/bin/pw-cat"),
    "camera": ("/usr/bin/wireplumber", "/usr/bin/v4l2-ctl"),
    "usb": ("/usr/sbin/usbguard-daemon", "/usr/bin/lsusb"),
    "enterprise": ("/usr/sbin/sssd", "/usr/sbin/realm", "/usr/bin/kinit", "/usr/sbin/adcli", "/usr/bin/wbinfo"),
    "windows": ("/usr/lib/x86_64-linux-gnu/wine/wine", "/usr/lib/x86_64-linux-gnu/wine/wineserver"),
    "darwin": ("/usr/bin/darling", "/usr/libexec/darling/darlingserver"),
    "android": (
        "/system/bin/init", "/system/bin/servicemanager", "/system/bin/app_process64",
        "/system/bin/dalvikvm64", "/system/bin/cmd", "/system/bin/am",
    ),
}

COMPONENT_DATA: dict[str, tuple[str, ...]] = {
    "samba": ("/usr/lib/x86_64-linux-gnu/samba", "/usr/lib64/samba", "/usr/lib/samba", "/usr/share/samba"),
    "nfs": ("/usr/lib/x86_64-linux-gnu/ganesha", "/usr/lib64/ganesha", "/usr/lib/ganesha", "/usr/share/ganesha"),
    "netatalk": ("/usr/lib/x86_64-linux-gnu/netatalk", "/usr/lib64/netatalk", "/usr/lib/netatalk", "/usr/share/netatalk"),
    "ftp": ("/usr/share/curl",),
    "printing": (
        "/usr/lib/cups", "/usr/lib64/cups", "/usr/share/cups", "/usr/share/ppd",
        "/usr/share/color", "/usr/share/mime", "/usr/share/foomatic",
    ),
    "desktop": ("/usr/lib/x86_64-linux-gnu/weston", "/usr/share/weston", "/usr/share/X11", "/usr/share/fonts"),
    "gpu": ("/usr/lib/x86_64-linux-gnu/dri", "/usr/share/vulkan", "/usr/share/glvnd"),
    "audio": ("/usr/lib/x86_64-linux-gnu/pipewire-0.3", "/usr/share/pipewire", "/usr/share/alsa"),
    "camera": ("/usr/lib/x86_64-linux-gnu/wireplumber-0.5", "/usr/share/wireplumber", "/usr/share/libcamera"),
    "usb": ("/usr/lib/x86_64-linux-gnu/usbguard", "/usr/share/usbguard", "/usr/share/hwdata"),
    "enterprise": (
        "/usr/lib/x86_64-linux-gnu/sssd", "/usr/libexec/sssd", "/usr/share/sssd",
        "/usr/share/realmd", "/usr/share/krb5-config",
        "/usr/lib/x86_64-linux-gnu/security", "/lib/x86_64-linux-gnu/security",
        "/usr/lib/x86_64-linux-gnu/libnss_sss.so.2", "/lib/x86_64-linux-gnu/libnss_sss.so.2",
        "/usr/lib/x86_64-linux-gnu/libnss_winbind.so.2", "/lib/x86_64-linux-gnu/libnss_winbind.so.2",
    ),
    "windows": ("/usr/lib/wine", "/usr/lib64/wine", "/usr/lib/x86_64-linux-gnu/wine", "/usr/share/wine"),
    "darwin": (
        "/usr/libexec/darling", "/usr/lib/darling", "/opt/darling",
        "/usr/share/darling", "/usr/share/defender/darling-runtime-source.json",
    ),
    "android": (
        "/system", "/apex", "/vendor", "/product", "/system_ext", "/odm",
        "/init", "/init.environ.rc", "/ueventd.rc", "/default.prop",
        "/defender-runtime-source.json",
    ),
}

ALIASES = (
    "SMBD.DEXE", "NFSD.DEXE", "ATALKD.DEXE", "AFPD.DEXE", "FTPD.DEXE",
    "CUPSD.DEXE", "IPPD.DEXE", "SMBCLI.DEXE", "NFSCLI.DEXE", "FTPCLI.DEXE",
    "LPCLI.DEXE", "WINRT.DEXE", "LINUXRT.DEXE", "ANDROID.DEXE", "DARWIN.DEXE",
    "MSIRUN.DEXE", "GUIRT.DEXE", "AUDIOD.DEXE", "CAMERAD.DEXE", "USBD.DEXE",
    "IDENTITYD.DEXE", "GPUCLI.DEXE", "AUDIOCLI.DEXE", "CAMERACLI.DEXE",
    "USBCLI.DEXE", "DOMAINCLI.DEXE",
)


def validate_vendor_policy(path: Path, components: list[str]) -> dict[str, object]:
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"vendor runtime policy is invalid: {exc}")
    if policy.get("schema") not in (5, 6) or not isinstance(policy.get("components"), list):
        fail("vendor runtime policy must use schema 5 or 6")
    indexed: dict[str, dict[str, object]] = {}
    for item in policy["components"]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            fail("vendor runtime policy contains an invalid component record")
        name = item["name"]
        if name in indexed:
            fail(f"duplicate vendor component: {name}")
        indexed[name] = item
    for component in components:
        record = indexed.get(component)
        if record is None:
            fail(f"vendor runtime policy does not authorize {component}")
        required = tuple(record.get("required_executables", []))
        if required != COMPONENT_SEEDS[component]:
            fail(f"vendor runtime executable allowlist drift for {component}")
        source_url = record.get("source_url")
        if not isinstance(source_url, str) or not source_url.strip():
            fail(f"vendor runtime policy lacks source provenance for {component}")
        for url in (part.strip() for part in source_url.split(";")):
            if not url.startswith("https://"):
                fail(f"vendor runtime policy contains unsafe URL for {component}")
    requirements = policy.get("release_requirements", {})
    required_controls = (
        "immutable_runtime_manifest", "dependency_closure_required",
        "symbolic_links_forbidden_in_fat_image", "unmanifested_files_forbidden",
        "runtime_root_source_record_required", "multi_root_dependency_graph_required",
        "transactional_runtime_staging_required", "plugin_elf_closure_required",
        "non_host_elf_asset_inventory_required",
        "darling_runtime_binding_inventory_required",
        "darling_optional_link_inventory_required",
        "darling_i386_host_elf_inventory_required",
        "isolated_runtime_smoke_namespace_required",
        "transactional_runtime_export_required",
        "portable_case_namespace_required",
        "portable_case_variant_vault_required",
        "portable_directory_namespace_required",
        "windows_path_namespace_required",
    )
    missing = [name for name in required_controls if requirements.get(name) is not True]
    if missing:
        fail("vendor runtime policy is missing release controls: " + ", ".join(missing))
    return policy


def write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(mode)


def write_base_configuration(image: Path) -> None:
    root = image / "SYSTEM" / "RUNTIME" / "LINUX"
    write_text(root / "etc/passwd",
               "root:x:0:0:root:/root:/bin/sh\n"
               "defender:x:1000:1000:DefenderOS:/home/defender:/bin/sh\n"
               "sssd:x:1104:1104:SSSD service:/var/lib/sss:/usr/sbin/nologin\n")
    write_text(root / "etc/group",
               "root:x:0:\n"
               "defender:x:1000:\nfileshare:x:1100:defender\nprint:x:1101:defender\n"
               "audio:x:1102:defender\nvideo:x:1103:defender\nsssd:x:1104:\n"
               "plugdev:x:1105:defender\ndomainusers:x:1106:\n")
    write_text(root / "etc/nsswitch.conf",
               "passwd: files sss winbind\ngroup: files sss winbind\nshadow: files sss\n"
               "gshadow: files\nhosts: files dns mdns4_minimal\nnetworks: files\n"
               "protocols: files\nservices: files\nnetgroup: files sss\nautomount: files sss\n")
    write_text(root / "etc/hosts", "127.0.0.1 localhost defenderos\n::1 localhost defenderos\n")
    write_text(root / "etc/resolv.conf", "# Managed at boot by Fusion OS DHCP/DNS projection.\n")
    write_text(root / "etc/services",
               "ftp 21/tcp\nkerberos 88/tcp\nkerberos 88/udp\nsunrpc 111/tcp\n"
               "ldap 389/tcp\nldap 389/udp\nmicrosoft-ds 445/tcp\nldaps 636/tcp\n"
               "ipp 631/tcp\nafpovertcp 548/tcp\nnfs 2049/tcp\nkerberos-adm 749/tcp\n")
    write_text(root / "etc/pam.d/common-auth",
               "auth required pam_env.so\nauth sufficient pam_unix.so try_first_pass nullok\n"
               "auth sufficient pam_sss.so use_first_pass\nauth optional pam_winbind.so use_first_pass\n"
               "auth required pam_deny.so\n", 0o640)
    write_text(root / "etc/pam.d/common-account",
               "account sufficient pam_localuser.so\n"
               "account [default=bad success=ok user_unknown=ignore] pam_sss.so\n"
               "account [default=bad success=ok user_unknown=ignore] pam_winbind.so\n"
               "account required pam_permit.so\n", 0o640)
    write_text(root / "etc/pam.d/common-session",
               "session required pam_limits.so\n"
               "session optional pam_mkhomedir.so skel=/etc/skel umask=0077\n"
               "session optional pam_sss.so\nsession optional pam_winbind.so\n", 0o640)


def install_configuration(image: Path, config: Path) -> None:
    root = image / "SYSTEM" / "RUNTIME" / "LINUX" / "etc"
    mapping = {
        "smb.conf": root / "samba/smb.conf",
        "ganesha.conf": root / "ganesha/ganesha.conf",
        "afp.conf": root / "netatalk/afp.conf",
        "atalkd.conf": root / "netatalk/atalkd.conf",
        "vsftpd.conf": root / "vsftpd.conf",
        "cupsd.conf": root / "cups/cupsd.conf",
        "weston.ini": root / "xdg/weston/weston.ini",
        "pipewire.conf": root / "pipewire/pipewire.conf",
        "usbguard-daemon.conf": root / "usbguard/usbguard-daemon.conf",
        "rules.conf": root / "usbguard/rules.conf",
        "sssd.conf": root / "sssd/sssd.conf",
        "krb5.conf": root / "krb5.conf",
    }
    for name, destination in mapping.items():
        source = config / name
        if not source.is_file():
            fail(f"configuration template is missing: {source}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        destination.chmod(0o600 if name == "sssd.conf" else 0o640 if name in {
            "usbguard-daemon.conf", "rules.conf", "krb5.conf"
        } else 0o644)


def create_runtime_directories(image: Path) -> None:
    directories = (
        "SHARES/PUBLIC", "SPOOL/CUPS", "PROGRAMDATA/COMPAT/ROOT", "PROGRAMDATA/PRINT",
        "PROGRAMDATA/USB", "PROGRAMDATA/IDENTITY", "PROGRAMDATA/FILESHARING", "PROGRAMDATA/FTP",
        "SYSTEM/RUNTIME/LINUX/var/log/samba", "SYSTEM/RUNTIME/LINUX/var/log/ganesha",
        "SYSTEM/RUNTIME/LINUX/var/log/netatalk", "SYSTEM/RUNTIME/LINUX/var/log/cups",
        "SYSTEM/RUNTIME/LINUX/var/spool/cups/ipp", "SYSTEM/RUNTIME/LINUX/var/spool/samba",
        "SYSTEM/RUNTIME/LINUX/var/lib/samba", "SYSTEM/RUNTIME/LINUX/var/lib/cups",
        "SYSTEM/RUNTIME/LINUX/var/lib/defender/wineprefix",
        "SYSTEM/RUNTIME/LINUX/var/lib/defender/darling",
        "SYSTEM/RUNTIME/LINUX/var/lib/defender/android/data",
        "SYSTEM/RUNTIME/LINUX/run/defender", "SYSTEM/RUNTIME/LINUX/run/cups",
        "SYSTEM/RUNTIME/LINUX/run/samba", "SYSTEM/RUNTIME/LINUX/run/defender/pulse",
        "SYSTEM/RUNTIME/LINUX/run/usbguard", "SYSTEM/RUNTIME/LINUX/run/sssd",
        "SYSTEM/RUNTIME/LINUX/var/lib/sss/db", "SYSTEM/RUNTIME/LINUX/var/lib/sss/mc",
        "SYSTEM/RUNTIME/LINUX/var/log/sssd", "SYSTEM/RUNTIME/LINUX/var/lib/usbguard",
        "SYSTEM/RUNTIME/LINUX/var/log/usbguard", "SYSTEM/RUNTIME/LINUX/etc/skel",
        "SYSTEM/RUNTIME/LINUX/home/defender", "SYSTEM/RUNTIME/LINUX/root",
        "SYSTEM/RUNTIME/LINUX/tmp", "SYSTEM/RUNTIME/LINUX/var/tmp",
        "SYSTEM/RUNTIME/LINUX/var/empty/vsftpd",
        "USERS/ADMIN", "TEMP/SHM",
    )
    for relative in directories:
        (image / relative).mkdir(parents=True, exist_ok=True)
    private = (
        "SYSTEM/RUNTIME/LINUX/run/defender", "SYSTEM/RUNTIME/LINUX/home/defender",
        "SYSTEM/RUNTIME/LINUX/root", "SYSTEM/RUNTIME/LINUX/var/lib/defender/wineprefix",
        "SYSTEM/RUNTIME/LINUX/var/lib/defender/darling",
        "SYSTEM/RUNTIME/LINUX/var/lib/defender/android/data",
        "SYSTEM/RUNTIME/LINUX/var/lib/sss/db", "SYSTEM/RUNTIME/LINUX/var/lib/sss/mc",
        "SYSTEM/RUNTIME/LINUX/var/log/sssd",
    )
    for relative in private:
        (image / relative).chmod(0o700)
    for relative in ("SYSTEM/RUNTIME/LINUX/tmp", "SYSTEM/RUNTIME/LINUX/var/tmp"):
        (image / relative).chmod(0o1777)



def write_darling_binding_descriptor(image: Path, planner: RuntimePlanner) -> Path | None:
    records = [
        planner.deferred_runtime_links[path]
        for path in sorted(planner.deferred_runtime_links)
    ]
    if not records:
        return None
    destination = image / "SYSTEM/RUNTIME/darling-runtime-bindings.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps({
            "schema": "defenderos-darling-runtime-bindings-v1",
            "materialization": "deferred-to-darling-live-prefix",
            "final_image_symlinks": False,
            "bindings": records,
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    destination.chmod(0o644)
    return destination

def validate_portable_staged_namespace(image: Path) -> None:
    """Fail before manifest generation if any staged path violates Win32/NTFS."""
    file_keys: dict[str, str] = {}
    directory_keys: dict[str, str] = {}
    defects: list[str] = []
    for path in sorted(image.rglob("*")):
        relative = path.relative_to(image).as_posix()
        path_defects = windows_relative_path_defects(relative)
        if path_defects:
            defects.append(f"unsafe Windows path: {relative} ({', '.join(path_defects)})")
        key = windows_relative_key(relative)
        if path.is_dir():
            previous = directory_keys.get(key)
            if previous is not None and previous != relative:
                defects.append(f"directory: {previous}, {relative}")
            directory_keys[key] = relative
            if key in file_keys:
                defects.append(f"file/directory: {file_keys[key]}, {relative}")
        elif path.is_file():
            previous = file_keys.get(key)
            if previous is not None and previous != relative:
                defects.append(f"file: {previous}, {relative}")
            file_keys[key] = relative
            if key in directory_keys:
                defects.append(f"file/directory: {relative}, {directory_keys[key]}")
    if defects:
        rendered = "\n".join(f"  - {item}" for item in sorted(set(defects)))
        fail(
            f"final staged portable namespace validation found {len(set(defects))} defect(s):\n"
            f"{rendered}"
        )


def write_windows_path_descriptor(image: Path, planner: RuntimePlanner) -> Path:
    destination = image / "SYSTEM/RUNTIME/windows-path-map.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps({
            "schema": "defenderos-windows-path-map-v1",
            "mode": "reversible-win32-component-escaping",
            "normalization_count": len(planner.windows_path_normalizations),
            "normalizations": sorted(
                planner.windows_path_normalizations,
                key=lambda item: (str(item["requested_path"]), str(item["final_path"])),
            ),
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    destination.chmod(0o644)
    return destination


def write_portable_case_descriptor(image: Path, planner: RuntimePlanner) -> Path:
    destination = image / "SYSTEM/RUNTIME/portable-case-map.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps({
            "schema": "defenderos-portable-case-map-v1",
            "mode": "content-addressed-sidecar-preservation",
            "case_insensitive_primary_namespace": True,
            "windows_path_normalization_count": len(planner.windows_path_normalizations),
            "windows_path_normalizations": sorted(
                planner.windows_path_normalizations,
                key=lambda item: (str(item["requested_path"]), str(item["final_path"])),
            ),
            "directory_normalization_count": len(planner.portable_directory_normalizations),
            "directory_normalizations": sorted(
                planner.portable_directory_normalizations,
                key=lambda item: item["portable_key"],
            ),
            "variant_count": len(planner.portable_case_variants),
            "variants": sorted(
                planner.portable_case_variants,
                key=lambda item: (item["portable_key"], item["requested_path"]),
            ),
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    destination.chmod(0o644)
    return destination


def write_manifest(image: Path, planner: RuntimePlanner, components: list[str],
                   component_sources: dict[str, str], vendor_lock: Path,
                   analysis_dir: Path) -> Path:
    records = []
    for path in sorted(image.rglob("*")):
        if not path.is_file() or path.name == "runtime-manifest.json":
            continue
        records.append({
            "path": path.relative_to(image).as_posix(), "bytes": path.stat().st_size,
            "sha256": sha256(path), "executable": bool(path.stat().st_mode & stat.S_IXUSR),
        })
    manifest = {
        "schema": 4,
        "architecture": "x86_64",
        "compatibility_architectures": ["x86_64", "i386"],
        "composition_model": "deterministic-multi-root-elf-graph-v1",
        "components": components,
        "component_sources": component_sources,
        "dependency_paths": sorted(
            f"{record.root_label}:{record.source_absolute}" for record in planner.files.values()
        ),
        "dependency_edges": len(planner.edges),
        "host_elf_files": sum(1 for record in planner.files.values() if record.elf_classification in {"host-x86-64", "host-i386"}),
        "host_elf_abi_counts": {
            "x86_64": sum(1 for record in planner.files.values() if record.elf_classification == "host-x86-64"),
            "i386": sum(1 for record in planner.files.values() if record.elf_classification == "host-i386"),
        },
        "plugin_elf_files": len(planner.plugins),
        "omitted_optional_symlinks": sorted(planner.omitted_links, key=lambda item: (item["path"], item["target"])),
        "deferred_darling_runtime_bindings": [
            planner.deferred_runtime_links[path]
            for path in sorted(planner.deferred_runtime_links)
        ],
        "windows_path_normalizations": sorted(
            planner.windows_path_normalizations,
            key=lambda item: (str(item["requested_path"]), str(item["final_path"])),
        ),
        "portable_path_normalizations": sorted(
            planner.portable_path_normalizations,
            key=lambda item: (item["portable_key"], item["omitted"]["destination"]),
        ),
        "portable_directory_normalizations": sorted(
            planner.portable_directory_normalizations,
            key=lambda item: item["portable_key"],
        ),
        "portable_case_variants": sorted(
            planner.portable_case_variants,
            key=lambda item: (item["portable_key"], item["requested_path"]),
        ),
        "vendor_lock_sha256": sha256(vendor_lock),
        "analysis_reports": [
            {
                "name": path.name,
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
            }
            for path in sorted(analysis_dir.glob("*.json"), key=lambda item: item.name)
        ],
        "file_count": len(records),
        "directory_count": sum(1 for path in image.rglob("*") if path.is_dir()),
        "directories": [path.relative_to(image).as_posix() for path in sorted(image.rglob("*")) if path.is_dir()],
        "files": records,
    }
    destination = image / "SYSTEM/RUNTIME/runtime-manifest.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return destination


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--analysis-output", type=Path)
    parser.add_argument("--launcher", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--vendor-lock", type=Path, required=True)
    parser.add_argument("--component", action="append", choices=sorted(COMPONENT_SEEDS), default=[])
    parser.add_argument("--android-root", type=Path)
    parser.add_argument("--darwin-root", type=Path)
    parser.add_argument("--windows-root", type=Path)
    parser.add_argument("--analyze-only", action="store_true")
    parser.add_argument("--skip-loader-verification", action="store_true")
    args = parser.parse_args()

    rootfs = args.rootfs.resolve()
    if not rootfs.is_dir():
        fail(f"Linux rootfs is missing: {rootfs}")
    if not args.launcher.is_file():
        fail(f"universal launcher is missing: {args.launcher}")
    if not args.vendor_lock.is_file():
        fail(f"vendor lock is missing: {args.vendor_lock}")
    components = args.component or sorted(COMPONENT_SEEDS)
    if len(set(components)) != len(components):
        fail("duplicate --component values are not permitted")
    validate_vendor_policy(args.vendor_lock, components)

    roots = [RootSpec("linux-rootfs", rootfs, "linux", 10)]
    if args.windows_root:
        roots.append(RootSpec("windows-root", args.windows_root.resolve(), "windows", 20))
    if args.darwin_root:
        roots.append(RootSpec("darwin-root", args.darwin_root.resolve(), "darwin", 30))
    if args.android_root:
        roots.append(RootSpec("android-root", args.android_root.resolve(), "android", 40))
    for root in roots:
        if not root.path.is_dir():
            fail(f"runtime source root is missing: {root.label}: {root.path}")

    analysis = (args.analysis_output or args.output.parent.parent / "runtime-analysis").resolve()
    if analysis.exists():
        shutil.rmtree(analysis)
    planner = RuntimePlanner(roots, analysis)
    component_sources: dict[str, str] = {}

    component_roots: dict[str, str] = {}
    for component in components:
        root_label = {
            "windows": "windows-root" if args.windows_root else "linux-rootfs",
            "darwin": "darwin-root",
            "android": "android-root",
        }.get(component, "linux-rootfs")
        if root_label not in planner.roots:
            fail(f"component {component} requires source root {root_label}")
        component_roots[component] = root_label

    preflight_entries = [
        (component, component_roots[component], path)
        for component in components
        for path in (*COMPONENT_SEEDS.get(component, ()), *COMPONENT_DATA.get(component, ()))
    ]
    planner.preflight_runtime_symlinks(preflight_entries)
    planner.preflight_runtime_elf_architectures(preflight_entries)

    try:
        for component in components:
            root_label = component_roots[component]
            component_sources[component] = root_label
            if component == "android":
                planner.add_android_atomic(component, root_label, COMPONENT_SEEDS[component], COMPONENT_DATA[component])
            else:
                for seed in COMPONENT_SEEDS[component]:
                    planner.add_file(component, root_label, seed, "component-seed")
                for data_path in COMPONENT_DATA.get(component, ()):
                    planner.add_tree(component, root_label, data_path, plugin_tree=True)
        planner.process_elf_queue()
        planner.normalize_portable_paths()
    except RuntimeError:
        planner.write_reports()
        raise
    planner.write_reports()
    if args.analyze_only:
        print(f"runtime composition analysis passed: {len(planner.files)} files, {len(planner.edges)} edges")
        return 0

    temporary, commit = transactional_directory(args.output.resolve())
    try:
        planner.stage_files(temporary)
        write_darling_binding_descriptor(temporary, planner)
        write_windows_path_descriptor(temporary, planner)
        write_portable_case_descriptor(temporary, planner)
        service = temporary / "SYSTEM/SVC"
        service.mkdir(parents=True, exist_ok=True)
        launcher_info = planner.metadata(args.launcher)
        if launcher_info is None or launcher_info.interpreter or launcher_info.needed:
            fail("universal launcher must be a static x86-64 ELF")
        for alias in ALIASES:
            destination = service / alias
            shutil.copy2(args.launcher, destination)
            destination.chmod(0o755)
        install_configuration(temporary, args.config)
        write_base_configuration(temporary)
        create_runtime_directories(temporary)
        validate_portable_staged_namespace(temporary)
        vendor_destination = temporary / "SYSTEM/RUNTIME/vendor.lock.json"
        vendor_destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(args.vendor_lock, vendor_destination)
        if not args.skip_loader_verification:
            planner.verify_loaders(temporary, analysis / "loader-verification.json")
        else:
            (analysis / "loader-verification.json").write_text(
                json.dumps({"status": "skipped-by-explicit-option"}, indent=2) + "\n", encoding="utf-8"
            )
        smoke = subprocess.run(
            [sys.executable, str(BUILD_DIR / "Run-RuntimeSmokeTests.py"),
             "--image", str(temporary), "--output", str(analysis / "runtime-smoke-tests.json")],
            check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
        if smoke.returncode != 0:
            fail("isolated runtime smoke tests failed: " + (smoke.stderr or smoke.stdout).strip())
        validate_portable_staged_namespace(temporary)
        manifest = write_manifest(temporary, planner, components, component_sources, args.vendor_lock, analysis)
        sidecar = manifest.parent / "runtime-manifest.sha256"
        sidecar.write_text(sha256(manifest) + "  runtime-manifest.json\n", encoding="ascii")
        sidecar.chmod(0o644)
        if any(path.is_symlink() for path in temporary.rglob("*")):
            fail("universal runtime image contains symbolic links after materialization")
        integrity = subprocess.run(
            [sys.executable, str(BUILD_DIR / "Transfer-UniversalRuntimeImage.py"),
             "--source", str(temporary), "--verify-only"],
            check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
        if integrity.returncode != 0:
            fail("final staged runtime manifest verification failed: " +
                 (integrity.stderr or integrity.stdout).strip())
        commit()
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise

    print(
        f"transactionally staged {len(planner.files)} runtime files and {len(planner.edges)} dependency edges; "
        f"manifest: {args.output / 'SYSTEM/RUNTIME/runtime-manifest.json'}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        raise SystemExit(str(exc))
