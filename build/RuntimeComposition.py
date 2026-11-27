#!/usr/bin/env python3
"""Deterministic multi-root ELF composition for DefenderOS runtimes.

This module plans a complete runtime image before copying files. It treats the
Ubuntu root as the canonical host ABI, keeps Android as an atomic Bionic/APEX
namespace, allows Wine and Darling to provide private libraries, and rejects
unresolved dependencies, nondeterministic selection, incompatible SONAME
collisions, root escapes, unknown dangling links, and unscanned ELF plug-ins.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unicodedata
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Iterable, NoReturn

BUILD_DIR = Path(__file__).resolve().parent
import sys
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))
from AndroidRuntimeSymlinkPolicy import classify_optional_dangling_link
from DarlingRuntimeSymlinkPolicy import (
    DARLING_INSTALL_BASES,
    classify_darling_optional_dangling_link,
    classify_darling_runtime_binding,
    darling_optional_expected_target,
    is_known_darling_binding_path,
    is_known_darling_optional_path,
    resolve_darling_link_target,
    resolve_darling_terminal_path,
)
from WindowsPathPolicy import (
    WINDOWS_MAX_COMPONENT_UTF16_UNITS,
    WINDOWS_MAX_RELATIVE_UTF16_UNITS,
    encode_windows_component,
    windows_absolute_path_defects,
    windows_component_key,
    windows_source_component_defects,
)

ELF_CLASS_32 = 1
ELF_CLASS_64 = 2
ELF_MACHINE_I386 = 3
ELF_MACHINE_X86_64 = 62
ELF_MACHINE_BPF = 247
ELF_TYPE_RELOCATABLE = 1
I386_MACHINES = {"Intel 80386", "Intel 80386, i386"}
X86_64_MACHINES = {"Advanced Micro Devices X86-64", "AMD x86-64"}
ANDROID_BPF_MACHINES = {"Linux BPF"}
ANDROID_BPF_FIXED_DATA_PREFIXES = (
    "/system/etc/bpf",
    "/system_ext/etc/bpf",
    "/product/etc/bpf",
    "/vendor/etc/bpf",
    "/odm/etc/bpf",
)
HOST_ELF_CLASSIFICATION = "host-x86-64"
HOST_I386_ELF_CLASSIFICATION = "host-i386"
HOST_ELF_CLASSIFICATIONS = frozenset((
    HOST_ELF_CLASSIFICATION, HOST_I386_ELF_CLASSIFICATION,
))
ANDROID_BPF_ELF_CLASSIFICATION = "android-ebpf-relocatable-data"
GENERIC_LIBRARY_DIRS_X86_64 = (
    "/lib64", "/lib/x86_64-linux-gnu", "/lib",
    "/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib",
    "/usr/local/lib", "/usr/local/lib64",
)
GENERIC_LIBRARY_DIRS_I386 = (
    "/lib/i386-linux-gnu", "/lib32", "/lib",
    "/usr/lib/i386-linux-gnu", "/usr/lib32", "/usr/lib",
    "/usr/local/lib/i386-linux-gnu", "/usr/local/lib32",
)
GENERIC_LIBRARY_DIRS = tuple(dict.fromkeys(
    (*GENERIC_LIBRARY_DIRS_X86_64, *GENERIC_LIBRARY_DIRS_I386)
))

PORTABLE_CASE_INSENSITIVE_RESOURCE_PREFIXES = (
    "/product/media/audio",
    "/system/product/media/audio",
    "/system/media/audio",
    "/system_ext/media/audio",
    "/system/system_ext/media/audio",
    "/vendor/media/audio",
    "/system/vendor/media/audio",
    "/odm/media/audio",
    "/system/odm/media/audio",
)
PORTABLE_CASE_VAULT_PREFIX = "/usr/share/defender/portable-case-vault"
PORTABLE_CASE_MAP_SCHEMA = "defenderos-portable-case-map-v1"
PORTABLE_DIRECTORY_MAP_SCHEMA = "defenderos-portable-directory-map-v1"
WINDOWS_PATH_MAP_SCHEMA = "defenderos-windows-path-map-v1"
PORTABLE_CASE_INSENSITIVE_DIRECTORY_PREFIXES = (
    *PORTABLE_CASE_INSENSITIVE_RESOURCE_PREFIXES,
    "/usr/share/fonts", "/usr/local/share/fonts",
    "/usr/share/icons", "/usr/local/share/icons",
    "/usr/share/themes", "/usr/local/share/themes",
    "/usr/share/locale", "/usr/share/man", "/usr/share/doc", "/usr/share/info",
    "/usr/libexec/darling/usr/share/man",
    "/usr/libexec/darling/usr/share/doc",
    "/usr/libexec/darling/usr/share/info",
    "/usr/libexec/darling/usr/share/fonts",
    "/usr/libexec/darling/usr/share/locale",
)


def portable_component_key(value: str) -> str:
    """Return the deterministic Win32/NTFS namespace key for one component."""
    return windows_component_key(value)


def portable_path_key(value: str) -> str:
    absolute = clean_absolute(value)
    return "/" + "/".join(portable_component_key(part) for part in PurePosixPath(absolute).parts[1:])


def portable_key_is_within(value_key: str, prefixes: Iterable[str]) -> bool:
    return any(
        value_key == portable_path_key(prefix)
        or value_key.startswith(portable_path_key(prefix).rstrip("/") + "/")
        for prefix in prefixes
    )


def portable_spelling_rank(value: str) -> tuple[int, int, str, str]:
    """Prefer human-readable mixed/title case, then stable alternatives.

    Android media packages sometimes contain all-uppercase, title/camel-case,
    and lowercase spellings of the same logical filename.  The portable
    namespace keeps the mixed/title spelling visible because it is the least
    lossy display form on case-insensitive filesystems.
    """
    stem = PurePosixPath(value).stem
    letters = [character for character in stem if character.isalpha()]
    has_upper = any(character.isupper() for character in letters)
    has_lower = any(character.islower() for character in letters)
    if has_upper and has_lower:
        case_rank = 0
    elif has_upper:
        case_rank = 1
    else:
        case_rank = 2
    uppercase_count = sum(1 for character in letters if character.isupper())
    return (case_rank, uppercase_count, unicodedata.normalize("NFC", value).casefold(), value)


def is_android_audio_resource(destination: str, record: "PlannedFile") -> bool:
    if record.component != "android" or record.root_label != "android-root":
        return False
    if not path_is_within(destination, PORTABLE_CASE_INSENSITIVE_RESOURCE_PREFIXES):
        return False
    if PurePosixPath(destination).suffix.casefold() != ".ogg":
        return False
    try:
        with record.source_path.open("rb") as stream:
            return stream.read(4) == b"OggS"
    except OSError:
        return False


def portable_case_vault_destination(destination: str, record: "PlannedFile") -> str:
    suffix = PurePosixPath(destination).suffix.casefold() or ".bin"
    identity = hashlib.sha256(
        (destination + "\0" + record.digest).encode("utf-8", errors="strict")
    ).hexdigest()
    return f"{PORTABLE_CASE_VAULT_PREFIX}/{identity[:2]}/{identity}{suffix}"


def is_portable_static_resource(destination: str, record: "PlannedFile") -> bool:
    if record.is_elf or bool(record.mode & 0o111):
        return False
    return portable_key_is_within(
        portable_path_key(destination), PORTABLE_CASE_INSENSITIVE_DIRECTORY_PREFIXES
    )


WINDOWS_DOCUMENTATION_MARKERS = ("/share/man", "/share/doc", "/share/info")
WINDOWS_STATIC_RESOURCE_MARKERS = (
    *WINDOWS_DOCUMENTATION_MARKERS,
    "/share/fonts", "/share/icons", "/share/themes", "/share/locale",
    "/media/audio",
)
EXECUTABLE_FILE_MAGICS = (
    b"\x7fELF", b"MZ", b"#!",
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
)


def path_contains_marker(destination: str, markers: tuple[str, ...]) -> bool:
    destination = clean_absolute(destination)
    return any(
        destination == marker
        or destination.startswith(marker.rstrip("/") + "/")
        or marker + "/" in destination
        for marker in markers
    )


def source_has_executable_signature(record: "PlannedFile") -> bool:
    """Recognize content that can actually be launched, independent of mode bits.

    Darling's packaged Perl manpages are inert troff/text resources but inherit
    executable permission bits from their package.  Treating mode 0755 alone as
    executable caused 1,617 valid ``::`` manpage names to be rejected.  ELF, PE,
    scripts, Mach-O, and fat Mach-O payloads remain protected by signature.
    """
    if record.is_elf:
        return True
    try:
        with record.source_path.open("rb") as stream:
            header = stream.read(8)
    except OSError:
        return True
    return any(header.startswith(magic) for magic in EXECUTABLE_FILE_MAGICS)


def is_windows_path_normalizable_static_resource(destination: str, record: "PlannedFile") -> bool:
    """Allow reversible Win32 spelling only for proven inert static resources.

    Operational executables, libraries, and configuration retain their original
    names or fail closed.  Documentation paths are classified by location and
    file signature rather than permission bits because upstream packages often
    mark manpages executable even though they contain only inert documentation.
    Other static-resource trees continue to require non-executable permissions.
    """
    if source_has_executable_signature(record):
        return False
    destination = clean_absolute(destination)
    if path_contains_marker(destination, WINDOWS_DOCUMENTATION_MARKERS):
        return True
    if bool(record.mode & 0o111):
        return False
    if is_portable_static_resource(destination, record):
        return True
    return path_contains_marker(destination, WINDOWS_STATIC_RESOURCE_MARKERS)


def normalized_static_resource_mode(destination: str, record: "PlannedFile") -> int:
    """Remove accidental execute bits from normalized documentation resources."""
    mode = record.mode
    if path_contains_marker(destination, WINDOWS_DOCUMENTATION_MARKERS):
        mode &= ~0o111
        if not mode & 0o444:
            mode |= 0o444
    return mode


def portable_variant_media_type(destination: str) -> str:
    suffix = PurePosixPath(destination).suffix.casefold()
    return {
        ".ogg": "audio/ogg", ".ttf": "font/ttf", ".otf": "font/otf",
        ".woff": "font/woff", ".woff2": "font/woff2",
        ".pcf": "application/x-font-pcf", ".bdf": "application/x-font-bdf",
        ".gz": "application/gzip", ".mo": "application/x-gettext-translation",
    }.get(suffix, "application/octet-stream")

LINUX_I386_FIXED_PREFIXES = (
    "/lib/ld-linux.so.2", "/lib/i386-linux-gnu", "/lib32",
    "/usr/lib/i386-linux-gnu", "/usr/lib32",
    "/usr/local/lib/i386-linux-gnu", "/usr/local/lib32",
)
COMPONENT_PRIVATE_DIRS: dict[str, tuple[str, ...]] = {
    "windows": (
        "/usr/lib/x86_64-linux-gnu/wine", "/usr/lib/wine", "/usr/lib64/wine",
    ),
    "darwin": (
        "/usr/libexec/darling", "/usr/lib/darling", "/usr/lib64/darling",
        "/opt/darling/lib", "/opt/darling/usr/lib", "/usr/local/lib/darling",
    ),
    "samba": ("/usr/lib/x86_64-linux-gnu/samba", "/usr/lib/samba", "/usr/lib64/samba"),
    "nfs": ("/usr/lib/x86_64-linux-gnu/ganesha", "/usr/lib/ganesha", "/usr/lib64/ganesha"),
    "netatalk": ("/usr/lib/x86_64-linux-gnu/netatalk", "/usr/lib/netatalk", "/usr/lib64/netatalk"),
    "printing": ("/usr/lib/cups", "/usr/lib64/cups"),
    "desktop": ("/usr/lib/x86_64-linux-gnu/weston",),
    "gpu": ("/usr/lib/x86_64-linux-gnu/dri",),
    "audio": ("/usr/lib/x86_64-linux-gnu/pipewire-0.3",),
    "camera": ("/usr/lib/x86_64-linux-gnu/wireplumber-0.5",),
    "enterprise": (
        "/usr/lib/x86_64-linux-gnu/sssd", "/usr/libexec/sssd",
        "/usr/lib/x86_64-linux-gnu/security", "/lib/x86_64-linux-gnu/security",
    ),
}

SHARED_LINUX_OWNED_NAMES = {
    "ld-linux-x86-64.so.2", "ld-linux.so.2", "libc.so.6", "libpthread.so.0", "libdl.so.2",
    "librt.so.1", "libm.so.6", "libresolv.so.2", "libutil.so.1",
    "libgcc_s.so.1", "libstdc++.so.6", "libcrypt.so.1",
}

NEEDED_RE = re.compile(r"\(NEEDED\).*\[(.+?)\]")
SONAME_RE = re.compile(r"\(SONAME\).*\[(.+?)\]")
RPATH_RE = re.compile(r"\(RPATH\).*\[(.+?)\]")
RUNPATH_RE = re.compile(r"\(RUNPATH\).*\[(.+?)\]")
INTERP_RE = re.compile(r"Requesting program interpreter:\s*([^\]]+)\]")
MACHINE_RE = re.compile(r"^\s*Machine:\s*(.+?)\s*$", re.MULTILINE)
TYPE_RE = re.compile(r"^\s*Type:\s*(.+?)\s*$", re.MULTILINE)
VERSION_FILE_RE = re.compile(r"File:\s+(\S+)\s+Cnt:")
VERSION_NAME_RE = re.compile(r"Name:\s+(\S+)")


def fail(message: str) -> NoReturn:
    raise RuntimeError(message)


def clean_absolute(value: str) -> str:
    path = PurePosixPath(value)
    if not path.is_absolute():
        fail(f"unsafe non-absolute runtime path: {value!r}")
    parts: list[str] = []
    for part in path.parts:
        if part in {"", "/", "."}:
            continue
        if part == "..":
            if not parts:
                fail(f"runtime path escapes root: {value!r}")
            parts.pop()
        else:
            if any(ord(ch) < 32 for ch in part):
                fail(f"runtime path contains control characters: {value!r}")
            parts.append(part)
    return "/" + "/".join(parts) if parts else "/"


def path_is_within(value: str, prefixes: Iterable[str]) -> bool:
    value = clean_absolute(value)
    return any(value == prefix or value.startswith(prefix.rstrip("/") + "/") for prefix in prefixes)


def approved_i386_elf_path(root: "RootSpec", value: str) -> bool:
    """Restrict 32-bit host ELF to explicit multilib and Darling trees.

    DefenderOS itself remains x86-64. i386 ELF is admitted only as a
    compatibility ABI for Darling's mldr32 and its 32-bit Linux dependencies.
    Android, Wine, and unrelated runtime roots cannot use this exception.
    """
    if root.kind == "darwin":
        return path_is_within(value, DARLING_INSTALL_BASES)
    if root.kind == "linux":
        return path_is_within(value, LINUX_I386_FIXED_PREFIXES)
    return False


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_readelf(arguments: list[str], path: Path) -> str:
    completed = subprocess.run(
        ["readelf", *arguments, str(path)], check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    return completed.stdout if completed.returncode == 0 else ""


@dataclass(frozen=True)
class RootSpec:
    label: str
    path: Path
    kind: str
    priority: int

    def source(self, absolute: str) -> Path:
        absolute = clean_absolute(absolute)
        root_real = self.path.resolve()
        # The virtual path / names the source root itself. Validating its parent
        # would always compare root_real.parent against root_real and falsely
        # report an escape. Handle the namespace root explicitly.
        if absolute == "/":
            return root_real
        candidate = root_real.joinpath(*PurePosixPath(absolute).parts[1:])
        try:
            candidate.parent.resolve(strict=False).relative_to(root_real)
        except ValueError:
            fail(f"path escapes {self.label}: {absolute}")
        return candidate


@dataclass
class ElfInfo:
    interpreter: str | None = None
    needed: tuple[str, ...] = ()
    soname: str | None = None
    rpath: tuple[str, ...] = ()
    runpath: tuple[str, ...] = ()
    machine: str | None = None
    elf_class_id: int | None = None
    machine_id: int | None = None
    elf_type: str | None = None
    elf_type_id: int | None = None
    required_versions: dict[str, tuple[str, ...]] = field(default_factory=dict)
    defined_versions: tuple[str, ...] = ()


@dataclass
class PlannedFile:
    component: str
    root_label: str
    source_absolute: str
    destination_absolute: str
    source_path: Path
    digest: str
    size: int
    mode: int
    reason: str
    is_elf: bool
    elf: ElfInfo | None
    elf_classification: str | None


class RuntimePlanner:
    def __init__(self, roots: Iterable[RootSpec], analysis_dir: Path):
        self.roots = {root.label: root for root in roots}
        self.analysis_dir = analysis_dir
        self.files: dict[str, PlannedFile] = {}
        self.edges: list[dict[str, str]] = []
        self.interpreters: list[dict[str, str]] = []
        self.unresolved: list[dict[str, object]] = []
        self.path_collisions: list[dict[str, object]] = []
        self.portable_path_normalizations: list[dict[str, object]] = []
        self.portable_path_collisions: list[dict[str, object]] = []
        self.portable_directory_normalizations: list[dict[str, object]] = []
        self.portable_case_variants: list[dict[str, object]] = []
        self.windows_path_normalizations: list[dict[str, object]] = []
        self.windows_path_collisions: list[dict[str, object]] = []
        self.soname_collisions: list[dict[str, object]] = []
        self.soname_providers: dict[str, list[PlannedFile]] = defaultdict(list)
        self.deduplications: list[dict[str, object]] = []
        self.omitted_links: list[dict[str, str]] = []
        self.symlinks: list[dict[str, str]] = []
        self.deferred_runtime_links: dict[str, dict[str, str]] = {}
        self.plugins: list[dict[str, object]] = []
        self.version_checks: list[dict[str, object]] = []
        self._metadata_cache: dict[Path, ElfInfo | None] = {}
        self._root_indices: dict[tuple[str, str], tuple[str, ...]] = {}
        self._queue: deque[str] = deque()
        self._queued: set[str] = set()

    def classify_darling_optional(
        self, root: RootSpec, path: str, target: str, resolved_target: str,
    ) -> dict[str, str] | None:
        expected_lexical = darling_optional_expected_target(path)
        if expected_lexical is None:
            return None
        _expected_source, expected_canonical = resolve_darling_terminal_path(
            root.path, expected_lexical
        )
        return classify_darling_optional_dangling_link(
            path, target,
            resolved_target=resolved_target,
            canonical_expected_target=expected_canonical,
        )

    @property
    def linux_root(self) -> RootSpec:
        root = self.roots.get("linux-rootfs")
        if root is None:
            fail("multi-root composition requires linux-rootfs")
        return root

    def metadata(self, path: Path) -> ElfInfo | None:
        cached = self._metadata_cache.get(path)
        if path in self._metadata_cache:
            return cached
        if not path.is_file() or path.stat().st_size < 4:
            self._metadata_cache[path] = None
            return None
        with path.open("rb") as stream:
            elf_header_prefix = stream.read(20)
            if elf_header_prefix[:4] != b"\x7fELF":
                self._metadata_cache[path] = None
                return None
        elf_class_id = elf_header_prefix[4] if len(elf_header_prefix) > 4 else None
        byte_order = {1: "little", 2: "big"}.get(
            elf_header_prefix[5] if len(elf_header_prefix) > 5 else 0
        )
        elf_type_id = (
            int.from_bytes(elf_header_prefix[16:18], byte_order)
            if byte_order and len(elf_header_prefix) >= 20 else None
        )
        machine_id = (
            int.from_bytes(elf_header_prefix[18:20], byte_order)
            if byte_order and len(elf_header_prefix) >= 20 else None
        )
        program = run_readelf(["-lW"], path)
        dynamic = run_readelf(["-dW"], path)
        header = run_readelf(["-hW"], path)
        versions = run_readelf(["--version-info", "-W"], path)
        interp = INTERP_RE.search(program)
        machine = MACHINE_RE.search(header)
        elf_type = TYPE_RE.search(header)
        soname = SONAME_RE.search(dynamic)
        rpath = RPATH_RE.search(dynamic)
        runpath = RUNPATH_RE.search(dynamic)
        required: dict[str, list[str]] = defaultdict(list)
        current_file: str | None = None
        in_needs = False
        defined: list[str] = []
        for line in versions.splitlines():
            if "Version needs section" in line:
                in_needs = True
                current_file = None
                continue
            if "Version definition section" in line:
                in_needs = False
                current_file = None
                continue
            file_match = VERSION_FILE_RE.search(line)
            if in_needs and file_match:
                current_file = file_match.group(1)
                continue
            name_match = VERSION_NAME_RE.search(line)
            if not name_match:
                continue
            name = name_match.group(1)
            if in_needs and current_file:
                if name not in required[current_file]:
                    required[current_file].append(name)
            elif not in_needs and name not in {"*global*", "*local*"}:
                if name not in defined:
                    defined.append(name)
        info = ElfInfo(
            interpreter=interp.group(1).strip() if interp else None,
            needed=tuple(NEEDED_RE.findall(dynamic)),
            soname=soname.group(1).strip() if soname else None,
            rpath=tuple(part for part in (rpath.group(1).split(":") if rpath else []) if part),
            runpath=tuple(part for part in (runpath.group(1).split(":") if runpath else []) if part),
            machine=machine.group(1).strip() if machine else None,
            elf_class_id=elf_class_id,
            machine_id=machine_id,
            elf_type=elf_type.group(1).strip() if elf_type else None,
            elf_type_id=elf_type_id,
            required_versions={key: tuple(value) for key, value in sorted(required.items())},
            defined_versions=tuple(sorted(defined)),
        )
        self._metadata_cache[path] = info
        return info

    def root_index(self, root: RootSpec, name: str) -> tuple[str, ...]:
        """Return exact-basename candidates without eagerly parsing an entire root.

        Standard ELF packages expose DT_SONAME-compatible symlinks. Searching for
        the requested basename is deterministic and avoids thousands of readelf
        subprocesses across /usr/lib merely to satisfy a rare fallback.
        """
        if not name or "/" in name or name in {".", ".."}:
            return ()
        key = (root.label, name)
        cached = self._root_indices.get(key)
        if cached is not None:
            return cached
        directories = set(GENERIC_LIBRARY_DIRS)
        for private in COMPONENT_PRIVATE_DIRS.values():
            directories.update(private)
        matches: set[str] = set()
        root_real = root.path.resolve()
        for directory in sorted(directories):
            source = root.source(directory)
            if not source.exists() or not source.is_dir():
                continue
            direct = source / name
            if direct.exists() or direct.is_symlink():
                direct_virtual = clean_absolute(str(PurePosixPath(directory) / name))
                resolved_direct, _, _ = self.resolve_source(root, direct_virtual)
                if resolved_direct.is_file():
                    try:
                        resolved_direct.relative_to(root_real)
                    except ValueError:
                        fail(f"indexed runtime file escapes {root.label}: {directory}/{name}")
                    matches.add(direct_virtual)
            # Private module trees can nest one or two levels beneath their
            # package directory. Exact-name recursion preserves determinism and
            # avoids parsing unrelated files.
            if directory in GENERIC_LIBRARY_DIRS:
                continue
            for item in sorted(source.rglob(name)):
                if not item.exists() and not item.is_symlink():
                    continue
                item_virtual = "/" + item.relative_to(root.path).as_posix()
                resolved_item, _, _ = self.resolve_source(root, item_virtual)
                if not resolved_item.is_file():
                    continue
                try:
                    resolved_item.relative_to(root_real)
                except ValueError:
                    fail(f"indexed runtime file escapes {root.label}: {item}")
                matches.add(item_virtual)
        result = tuple(sorted(matches))
        self._root_indices[key] = result
        return result

    def resolve_source(self, root: RootSpec, absolute: str) -> tuple[Path, str, str | None]:
        absolute = clean_absolute(absolute)
        source = root.source(absolute)
        if not source.exists() and not source.is_symlink():
            fail(f"required runtime path is missing from {root.label}: {absolute}")

        if root.kind == "darwin":
            original_target = os.readlink(source) if source.is_symlink() else None
            if source.is_symlink():
                try:
                    binding = classify_darling_runtime_binding(absolute, original_target)
                except ValueError as exc:
                    fail(str(exc))
                if binding is not None:
                    fail(
                        f"Darling live-prefix binding cannot satisfy a package file dependency: "
                        f"{absolute} -> {original_target}"
                    )
            try:
                terminal_source, terminal_absolute = resolve_darling_terminal_path(
                    root.path, absolute
                )
            except ValueError as exc:
                fail(str(exc))
            return terminal_source, clean_absolute(terminal_absolute), original_target

        seen: set[str] = set()
        original_target: str | None = None
        while source.is_symlink():
            if absolute in seen:
                fail(f"runtime symlink loop in {root.label}: {absolute}")
            seen.add(absolute)
            target = os.readlink(source)
            if original_target is None:
                original_target = target
            resolved = target if os.path.isabs(target) else str(PurePosixPath(absolute).parent / target)
            absolute = clean_absolute(resolved)
            source = root.source(absolute)
            try:
                source.resolve(strict=False).relative_to(root.path.resolve())
            except ValueError:
                fail(f"runtime symlink escapes {root.label}: {absolute} -> {target}")
            if not source.exists() and not source.is_symlink():
                return source, absolute, original_target
        return source, absolute, original_target

    @staticmethod
    def classify_elf(root: RootSpec, requested: str, resolved: str, info: ElfInfo) -> str:
        """Classify an ELF object without confusing VM bytecode with host code.

        Android system images legitimately carry eBPF ET_REL objects under fixed
        */etc/bpf trees. Those files execute in the kernel BPF VM and are runtime
        data, not CPU executables or shared libraries. Everything else remains
        fail-closed unless it is x86-64 host ELF.
        """
        is_x86_64 = info.machine_id == ELF_MACHINE_X86_64 or (
            info.machine_id is None and info.machine in X86_64_MACHINES
        )
        if is_x86_64:
            return HOST_ELF_CLASSIFICATION
        is_i386 = info.machine_id == ELF_MACHINE_I386 or (
            info.machine_id is None and info.machine in I386_MACHINES
        )
        if is_i386:
            requested_path = clean_absolute(requested)
            resolved_path = clean_absolute(resolved)
            if info.elf_class_id != ELF_CLASS_32:
                fail(
                    f"i386 host ELF must use ELF32 encoding: "
                    f"{root.label}:{requested_path}"
                )
            if not approved_i386_elf_path(root, requested_path) or not approved_i386_elf_path(root, resolved_path):
                fail(
                    f"i386 host ELF is outside approved multilib/Darling trees: "
                    f"{root.label}:{requested_path} -> {resolved_path}"
                )
            return HOST_I386_ELF_CLASSIFICATION
        is_bpf = info.machine_id == ELF_MACHINE_BPF or (
            info.machine_id is None and info.machine in ANDROID_BPF_MACHINES
        )
        if root.kind == "android" and is_bpf:
            path = clean_absolute(requested)
            resolved_path = clean_absolute(resolved)

            def approved_bpf_path(value: str) -> bool:
                # Filename extensions are not a security boundary. Android and
                # vendor images use both conventional *.o names and loader-facing
                # names such as timeInState.bpf for the same ELF64 ET_REL EM_BPF
                # payload class. Admission is therefore based on the normalized
                # data-tree location plus the verified ELF header and absence of
                # host-loader metadata below.
                if any(value.startswith(prefix + "/") for prefix in ANDROID_BPF_FIXED_DATA_PREFIXES):
                    return True
                parts = PurePosixPath(value).parts
                # Flattened APEX modules install BPF programs at
                # /apex/<module>/etc/bpf[/<subdirectory>]/<object-name>.
                return len(parts) >= 6 and parts[1] == "apex" and parts[3:5] == ("etc", "bpf")
            if not approved_bpf_path(path) or not approved_bpf_path(resolved_path):
                fail(
                    f"Android eBPF object is outside the approved data trees: "
                    f"{root.label}:{path} -> {resolved_path}"
                )
            if info.elf_class_id != ELF_CLASS_64:
                fail(f"Android eBPF asset must use ELF64 encoding: {root.label}:{path}")
            if info.elf_type_id != ELF_TYPE_RELOCATABLE:
                fail(f"Android eBPF asset must be an ELF relocatable object: {root.label}:{path}")
            if info.interpreter or info.needed or info.soname or info.rpath or info.runpath:
                fail(f"Android eBPF asset contains host-loader metadata: {root.label}:{path}")
            return ANDROID_BPF_ELF_CLASSIFICATION
        fail(
            f"unsupported ELF architecture {info.machine!r} "
            f"(e_machine={info.machine_id!r}) in {root.label}:{requested}"
        )

    def defer_darling_runtime_binding(
        self, component: str, root: RootSpec, source_absolute: str,
        destination_absolute: str, original_target: str,
    ) -> None:
        if root.kind != "darwin":
            fail(
                f"runtime binding policy is only valid for Darwin roots: "
                f"{root.label}:{source_absolute}"
            )
        try:
            classified = classify_darling_runtime_binding(source_absolute, original_target)
        except ValueError as exc:
            fail(str(exc))
        if classified is None:
            fail(
                f"runtime data symlink is not an approved Darling live-prefix binding: "
                f"{root.label}:{source_absolute} -> {original_target}"
            )
        destination_absolute = clean_absolute(destination_absolute)
        conflicting_files = [
            path for path in self.files
            if path == destination_absolute
            or path.startswith(destination_absolute.rstrip("/") + "/")
        ]
        if conflicting_files:
            fail(
                f"deferred Darling runtime binding collides with staged content at "
                f"{destination_absolute}: {conflicting_files[0]}"
            )
        record = {
            "component": component,
            "root": root.label,
            **classified,
            "materialized_as": destination_absolute,
        }
        existing = self.deferred_runtime_links.get(destination_absolute)
        if existing is not None and existing != record:
            fail(f"Darling runtime binding collision at {destination_absolute}")
        self.deferred_runtime_links[destination_absolute] = record

    def preflight_runtime_symlinks(
        self, entries: Iterable[tuple[str, str, str]],
    ) -> None:
        """Audit every symlink below selected component trees before staging.

        Unknown dangling links, path escapes, and malformed approved bindings are
        aggregated into one error so a build does not reveal them one at a time.
        """
        defects: list[str] = []
        visited_roots: set[tuple[str, str]] = set()
        for component, root_label, absolute in entries:
            root = self.roots[root_label]
            absolute = clean_absolute(absolute)
            key = (root_label, absolute)
            if key in visited_roots:
                continue
            visited_roots.add(key)
            source = root.source(absolute)
            if not source.exists() and not source.is_symlink():
                continue
            stack: list[tuple[Path, str]] = [(source, absolute)]
            seen_directories: set[Path] = set()
            while stack:
                host_path, virtual_path = stack.pop()
                if host_path.is_symlink():
                    try:
                        origin_path = virtual_path
                        origin_target = os.readlink(host_path)
                        if root.kind == "darwin":
                            binding = classify_darling_runtime_binding(
                                origin_path, origin_target
                            )
                            if binding is not None:
                                continue
                            direct = clean_absolute(
                                resolve_darling_link_target(origin_path, origin_target)
                            )
                            terminal_source, terminal = resolve_darling_terminal_path(
                                root.path, direct
                            )
                            optional = self.classify_darling_optional(
                                root, origin_path, origin_target, terminal
                            )
                            if not terminal_source.exists() and not terminal_source.is_symlink():
                                if optional is None:
                                    raise ValueError(f"missing target {terminal}")
                                continue
                            if optional is not None:
                                expected_kind = optional["target_kind"]
                                if expected_kind == "file" and not terminal_source.is_file():
                                    raise ValueError(
                                        f"optional alias provider is not a regular file: {terminal}"
                                    )
                                if expected_kind == "directory" and not terminal_source.is_dir():
                                    raise ValueError(
                                        f"optional alias provider is not a directory: {terminal}"
                                    )
                            continue

                        current_path = origin_path
                        target = origin_target
                        visited_links: set[str] = set()
                        while True:
                            if current_path in visited_links:
                                raise ValueError(f"symlink loop through {current_path}")
                            visited_links.add(current_path)
                            resolved = clean_absolute(
                                target if os.path.isabs(target)
                                else str(PurePosixPath(current_path).parent / target)
                            )
                            if resolved == "/":
                                raise ValueError("unapproved runtime-root binding")
                            resolved_source = root.source(resolved)
                            if not resolved_source.exists() and not resolved_source.is_symlink():
                                if root.kind == "android":
                                    reason = classify_optional_dangling_link(current_path, target)
                                    if reason:
                                        break
                                raise ValueError(f"missing target {resolved}")
                            if not resolved_source.is_symlink():
                                break
                            current_path = resolved
                            target = os.readlink(resolved_source)
                    except (OSError, RuntimeError, ValueError) as exc:
                        defects.append(f"{root.label}:{virtual_path} ({exc})")
                    continue
                if not host_path.is_dir():
                    continue
                try:
                    real = host_path.resolve()
                    real.relative_to(root.path.resolve())
                except (OSError, ValueError) as exc:
                    defects.append(f"{root.label}:{virtual_path} (directory escape: {exc})")
                    continue
                if real in seen_directories:
                    continue
                seen_directories.add(real)
                try:
                    children = sorted(host_path.iterdir(), key=lambda item: item.name, reverse=True)
                except OSError as exc:
                    defects.append(f"{root.label}:{virtual_path} (cannot enumerate: {exc})")
                    continue
                for child in children:
                    child_virtual = clean_absolute(str(PurePosixPath(virtual_path) / child.name))
                    stack.append((child, child_virtual))
        if defects:
            rendered = "\n".join(f"  - {item}" for item in sorted(set(defects)))
            fail(
                f"runtime symlink preflight found {len(set(defects))} defect(s):\n{rendered}"
            )

    def preflight_runtime_elf_architectures(
        self, entries: Iterable[tuple[str, str, str]],
    ) -> None:
        """Classify every direct ELF input and report all unsupported ABIs together.

        The metadata cache makes this pass reusable by normal composition. It
        prevents repeated full builds from revealing one unsupported runtime
        architecture at a time. Symlink correctness is handled by the dedicated
        symlink preflight and resolved again during materialization.
        """
        defects: list[str] = []
        visited_files: set[Path] = set()
        visited_dirs: set[Path] = set()
        stack: list[tuple[RootSpec, str]] = []
        for _component, root_label, absolute in entries:
            root = self.roots[root_label]
            absolute = clean_absolute(absolute)
            source = root.source(absolute)
            if source.exists() or source.is_symlink():
                stack.append((root, absolute))
        while stack:
            root, absolute = stack.pop()
            source = root.source(absolute)
            if source.is_symlink():
                continue
            if source.is_file():
                try:
                    real = source.resolve(strict=True)
                except OSError as exc:
                    defects.append(f"{root.label}:{absolute} (cannot resolve: {exc})")
                    continue
                if real in visited_files:
                    continue
                visited_files.add(real)
                info = self.metadata(source)
                if info is None:
                    continue
                try:
                    self.classify_elf(root, absolute, absolute, info)
                except RuntimeError as exc:
                    defects.append(str(exc))
                continue
            if not source.is_dir():
                continue
            try:
                real_dir = source.resolve(strict=True)
            except OSError as exc:
                defects.append(f"{root.label}:{absolute} (cannot resolve directory: {exc})")
                continue
            if real_dir in visited_dirs:
                continue
            visited_dirs.add(real_dir)
            try:
                children = sorted(source.iterdir(), key=lambda item: item.name, reverse=True)
            except OSError as exc:
                defects.append(f"{root.label}:{absolute} (cannot enumerate: {exc})")
                continue
            for child in children:
                child_absolute = clean_absolute(str(PurePosixPath(absolute) / child.name))
                stack.append((root, child_absolute))
        if defects:
            rendered = "\n".join(f"  - {item}" for item in sorted(set(defects)))
            fail(
                f"runtime ELF architecture preflight found {len(set(defects))} defect(s):\n"
                f"{rendered}"
            )

    def normalize_portable_paths(self) -> None:
        """Project files and directories into one deterministic portable namespace.

        Directory components are normalized before file-level collision handling.
        Case variants under approved static-resource trees are merged without
        discarding content; any resulting differing file variants are preserved
        in the content-addressed case vault. Executable, ELF, configuration, and
        non-resource directory collisions remain fail-closed.
        """
        source_entries = sorted(self.files.items())

        # Normalize the complete Win32 filename contract before case-fold and
        # directory merging.  This is the only safe point to translate ext4
        # names such as App::Cpan.3pm: once the manifest reaches NTFS a colon
        # may become an alternate-data-stream delimiter or fail materialization.
        windows_entries: list[tuple[str, PlannedFile]] = []
        windows_destination_map: dict[str, str] = {}
        windows_defects: list[str] = []
        pending_windows_records: list[dict[str, object]] = []
        for destination, record in source_entries:
            components = list(PurePosixPath(clean_absolute(destination)).parts[1:])
            normalized_components: list[str] = []
            component_records: list[dict[str, object]] = []
            rejected_component = False
            for index, component in enumerate(components):
                defects = windows_source_component_defects(component)
                if not defects:
                    normalized_components.append(unicodedata.normalize("NFC", component))
                    continue
                if not is_windows_path_normalizable_static_resource(destination, record):
                    windows_defects.append(
                        f"{destination} ({record.component}:{record.root_label}) component "
                        f"{component!r}: {', '.join(defects)}"
                    )
                    rejected_component = True
                    normalized_components.append(component)
                    continue
                encoded = encode_windows_component(component)
                normalized_components.append(encoded)
                component_records.append({
                    "index": index,
                    "original": component,
                    "encoded": encoded,
                    "defects": list(defects),
                })
            normalized_destination = "/" + "/".join(normalized_components)
            final_defects = (
                () if rejected_component
                else windows_absolute_path_defects(normalized_destination)
            )
            if final_defects:
                windows_defects.append(
                    f"{destination} normalized as {normalized_destination}: "
                    f"{', '.join(final_defects)}"
                )
            windows_destination_map[destination] = normalized_destination
            normalized_record = (
                record if normalized_destination == destination else
                replace(
                    record,
                    destination_absolute=normalized_destination,
                    mode=normalized_static_resource_mode(destination, record),
                    reason="reversible-win32-component-escaping",
                )
            )
            windows_entries.append((normalized_destination, normalized_record))
            if component_records:
                pending_windows_records.append({
                    "schema": WINDOWS_PATH_MAP_SCHEMA,
                    "requested_path": destination,
                    "normalized_path": normalized_destination,
                    "final_path": normalized_destination,
                    "component": record.component,
                    "root": record.root_label,
                    "source": record.source_absolute,
                    "bytes": record.size,
                    "sha256": record.digest,
                    "original_mode": oct(record.mode),
                    "normalized_mode": oct(normalized_record.mode),
                    "component_normalizations": component_records,
                    "resolution": "reversible-win32-component-escaping",
                    "max_component_utf16_units": WINDOWS_MAX_COMPONENT_UTF16_UNITS,
                    "max_relative_utf16_units": WINDOWS_MAX_RELATIVE_UTF16_UNITS,
                })

        if windows_defects:
            self.windows_path_collisions.extend({
                "status": "rejected",
                "defect": defect,
            } for defect in windows_defects)
            rendered = "\n".join(f"  - {item}" for item in windows_defects)
            fail(
                f"Windows portable path preflight found {len(windows_defects)} defect(s):\n"
                f"{rendered}"
            )

        original_entries = sorted(windows_entries, key=lambda item: item[0])

        directory_groups: dict[tuple[str, str], dict[str, dict[str, object]]] = defaultdict(dict)
        for destination, record in original_entries:
            parts = list(PurePosixPath(clean_absolute(destination)).parts[1:-1])
            parent_key = "/"
            actual_parts: list[str] = []
            for component in parts:
                actual_parts.append(component)
                component_key = portable_component_key(component)
                variant = directory_groups[(parent_key, component_key)].setdefault(
                    component, {"paths": set(), "entries": []}
                )
                variant["paths"].add("/" + "/".join(actual_parts))
                variant["entries"].append((destination, record))
                parent_key = (parent_key.rstrip("/") + "/" + component_key) if parent_key != "/" else "/" + component_key

        directory_choices: dict[tuple[str, str], str] = {}
        directory_defects: list[str] = []
        pending_directory_records: list[dict[str, object]] = []
        for (parent_key, component_key), variants in sorted(directory_groups.items()):
            if len(variants) < 2:
                continue
            directory_key = (parent_key.rstrip("/") + "/" + component_key) if parent_key != "/" else "/" + component_key
            affected_entries = [
                item
                for variant in variants.values()
                for item in variant["entries"]
            ]
            safe_resource_tree = portable_key_is_within(
                directory_key, PORTABLE_CASE_INSENSITIVE_DIRECTORY_PREFIXES
            )
            safe_payloads = all(
                is_portable_static_resource(destination, record)
                for destination, record in affected_entries
            )
            if not safe_resource_tree or not safe_payloads:
                rendered = ", ".join(
                    f"{spelling}: {sorted(variant['paths'])}"
                    for spelling, variant in sorted(variants.items())
                )
                directory_defects.append(
                    f"portable runtime directory collision {directory_key}: {rendered}"
                )
                continue
            selected = min(variants, key=portable_spelling_rank)
            directory_choices[(parent_key, component_key)] = selected
            pending_directory_records.append({
                "schema": PORTABLE_DIRECTORY_MAP_SCHEMA,
                "portable_key": directory_key,
                "selected_component": selected,
                "alternate_components": sorted(
                    (value for value in variants if value != selected),
                    key=portable_spelling_rank,
                ),
                "source_paths": sorted({
                    path
                    for variant in variants.values()
                    for path in variant["paths"]
                }),
                "affected_file_count": len({destination for destination, _record in affected_entries}),
                "resolution": "case-insensitive-static-resource-directory-merge",
            })

        if directory_defects:
            rendered = "\n".join(f"  - {item}" for item in directory_defects)
            fail(
                f"portable runtime directory preflight found {len(directory_defects)} defect(s):\n"
                f"{rendered}"
            )

        def rewrite_destination(destination: str) -> str:
            parts = list(PurePosixPath(clean_absolute(destination)).parts[1:])
            if not parts:
                return "/"
            parent_key = "/"
            rewritten: list[str] = []
            for component in parts[:-1]:
                component_key = portable_component_key(component)
                rewritten.append(directory_choices.get((parent_key, component_key), component))
                parent_key = (parent_key.rstrip("/") + "/" + component_key) if parent_key != "/" else "/" + component_key
            rewritten.append(parts[-1])
            return "/" + "/".join(rewritten)

        rewritten_entries: list[tuple[str, str, PlannedFile]] = []
        destination_map: dict[str, str] = {}
        for original_destination, record in original_entries:
            normalized_destination = rewrite_destination(original_destination)
            destination_map[original_destination] = normalized_destination
            normalized_record = (
                record if normalized_destination == original_destination else
                replace(record, destination_absolute=normalized_destination)
            )
            rewritten_entries.append((original_destination, normalized_destination, normalized_record))

        # Queue entries and provenance begin with the pre-normalization names.
        # Resolve both translation phases into one immutable destination map.
        for requested_destination, windows_destination in windows_destination_map.items():
            destination_map[requested_destination] = destination_map.get(
                windows_destination, windows_destination
            )
        for record in pending_windows_records:
            record["final_path"] = destination_map.get(
                str(record["requested_path"]), str(record["normalized_path"])
            )
        self.windows_path_normalizations.extend(pending_windows_records)

        groups: dict[str, list[tuple[str, str, PlannedFile]]] = defaultdict(list)
        for original_destination, normalized_destination, record in rewritten_entries:
            groups[portable_path_key(normalized_destination)].append(
                (original_destination, normalized_destination, record)
            )

        defects: list[str] = []
        plans: list[dict[str, object]] = []
        reserved_portable_keys = set(groups)
        for key, entries in sorted(groups.items()):
            entries = sorted(
                entries,
                key=lambda item: (
                    portable_spelling_rank(item[1]),
                    portable_spelling_rank(item[0]),
                    self.roots[item[2].root_label].priority,
                    item[2].source_absolute,
                    item[2].digest,
                ),
            )
            winner_original, winner_destination, winner = entries[0]
            if len(entries) == 1:
                plans.append({"key": key, "winner": entries[0], "losers": [], "reason": None})
                continue
            all_non_elf = all(not record.is_elf for _original, _destination, record in entries)
            all_identical = len({(record.size, record.digest) for _original, _destination, record in entries}) == 1
            approved_static_group = all(
                is_portable_static_resource(destination, record)
                for _original, destination, record in entries
            )
            approved_audio_group = all(
                is_android_audio_resource(destination, record)
                for _original, destination, record in entries
            )
            if not all_non_elf or (not all_identical and not approved_static_group):
                detail = ", ".join(
                    f"{original} -> {destination} ({record.size} bytes, {record.digest})"
                    for original, destination, record in entries
                )
                self.portable_path_collisions.append({
                    "portable_key": key,
                    "status": "rejected",
                    "candidates": [
                        {
                            "requested_destination": original,
                            "normalized_destination": destination,
                            "component": record.component,
                            "root": record.root_label,
                            "source": record.source_absolute,
                            "bytes": record.size,
                            "sha256": record.digest,
                            "is_elf": record.is_elf,
                        }
                        for original, destination, record in entries
                    ],
                })
                defects.append(f"portable runtime path collision {key}: {detail}")
                continue
            reason = (
                "byte-identical-casefold-deduplication" if all_identical else
                "lossless-android-ogg-case-canonicalization" if approved_audio_group else
                "lossless-static-resource-case-canonicalization"
            )
            losers: list[tuple[str, str, PlannedFile, str | None]] = []
            for original_destination, normalized_destination, loser in entries[1:]:
                vault_destination = None
                if not all_identical:
                    vault_destination = portable_case_vault_destination(original_destination, loser)
                    vault_key = portable_path_key(vault_destination)
                    if vault_key in reserved_portable_keys:
                        fail(f"portable case vault destination collision: {vault_destination}")
                    reserved_portable_keys.add(vault_key)
                losers.append((original_destination, normalized_destination, loser, vault_destination))
            plans.append({
                "key": key, "winner": entries[0], "losers": losers, "reason": reason
            })

        if defects:
            rendered = "\n".join(f"  - {item}" for item in defects)
            fail(
                f"portable runtime namespace preflight found {len(defects)} defect(s):\n"
                f"{rendered}"
            )

        normalized_files: dict[str, PlannedFile] = {}
        self.portable_directory_normalizations.extend(pending_directory_records)
        for plan in plans:
            winner_original, winner_destination, winner = plan["winner"]
            if winner_destination in normalized_files:
                fail(f"portable normalization produced an exact destination collision: {winner_destination}")
            normalized_files[winner_destination] = winner
            reason = plan["reason"]
            for loser_original, loser_destination, loser, vault_destination in plan["losers"]:
                if vault_destination is not None:
                    vault_record = replace(
                        loser,
                        destination_absolute=vault_destination,
                        reason="portable-case-vault-preservation",
                    )
                    if vault_destination in normalized_files:
                        fail(f"portable case vault destination collision: {vault_destination}")
                    normalized_files[vault_destination] = vault_record
                    self.portable_case_variants.append({
                        "schema": PORTABLE_CASE_MAP_SCHEMA,
                        "portable_key": portable_path_key(winner_destination),
                        "requested_path": loser_original,
                        "normalized_path": loser_destination,
                        "selected_path": winner_destination,
                        "preserved_path": vault_destination,
                        "bytes": loser.size,
                        "sha256": loser.digest,
                        "media_type": portable_variant_media_type(loser_original),
                        "resolution": "exact-case-sidecar-preserved",
                    })
                normalization = {
                    "portable_key": portable_path_key(winner_destination),
                    "reason": reason,
                    "selected": {
                        "requested_destination": winner_original,
                        "destination": winner_destination,
                        "component": winner.component,
                        "root": winner.root_label,
                        "source": winner.source_absolute,
                        "bytes": winner.size,
                        "sha256": winner.digest,
                    },
                    "omitted": {
                        "requested_destination": loser_original,
                        "destination": loser_destination,
                        "component": loser.component,
                        "root": loser.root_label,
                        "source": loser.source_absolute,
                        "bytes": loser.size,
                        "sha256": loser.digest,
                        "preserved_at": vault_destination,
                    },
                    "runtime_resolution": (
                        "content-addressed-case-vault"
                        if vault_destination is not None else
                        "case-insensitive-destination-namespace"
                    ),
                }
                self.portable_path_normalizations.append(normalization)
                if vault_destination is None:
                    self.deduplications.append({
                        "destination": winner_destination,
                        "portable_alias": loser_original,
                        "sha256": winner.digest,
                        "bytes": winner.size,
                        "reason": reason,
                        "retained": {
                            "component": winner.component,
                            "root": winner.root_label,
                            "source": winner.source_absolute,
                        },
                        "equivalent": {
                            "component": loser.component,
                            "root": loser.root_label,
                            "source": loser.source_absolute,
                        },
                    })

        self.files = normalized_files
        self.soname_providers = defaultdict(list)
        for record in self.files.values():
            if record.is_elf and record.elf is not None and record.elf.soname:
                self.soname_providers[record.elf.soname].append(record)

        remapped_queue = [destination_map.get(destination, destination) for destination in self._queue]
        self._queue = deque(destination for destination in remapped_queue if destination in self.files)
        self._queued = set(self._queue)

        seen_files: dict[str, str] = {}
        seen_directories: dict[str, str] = {}
        for destination in sorted(self.files):
            path_defects = windows_absolute_path_defects(destination)
            if path_defects:
                fail(
                    "portable runtime normalization left an unsafe Windows path: "
                    f"{destination} ({', '.join(path_defects)})"
                )
            file_key = portable_path_key(destination)
            previous = seen_files.get(file_key)
            if previous is not None:
                fail(
                    "portable runtime normalization left an unresolved file collision: "
                    f"{previous}, {destination}"
                )
            seen_files[file_key] = destination
            parts = list(PurePosixPath(destination).parts[1:-1])
            current: list[str] = []
            for component in parts:
                current.append(component)
                directory = "/" + "/".join(current)
                directory_key = portable_path_key(directory)
                prior_directory = seen_directories.get(directory_key)
                if prior_directory is not None and prior_directory != directory:
                    fail(
                        "portable runtime directory normalization left an unresolved collision: "
                        f"{prior_directory}, {directory}"
                    )
                seen_directories[directory_key] = directory
        overlap = sorted(set(seen_files).intersection(seen_directories))
        if overlap:
            fail(
                "portable runtime namespace contains file/directory collisions: "
                + ", ".join(overlap)
            )

    def _deferred_binding_ancestor(self, destination: str) -> str | None:
        destination = clean_absolute(destination)
        for link_path in self.deferred_runtime_links:
            prefix = link_path.rstrip("/") + "/"
            if destination == link_path or destination.startswith(prefix):
                return link_path
        return None

    def _record_collision(self, destination: str, existing: PlannedFile, candidate: PlannedFile) -> None:
        record = {
            "destination": destination,
            "existing": {
                "component": existing.component, "root": existing.root_label,
                "source": existing.source_absolute, "sha256": existing.digest,
            },
            "candidate": {
                "component": candidate.component, "root": candidate.root_label,
                "source": candidate.source_absolute, "sha256": candidate.digest,
            },
        }
        self.path_collisions.append(record)
        fail(
            f"runtime destination collision at {destination}: "
            f"{existing.root_label}:{existing.source_absolute} ({existing.digest}) versus "
            f"{candidate.root_label}:{candidate.source_absolute} ({candidate.digest})"
        )

    def add_file(self, component: str, root_label: str, absolute: str, reason: str,
                 destination_absolute: str | None = None) -> PlannedFile:
        root = self.roots[root_label]
        requested = clean_absolute(absolute)
        source, resolved_absolute, link_target = self.resolve_source(root, requested)
        if not source.is_file():
            fail(f"runtime object is not a regular file in {root.label}: {requested}")
        destination = clean_absolute(destination_absolute or requested)
        namespace_ancestor = self._deferred_binding_ancestor(destination)
        if namespace_ancestor is not None:
            fail(
                f"runtime file destination traverses deferred Darling binding "
                f"{namespace_ancestor}: {destination}"
            )
        info = self.metadata(source)
        elf_classification = self.classify_elf(root, requested, resolved_absolute, info) if info else None
        candidate = PlannedFile(
            component=component, root_label=root_label,
            source_absolute=resolved_absolute, destination_absolute=destination,
            source_path=source, digest=sha256(source), size=source.stat().st_size,
            mode=stat.S_IMODE(source.stat().st_mode), reason=reason,
            is_elf=info is not None, elf=info,
            elf_classification=elf_classification,
        )
        existing = self.files.get(destination)
        if existing:
            if existing.digest != candidate.digest or existing.size != candidate.size:
                self._record_collision(destination, existing, candidate)
            self.deduplications.append({
                "destination": destination,
                "sha256": existing.digest,
                "bytes": existing.size,
                "retained": {
                    "component": existing.component,
                    "root": existing.root_label,
                    "source": existing.source_absolute,
                },
                "equivalent": {
                    "component": candidate.component,
                    "root": candidate.root_label,
                    "source": candidate.source_absolute,
                },
            })
            return existing
        self.files[destination] = candidate
        if link_target is not None:
            self.symlinks.append({
                "root": root.label, "path": requested, "target": link_target,
                "resolved": resolved_absolute, "materialized_as": destination,
            })
        if info and elf_classification in HOST_ELF_CLASSIFICATIONS and root.kind != "android":
            if info.soname:
                if self.shared_linux_owned(info.soname) and root_label != "linux-rootfs":
                    record = {
                        "soname": info.soname,
                        "reason": "shared-linux-owned-soname-from-non-linux-root",
                        "provider": f"{candidate.root_label}:{candidate.source_absolute}",
                        "sha256": candidate.digest,
                    }
                    self.soname_collisions.append(record)
                    fail(
                        f"shared Linux ABI SONAME {info.soname} was supplied by "
                        f"{candidate.root_label}:{candidate.source_absolute}"
                    )
                providers = self.soname_providers[info.soname]
                if not any(
                    item.root_label == candidate.root_label
                    and item.source_absolute == candidate.source_absolute
                    and item.digest == candidate.digest
                    for item in providers
                ):
                    providers.append(candidate)
            if destination not in self._queued:
                self._queued.add(destination)
                self._queue.append(destination)
        return candidate

    @staticmethod
    def generic_library_dirs(requester: PlannedFile) -> tuple[str, ...]:
        if requester.elf_classification == HOST_I386_ELF_CLASSIFICATION:
            return GENERIC_LIBRARY_DIRS_I386
        return GENERIC_LIBRARY_DIRS_X86_64

    @staticmethod
    def expand_origin(value: str, origin: str, classification: str | None = None) -> str:
        if classification == HOST_I386_ELF_CLASSIFICATION:
            lib_token = "lib/i386-linux-gnu"
            platform_token = "i686"
        else:
            lib_token = "lib/x86_64-linux-gnu"
            platform_token = "x86_64"
        expanded = (value.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                    .replace("${LIB}", lib_token).replace("$LIB", lib_token)
                    .replace("${PLATFORM}", platform_token).replace("$PLATFORM", platform_token))
        return clean_absolute(expanded if expanded.startswith("/") else str(PurePosixPath(origin) / expanded))

    def dependency_candidate_compatible(
        self, requester: PlannedFile, root: RootSpec, absolute: str,
    ) -> bool:
        try:
            source, resolved, _ = self.resolve_source(root, absolute)
        except RuntimeError:
            return False
        if not source.is_file():
            return False
        info = self.metadata(source)
        if info is None:
            return False
        expected = requester.elf_classification
        if expected == HOST_I386_ELF_CLASSIFICATION:
            is_expected_machine = info.machine_id == ELF_MACHINE_I386 or (
                info.machine_id is None and info.machine in I386_MACHINES
            )
            return (
                is_expected_machine
                and info.elf_class_id == ELF_CLASS_32
                and approved_i386_elf_path(root, absolute)
                and approved_i386_elf_path(root, resolved)
            )
        if expected == HOST_ELF_CLASSIFICATION:
            return info.machine_id == ELF_MACHINE_X86_64 or (
                info.machine_id is None and info.machine in X86_64_MACHINES
            )
        return False

    def candidate_directories(self, requester: PlannedFile) -> list[tuple[str, str, str]]:
        info = requester.elf
        assert info is not None
        origin = str(PurePosixPath(requester.source_absolute).parent)
        candidates: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()

        def add(root_label: str, directory: str, reason: str) -> None:
            key = (root_label, clean_absolute(directory))
            if key not in seen:
                seen.add(key)
                candidates.append((key[0], key[1], reason))

        # DT_RUNPATH takes precedence for direct dependencies. If absent, use RPATH.
        dynamic_paths = info.runpath or info.rpath
        for value in dynamic_paths:
            add(requester.root_label, self.expand_origin(value, origin, requester.elf_classification), "dynamic-search-path")
        add(requester.root_label, origin, "requester-origin")
        for directory in COMPONENT_PRIVATE_DIRS.get(requester.component, ()):
            add(requester.root_label, directory, "component-private")
        architecture_dirs = self.generic_library_dirs(requester)
        for directory in architecture_dirs:
            add(requester.root_label, directory, "component-root-default")
        if requester.root_label != "linux-rootfs":
            for directory in architecture_dirs:
                add("linux-rootfs", directory, "shared-linux-abi")
        return candidates

    @staticmethod
    def shared_linux_owned(name: str) -> bool:
        base = PurePosixPath(name).name
        return base in SHARED_LINUX_OWNED_NAMES or base.startswith("libnss_")

    def resolve_dependency(self, requester: PlannedFile, name: str) -> tuple[str, str, str] | None:
        shared_owned = self.shared_linux_owned(name)
        if "/" in name:
            origin = str(PurePosixPath(requester.source_absolute).parent)
            absolute = self.expand_origin(name, origin, requester.elf_classification)
            root_labels = ["linux-rootfs"] if shared_owned else [requester.root_label]
            if not shared_owned and requester.root_label != "linux-rootfs":
                root_labels.append("linux-rootfs")
            for root_label in root_labels:
                root = self.roots[root_label]
                source = root.source(absolute)
                if source.is_file() and self.dependency_candidate_compatible(requester, root, absolute):
                    reason = "explicit-dynamic-path" if root_label == requester.root_label else "shared-linux-interpreter"
                    return root_label, absolute, reason
            return None
        search_directories = self.candidate_directories(requester)
        if shared_owned:
            search_directories = [
                ("linux-rootfs", directory, "shared-linux-owned")
                for directory in self.generic_library_dirs(requester)
            ]
        for root_label, directory, reason in search_directories:
            root = self.roots[root_label]
            absolute = clean_absolute(str(PurePosixPath(directory) / name))
            source = root.source(absolute)
            if source.is_file() and self.dependency_candidate_compatible(requester, root, absolute):
                return root_label, absolute, reason
        # Deterministic fallback is allowed only when exactly one candidate exists
        # in one root's approved library index.
        matches: list[tuple[str, str]] = []
        fallback_roots = [self.linux_root] if shared_owned else sorted(self.roots.values(), key=lambda item: item.priority)
        for root in fallback_roots:
            if root.kind == "android":
                continue
            for absolute in self.root_index(root, name):
                if self.dependency_candidate_compatible(requester, root, absolute):
                    matches.append((root.label, absolute))
        unique = sorted(set(matches), key=lambda item: (self.roots[item[0]].priority, item[1]))
        if len(unique) == 1:
            return unique[0][0], unique[0][1], "unique-approved-index"
        if len(unique) > 1:
            self.unresolved.append({
                "requester": requester.destination_absolute,
                "dependency": name,
                "reason": "ambiguous-approved-index",
                "candidates": [f"{root}:{path}" for root, path in unique],
            })
        return None

    def process_elf_queue(self) -> None:
        while self._queue:
            destination = self._queue.popleft()
            requester = self.files[destination]
            info = requester.elf
            if info is None:
                continue
            if info.interpreter:
                resolved = self.resolve_dependency(requester, info.interpreter)
                if resolved is None:
                    self.unresolved.append({
                        "requester": destination, "dependency": info.interpreter,
                        "reason": "unresolved-interpreter", "candidates": [],
                    })
                    continue
                root_label, absolute, resolution = resolved
                dependency = self.add_file(requester.component, root_label, absolute, "elf-interpreter")
                if dependency.elf_classification != requester.elf_classification:
                    fail(
                        f"runtime interpreter architecture mismatch: {destination} "
                        f"({requester.elf_classification}) -> {dependency.destination_absolute} "
                        f"({dependency.elf_classification})"
                    )
                self.interpreters.append({
                    "requester": destination, "interpreter": info.interpreter,
                    "resolved_root": root_label, "resolved_path": dependency.destination_absolute,
                    "resolution": resolution,
                })
                self.edges.append({
                    "from": destination, "to": dependency.destination_absolute,
                    "name": info.interpreter, "kind": "interpreter", "resolution": resolution,
                })
            for name in info.needed:
                resolved = self.resolve_dependency(requester, name)
                if resolved is None:
                    self.unresolved.append({
                        "requester": destination, "dependency": name,
                        "reason": "unresolved-needed", "candidates": [],
                    })
                    continue
                root_label, absolute, resolution = resolved
                dependency = self.add_file(requester.component, root_label, absolute, "elf-needed")
                if dependency.elf_classification != requester.elf_classification:
                    fail(
                        f"runtime dependency architecture mismatch: {destination} "
                        f"({requester.elf_classification}) -> {dependency.destination_absolute} "
                        f"({dependency.elf_classification})"
                    )
                self.edges.append({
                    "from": destination, "to": dependency.destination_absolute,
                    "name": name, "kind": "needed", "resolution": resolution,
                })
                required = info.required_versions.get(name, ())
                if required:
                    defined = set(dependency.elf.defined_versions if dependency.elf else ())
                    missing = sorted(set(required) - defined)
                    check = {
                        "requester": destination, "dependency": name,
                        "provider": dependency.destination_absolute,
                        "required": list(required), "missing": missing,
                    }
                    self.version_checks.append(check)
                    if missing:
                        self.unresolved.append({
                            "requester": destination, "dependency": name,
                            "reason": "missing-symbol-versions", "candidates": missing,
                        })
        if self.unresolved:
            first = self.unresolved[0]
            fail(
                f"runtime dependency graph is incomplete: {first['reason']} "
                f"{first['dependency']!r} required by {first['requester']}"
            )

    def add_tree(self, component: str, root_label: str, absolute: str,
                 plugin_tree: bool = True) -> int:
        root = self.roots[root_label]
        absolute = clean_absolute(absolute)
        source = root.source(absolute)
        if not source.exists() and not source.is_symlink():
            return 0
        count = 0
        active_dirs: set[Path] = set()
        active_links: set[str] = set()

        def visit(path_absolute: str, destination_absolute: str) -> None:
            nonlocal count
            source_path = root.source(path_absolute)
            if source_path.is_symlink():
                if path_absolute in active_links:
                    fail(f"runtime data symlink loop in {root.label}: {path_absolute}")
                active_links.add(path_absolute)
                target = os.readlink(source_path)
                try:
                    resolved = clean_absolute(
                        resolve_darling_link_target(path_absolute, target)
                        if root.kind == "darwin"
                        else (target if os.path.isabs(target)
                              else str(PurePosixPath(path_absolute).parent / target))
                    )
                except ValueError as exc:
                    fail(str(exc))
                if root.kind == "darwin":
                    try:
                        binding = classify_darling_runtime_binding(path_absolute, target)
                    except ValueError as exc:
                        fail(str(exc))
                    if binding is not None:
                        self.defer_darling_runtime_binding(
                            component, root, path_absolute, destination_absolute, target
                        )
                        active_links.remove(path_absolute)
                        return
                    if is_known_darling_binding_path(path_absolute):
                        fail(
                            f"Darling runtime binding was not admitted: "
                            f"{root.label}:{path_absolute} -> {target}"
                        )
                    if is_known_darling_optional_path(path_absolute):
                        final_source, final_resolved, _ = self.resolve_source(root, path_absolute)
                        try:
                            optional = self.classify_darling_optional(
                                root, path_absolute, target, final_resolved
                            )
                        except ValueError as exc:
                            fail(str(exc))
                        if optional is None:
                            fail(
                                f"Darling optional alias was not admitted: "
                                f"{root.label}:{path_absolute} -> {target}"
                            )
                        if not final_source.exists() and not final_source.is_symlink():
                            self.omitted_links.append({"root": root.label, **optional})
                            active_links.remove(path_absolute)
                            return
                        expected_kind = optional["target_kind"]
                        if expected_kind == "file" and not final_source.is_file():
                            fail(
                                f"Darling optional alias provider is not a regular file: "
                                f"{root.label}:{path_absolute} -> {final_resolved}"
                            )
                        if expected_kind == "directory" and not final_source.is_dir():
                            fail(
                                f"Darling optional alias provider is not a directory: "
                                f"{root.label}:{path_absolute} -> {final_resolved}"
                            )
                        visit(final_resolved, destination_absolute)
                        self.symlinks.append({
                            "root": root.label, "path": path_absolute, "target": target,
                            "resolved": final_resolved, "materialized_as": destination_absolute,
                        })
                        active_links.remove(path_absolute)
                        return
                resolved_source = root.source(resolved)
                if resolved == "/":
                    fail(
                        f"runtime data symlink to / is not permitted in {root.label}: "
                        f"{path_absolute} -> {target}"
                    )
                if not resolved_source.exists() and not resolved_source.is_symlink():
                    omitted: dict[str, str] | None = None
                    if root.kind == "android":
                        try:
                            reason = classify_optional_dangling_link(path_absolute, target)
                        except ValueError as exc:
                            fail(str(exc))
                        if reason:
                            omitted = {
                                "root": root.label, "path": path_absolute,
                                "target": target, "reason": reason,
                            }
                    if omitted is not None:
                        self.omitted_links.append(omitted)
                        active_links.remove(path_absolute)
                        return
                    if root.kind == "darwin" and is_known_darling_optional_path(path_absolute):
                        fail(
                            f"Darling optional alias was not admitted: "
                            f"{root.label}:{path_absolute} -> {target}"
                        )
                    fail(f"runtime data symlink target is missing in {root.label}: {path_absolute}")
                visit(resolved, destination_absolute)
                self.symlinks.append({
                    "root": root.label, "path": path_absolute, "target": target,
                    "resolved": resolved, "materialized_as": destination_absolute,
                })
                active_links.remove(path_absolute)
                return
            if source_path.is_file():
                planned = self.add_file(
                    component, root_label, path_absolute,
                    "runtime-data-plugin" if plugin_tree else "runtime-data",
                    destination_absolute=destination_absolute,
                )
                count += 1
                if planned.is_elf and root.kind != "android":
                    self.plugins.append({
                        "component": component, "root": root.label,
                        "path": destination_absolute, "sha256": planned.digest,
                    })
                return
            if not source_path.is_dir():
                fail(f"special runtime object rejected in {root.label}: {path_absolute}")
            real = source_path.resolve()
            try:
                real.relative_to(root.path.resolve())
            except ValueError:
                fail(f"runtime data directory escapes {root.label}: {path_absolute}")
            if real in active_dirs:
                fail(f"runtime data directory loop in {root.label}: {path_absolute}")
            active_dirs.add(real)
            for child in sorted(source_path.iterdir(), key=lambda item: item.name):
                child_absolute = clean_absolute(str(PurePosixPath(path_absolute) / child.name))
                child_destination = clean_absolute(str(PurePosixPath(destination_absolute) / child.name))
                visit(child_absolute, child_destination)
            active_dirs.remove(real)

        visit(absolute, absolute)
        return count

    def add_android_atomic(self, component: str, root_label: str,
                           seeds: Iterable[str], data_paths: Iterable[str]) -> int:
        root = self.roots[root_label]
        for seed in seeds:
            source, resolved_seed, _ = self.resolve_source(root, seed)
            if not source.is_file():
                fail(f"required Android seed is not a file: {seed}")
            info = self.metadata(source)
            if info and self.classify_elf(root, seed, resolved_seed, info) != HOST_ELF_CLASSIFICATION:
                fail(f"required Android seed is not an x86-64 executable: {seed}")
            if info is None:
                with source.open("rb") as stream:
                    if stream.read(2) != b"#!":
                        fail(f"required Android seed is neither ELF nor script: {seed}")
        count = 0
        for path in data_paths:
            count += self.add_tree(component, root_label, path, plugin_tree=False)
        return count

    def root_provenance(self) -> list[dict[str, object]]:
        candidates = (
            "/defender-runtime-source.json",
            "/usr/share/defender/darling-runtime-source.json",
            "/usr/share/defender/windows-runtime-source.json",
        )
        records: list[dict[str, object]] = []
        for root in sorted(self.roots.values(), key=lambda item: item.priority):
            source_records = []
            for absolute in candidates:
                path = root.source(absolute)
                if not path.is_file():
                    continue
                entry: dict[str, object] = {
                    "path": absolute, "bytes": path.stat().st_size, "sha256": sha256(path),
                }
                try:
                    entry["json"] = json.loads(path.read_text(encoding="utf-8-sig"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    fail(f"runtime source provenance is invalid in {root.label}:{absolute}: {exc}")
                source_records.append(entry)
            records.append({
                "label": root.label,
                "kind": root.kind,
                "priority": root.priority,
                "physical_path_recorded": False,
                "source_records": source_records,
            })
        return records

    def write_reports(self) -> None:
        self.analysis_dir.mkdir(parents=True, exist_ok=True)
        elf_records = []
        for destination, record in sorted(self.files.items()):
            if not record.is_elf or record.elf is None:
                continue
            elf_records.append({
                "destination": destination, "component": record.component,
                "root": record.root_label, "source": record.source_absolute,
                "sha256": record.digest, "machine": record.elf.machine,
                "elf_class_id": record.elf.elf_class_id,
                "machine_id": record.elf.machine_id,
                "type": record.elf.elf_type, "type_id": record.elf.elf_type_id,
                "classification": record.elf_classification,
                "interpreter": record.elf.interpreter,
                "needed": list(record.elf.needed), "soname": record.elf.soname,
                "rpath": list(record.elf.rpath), "runpath": list(record.elf.runpath),
            })
        staging = [{
            "destination": destination, "component": record.component,
            "root": record.root_label, "source": record.source_absolute,
            "bytes": record.size, "sha256": record.digest, "reason": record.reason,
            "elf": record.is_elf, "elf_classification": record.elf_classification,
        } for destination, record in sorted(self.files.items())]
        reports = {
            "all-elf-files.json": elf_records,
            "non-host-elf-assets.json": [
                item for item in elf_records
                if item["classification"] not in (None, *HOST_ELF_CLASSIFICATIONS)
            ],
            "dependency-graph.json": {"nodes": len(self.files), "edges": self.edges},
            "unresolved-dependencies.json": self.unresolved,
            "path-collisions.json": self.path_collisions,
            "portable-path-normalizations.json": self.portable_path_normalizations,
            "portable-directory-normalizations.json": {
                "schema": PORTABLE_DIRECTORY_MAP_SCHEMA,
                "normalizations": sorted(
                    self.portable_directory_normalizations,
                    key=lambda item: item["portable_key"],
                ),
            },
            "portable-path-collisions.json": self.portable_path_collisions,
            "windows-path-normalizations.json": {
                "schema": WINDOWS_PATH_MAP_SCHEMA,
                "normalizations": sorted(
                    self.windows_path_normalizations,
                    key=lambda item: (str(item["requested_path"]), str(item["final_path"])),
                ),
            },
            "windows-path-collisions.json": self.windows_path_collisions,
            "portable-case-variants.json": {
                "schema": PORTABLE_CASE_MAP_SCHEMA,
                "variants": sorted(
                    self.portable_case_variants,
                    key=lambda item: (item["portable_key"], item["requested_path"]),
                ),
            },
            "soname-collisions.json": self.soname_collisions,
            "soname-providers.json": [
                {
                    "soname": soname,
                    "classification": "single-provider" if len(providers) == 1 else "isolated-providers",
                    "providers": [
                        {
                            "component": item.component,
                            "root": item.root_label,
                            "source": item.source_absolute,
                            "destination": item.destination_absolute,
                            "sha256": item.digest,
                        }
                        for item in sorted(
                            providers,
                            key=lambda value: (
                                self.roots[value.root_label].priority,
                                value.destination_absolute,
                                value.digest,
                            ),
                        )
                    ],
                }
                for soname, providers in sorted(self.soname_providers.items())
            ],
            "deduplications.json": self.deduplications,
            "interpreter-report.json": self.interpreters,
            "symbol-version-report.json": self.version_checks,
            "symlink-report.json": {
                "materialized": self.symlinks,
                "deferred_runtime_bindings": [
                    self.deferred_runtime_links[path]
                    for path in sorted(self.deferred_runtime_links)
                ],
                "omitted_optional": self.omitted_links,
            },
            "plugin-report.json": self.plugins,
            "root-ownership.json": {
                "shared_linux_owned_names": sorted(SHARED_LINUX_OWNED_NAMES),
                "selection": [
                    {"destination": destination, "root": record.root_label,
                     "component": record.component, "reason": record.reason}
                    for destination, record in sorted(self.files.items())
                ],
            },
            "root-provenance.json": self.root_provenance(),
            "staging-plan.json": staging,
        }
        for name, value in reports.items():
            (self.analysis_dir / name).write_text(
                json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

    def stage_files(self, image_root: Path) -> None:
        linux_destination = image_root / "SYSTEM" / "RUNTIME" / "LINUX"
        for destination, record in sorted(self.files.items()):
            target = linux_destination.joinpath(*PurePosixPath(destination).parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                fail(f"internal staging collision at {target}")
            shutil.copy2(record.source_path, target, follow_symlinks=False)
            target.chmod(record.mode)

    def verify_loaders(self, image_root: Path, report_path: Path) -> None:
        if os.geteuid() != 0:
            fail("runtime loader verification requires root inside the dedicated WSL distribution")
        linux_root = image_root / "SYSTEM" / "RUNTIME" / "LINUX"
        results: list[dict[str, object]] = []
        for destination, record in sorted(self.files.items()):
            info = record.elf
            if self.roots[record.root_label].kind == "android":
                continue
            if info is None or not info.interpreter:
                continue
            interpreter = clean_absolute(info.interpreter)
            interpreter_host = linux_root.joinpath(*PurePosixPath(interpreter).parts[1:])
            executable_host = linux_root.joinpath(*PurePosixPath(destination).parts[1:])
            if not interpreter_host.is_file():
                fail(f"staged interpreter is missing for {destination}: {interpreter}")
            verified = subprocess.run(
                ["chroot", str(linux_root), interpreter, "--verify", destination],
                check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            listed = subprocess.run(
                ["chroot", str(linux_root), interpreter, "--list", destination],
                check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            item = {
                "executable": destination,
                "interpreter": interpreter,
                "verify_exit_code": verified.returncode,
                "verify_stdout": verified.stdout[-4000:],
                "verify_stderr": verified.stderr[-4000:],
                "list_exit_code": listed.returncode,
                "list_stdout": listed.stdout[-8000:],
                "list_stderr": listed.stderr[-4000:],
            }
            results.append(item)
            if verified.returncode != 0 or listed.returncode != 0:
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                fail(
                    f"staged dynamic loader rejected {destination}: verify={verified.returncode}, "
                    f"list={listed.returncode}: {(verified.stderr or listed.stderr).strip()}"
                )
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def transactional_directory(final: Path) -> tuple[Path, callable]:
    final.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{final.name}.staging-", dir=final.parent))

    def commit() -> None:
        backup = final.parent / f".{final.name}.previous"
        if backup.exists():
            shutil.rmtree(backup)
        if final.exists():
            os.replace(final, backup)
        try:
            os.replace(temporary, final)
        except Exception:
            if backup.exists() and not final.exists():
                os.replace(backup, final)
            raise
        if backup.exists():
            shutil.rmtree(backup)

    return temporary, commit
