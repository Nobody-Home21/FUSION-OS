#!/usr/bin/env python3
"""Verify, extract, and normalize an official Darling release runtime.

The upstream Debian package layout is allowed to move the host darlingserver
binary between release revisions. DefenderOS therefore discovers the actual
x86-64 ELF installed by the packages and materializes a stable canonical path
at /usr/libexec/darling/darlingserver for the runtime launcher and manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import NoReturn

from DarlingRuntimeSymlinkPolicy import (
    DARLING_INSTALL_BASES,
    classify_darling_optional_dangling_link,
    classify_darling_runtime_binding,
    darling_optional_expected_target,
    resolve_darling_link_target,
    resolve_darling_terminal_path,
)

CANONICAL_DARLING = PurePosixPath("/usr/bin/darling")
CANONICAL_SERVER = PurePosixPath("/usr/libexec/darling/darlingserver")
PREFERRED_SERVER_PATHS = (
    CANONICAL_SERVER,
    PurePosixPath("/usr/bin/darlingserver"),
    PurePosixPath("/usr/lib/darling/bin/darlingserver"),
    PurePosixPath("/usr/libexec/darlingserver"),
    PurePosixPath("/usr/local/bin/darlingserver"),
    PurePosixPath("/usr/local/libexec/darling/darlingserver"),
    PurePosixPath("/opt/darling/bin/darlingserver"),
)


def fail(message: str) -> NoReturn:
    raise SystemExit(f"Darling runtime bootstrap: {message}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def root_path(root: Path, absolute: PurePosixPath | str) -> Path:
    path = PurePosixPath(absolute)
    if not path.is_absolute() or ".." in path.parts:
        fail(f"unsafe runtime path: {absolute!s}")
    return root.joinpath(*path.parts[1:])


def safe_extract(archive: Path, destination: Path) -> None:
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if not members:
            fail("release archive is empty")
        for member in members:
            name = member.filename.replace("\\", "/")
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "" in path.parts[1:]:
                fail(f"unsafe ZIP member: {member.filename!r}")
            mode = (member.external_attr >> 16) & 0xFFFF
            if mode and (mode & 0o170000) == 0o120000:
                fail(f"symbolic link rejected in release archive: {member.filename!r}")
        bundle.extractall(destination)


def files_equal(left: Path, right: Path) -> bool:
    return left.stat().st_size == right.stat().st_size and sha256(left) == sha256(right)


def merge_payload(source: Path, destination: Path) -> None:
    for entry in sorted(source.iterdir(), key=lambda item: item.name):
        target = destination / entry.name
        if entry.is_symlink():
            link_target = os.readlink(entry)
            if target.exists() or target.is_symlink():
                if not target.is_symlink() or os.readlink(target) != link_target:
                    fail(f"package path collision: {target}")
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to(link_target)
            continue
        if entry.is_dir():
            if target.is_symlink() or (target.exists() and not target.is_dir()):
                fail(f"package directory collision: {target}")
            target.mkdir(parents=True, exist_ok=True)
            merge_payload(entry, target)
            continue
        if entry.is_file():
            if target.exists() or target.is_symlink():
                if target.is_symlink() or not target.is_file() or not files_equal(entry, target):
                    fail(f"package file collision: {target}")
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(entry, target, follow_symlinks=False)
            continue
        fail(f"special filesystem object rejected from Darling package: {entry}")


def control_field(deb: Path, field: str) -> str:
    completed = subprocess.run(
        ["dpkg-deb", "-f", str(deb), field], check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace",
    )
    if completed.returncode != 0:
        fail(f"cannot read {field} from {deb.name}: {completed.stderr.strip()}")
    return completed.stdout.strip()


def resolve_runtime_entry(root: Path, entry: Path, depth: int = 0, seen: set[str] | None = None) -> Path:
    if depth > 64:
        fail(f"symbolic-link depth exceeded while resolving: {entry}")
    try:
        entry.relative_to(root)
    except ValueError:
        fail(f"runtime entry escapes destination root: {entry}")
    if not entry.is_symlink():
        return entry
    absolute = candidate_absolute(root, entry)
    seen = set() if seen is None else seen
    if absolute in seen:
        fail(f"symbolic-link loop while resolving: {absolute}")
    seen.add(absolute)
    target_text = os.readlink(entry)
    try:
        classified = classify_darling_runtime_binding(absolute, target_text)
    except ValueError as exc:
        fail(str(exc))
    if classified is not None:
        fail(f"live-prefix binding cannot satisfy a package file dependency: {absolute}")
    try:
        resolved_absolute = resolve_darling_link_target(absolute, target_text)
    except ValueError as exc:
        fail(str(exc))
    normalized = root_path(root, resolved_absolute)
    try:
        normalized.relative_to(root)
    except ValueError:
        fail(f"runtime symbolic link escapes destination root: {entry} -> {target_text}")
    return resolve_runtime_entry(root, normalized, depth + 1, seen)


def elf_x86_64(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            header = stream.read(20)
    except OSError:
        return False
    return (
        len(header) >= 20
        and header[:4] == b"\x7fELF"
        and header[4] == 2  # ELFCLASS64
        and header[5] == 1  # little-endian
        and int.from_bytes(header[18:20], "little") == 62  # EM_X86_64
    )


def audit_darling_elf_architectures(root: Path) -> dict[str, object]:
    """Inventory direct ELF payloads and reject unsupported CPU ABIs together."""
    counts = {"x86_64": 0, "i386": 0}
    i386_paths: list[str] = []
    defects: list[str] = []
    for entry in sorted(root.rglob("*")):
        if entry.is_symlink() or not entry.is_file():
            continue
        try:
            with entry.open("rb") as stream:
                header = stream.read(20)
        except OSError as exc:
            defects.append(f"{candidate_absolute(root, entry)} (cannot read ELF header: {exc})")
            continue
        if len(header) < 20 or header[:4] != b"\x7fELF":
            continue
        byte_order = {1: "little", 2: "big"}.get(header[5])
        if byte_order is None:
            defects.append(f"{candidate_absolute(root, entry)} (invalid ELF byte order {header[5]})")
            continue
        machine = int.from_bytes(header[18:20], byte_order)
        elf_class = header[4]
        absolute = candidate_absolute(root, entry)
        if machine == 62 and elf_class == 2:
            counts["x86_64"] += 1
        elif machine == 3 and elf_class == 1 and any(
            absolute == base or absolute.startswith(base.rstrip("/") + "/")
            for base in DARLING_INSTALL_BASES
        ):
            counts["i386"] += 1
            i386_paths.append(absolute)
        else:
            defects.append(
                f"{absolute} (unsupported ELF class={elf_class} e_machine={machine})"
            )
    if defects:
        rendered = "\n".join(f"  - {item}" for item in defects)
        fail(f"installed Darling ELF architecture audit found {len(defects)} defect(s):\n{rendered}")
    return {
        "x86_64_files": counts["x86_64"],
        "i386_files": counts["i386"],
        "i386_paths": i386_paths,
    }


def validate_host_executable(root: Path, absolute: PurePosixPath, description: str) -> Path:
    entry = root_path(root, absolute)
    if not entry.exists() and not entry.is_symlink():
        fail(f"required executable was not installed: {absolute}")
    resolved = resolve_runtime_entry(root, entry)
    if not resolved.is_file():
        fail(f"{description} is not a regular file: {absolute}")
    if not elf_x86_64(resolved):
        fail(f"{description} is not an x86-64 ELF executable: {absolute}")
    resolved.chmod(resolved.stat().st_mode | 0o111)
    return resolved


def candidate_absolute(root: Path, path: Path) -> str:
    return "/" + path.relative_to(root).as_posix()


def server_candidates(root: Path) -> tuple[list[Path], list[str]]:
    ordered: list[Path] = []
    diagnostics: list[str] = []
    seen: set[Path] = set()

    def add(entry: Path) -> None:
        if entry in seen or (not entry.exists() and not entry.is_symlink()):
            return
        seen.add(entry)
        try:
            resolved = resolve_runtime_entry(root, entry)
            status = "x86-64-elf" if resolved.is_file() and elf_x86_64(resolved) else "not-x86-64-elf"
        except SystemExit as error:
            diagnostics.append(f"{candidate_absolute(root, entry)} ({error})")
            return
        diagnostics.append(f"{candidate_absolute(root, entry)} ({status})")
        if status == "x86-64-elf":
            ordered.append(entry)

    for preferred in PREFERRED_SERVER_PATHS:
        add(root_path(root, preferred))
    for search_root_name in ("usr", "opt"):
        search_root = root / search_root_name
        if not search_root.is_dir():
            continue
        for entry in sorted(search_root.rglob("darlingserver")):
            add(entry)
    return ordered, diagnostics


def audit_darling_symlinks(root: Path, *, prune_optional: bool = True) -> dict[str, list[dict[str, str]]]:
    """Validate every installed Darling symlink and aggregate all defects.

    Resolution is immutable and component-aware: both final symlinks and
    framework/version directory links are followed using Darling prefix
    semantics. Optional aliases are classified against the canonical terminal
    of their exact policy provider. Only after the complete graph passes are
    approved absent-provider aliases pruned transactionally.
    """
    bindings: dict[str, dict[str, str]] = {}
    optional: dict[str, dict[str, str]] = {}
    prune_candidates: dict[str, Path] = {}
    defects: list[str] = []
    scanned: set[Path] = set()
    for base in DARLING_INSTALL_BASES:
        base_path = root_path(root, base)
        if not base_path.exists() and not base_path.is_symlink():
            continue
        candidates = [base_path]
        if base_path.is_dir() and not base_path.is_symlink():
            candidates.extend(sorted(base_path.rglob("*")))
        for entry in candidates:
            if entry in scanned or not entry.is_symlink():
                continue
            scanned.add(entry)
            absolute = candidate_absolute(root, entry)
            origin_target = os.readlink(entry)
            try:
                classified_binding = classify_darling_runtime_binding(absolute, origin_target)
                if classified_binding is not None:
                    bindings[absolute] = {**classified_binding, "source_path": absolute}
                    continue

                direct_resolved = resolve_darling_link_target(absolute, origin_target)
                terminal_path, terminal_absolute = resolve_darling_terminal_path(
                    root, direct_resolved
                )

                expected_lexical = darling_optional_expected_target(absolute)
                classified_optional = None
                if expected_lexical is not None:
                    _expected_path, expected_canonical = resolve_darling_terminal_path(
                        root, expected_lexical
                    )
                    classified_optional = classify_darling_optional_dangling_link(
                        absolute, origin_target,
                        resolved_target=terminal_absolute,
                        canonical_expected_target=expected_canonical,
                    )

                if not terminal_path.exists() and not terminal_path.is_symlink():
                    if classified_optional is None:
                        raise ValueError(f"missing target {terminal_absolute}")
                    record = {**classified_optional, "source_path": absolute}
                    optional[absolute] = record
                    prune_candidates[absolute] = entry
                    continue

                if classified_optional is not None:
                    expected_kind = classified_optional["target_kind"]
                    if expected_kind == "file" and not terminal_path.is_file():
                        raise ValueError(
                            f"optional alias provider is not a regular file: {terminal_absolute}"
                        )
                    if expected_kind == "directory" and not terminal_path.is_dir():
                        raise ValueError(
                            f"optional alias provider is not a directory: {terminal_absolute}"
                        )
            except (OSError, ValueError) as exc:
                defects.append(f"{absolute} ({exc})")
    if defects:
        detail = "\n".join(f"  - {item}" for item in sorted(set(defects)))
        fail(f"installed Darling symlink audit found {len(set(defects))} defect(s):\n{detail}")

    if prune_optional:
        verified_targets: dict[str, str] = {}
        for absolute in sorted(prune_candidates):
            entry = prune_candidates[absolute]
            record = optional[absolute]
            if not entry.is_symlink():
                fail(f"optional Darling alias changed during audit: {absolute}")
            current_target = os.readlink(entry)
            if current_target != record["target"]:
                fail(
                    f"optional Darling alias changed during audit: {absolute} -> "
                    f"{current_target}; expected {record['target']}"
                )
            verified_targets[absolute] = current_target
        for absolute in sorted(prune_candidates):
            entry = prune_candidates[absolute]
            record = optional[absolute]
            entry.unlink()
            print(
                f"Pruned optional Darling runtime symlink: {absolute} -> "
                f"{verified_targets[absolute]} ({record['reason']})"
            )

    return {
        "runtime_bindings": [bindings[path] for path in sorted(bindings)],
        "pruned_optional_links": [optional[path] for path in sorted(optional)],
    }


def normalize_darling_runtime(root: Path) -> dict[str, object]:
    root = root.resolve()
    darling_resolved = validate_host_executable(root, CANONICAL_DARLING, "Darling launcher")
    candidates, diagnostics = server_candidates(root)
    if not candidates:
        nearby: list[str] = []
        for search_root_name in ("usr", "opt"):
            search_root = root / search_root_name
            if not search_root.is_dir():
                continue
            for entry in sorted(search_root.rglob("*darling*server*"))[:25]:
                nearby.append(candidate_absolute(root, entry))
        detail = "; ".join(diagnostics or nearby) if (diagnostics or nearby) else "none found"
        fail(f"no x86-64 host darlingserver executable was installed; candidates: {detail}")

    canonical = root_path(root, CANONICAL_SERVER)
    source_entry = candidates[0]
    source = resolve_runtime_entry(root, source_entry)

    # When several package paths provide the same server, selecting the first
    # preferred path is deterministic. Different binaries are rejected because
    # silently choosing one would make the release non-reproducible.
    source_digest = sha256(source)
    conflicting = []
    for candidate in candidates[1:]:
        resolved = resolve_runtime_entry(root, candidate)
        if sha256(resolved) != source_digest:
            conflicting.append(candidate_absolute(root, candidate))
    if conflicting:
        fail(
            "multiple different x86-64 darlingserver binaries were installed: "
            + candidate_absolute(root, source_entry) + ", " + ", ".join(conflicting)
        )

    canonical.parent.mkdir(parents=True, exist_ok=True)
    if canonical.exists() or canonical.is_symlink():
        existing = resolve_runtime_entry(root, canonical)
        if not existing.is_file() or not elf_x86_64(existing):
            fail(f"canonical darlingserver path is not an x86-64 ELF: {CANONICAL_SERVER}")
        if sha256(existing) != source_digest:
            fail(
                f"canonical darlingserver conflicts with discovered package executable: "
                f"{CANONICAL_SERVER} versus {candidate_absolute(root, source_entry)}"
            )
        # Do not leave a package symlink at the canonical DefenderOS path. The
        # runtime root is later copied across WSL/NTFS boundaries where Linux
        # symlink semantics are not guaranteed.
        if canonical.is_symlink():
            canonical.unlink()
            shutil.copy2(source, canonical, follow_symlinks=False)
        canonical.chmod(canonical.stat().st_mode | 0o111)
    else:
        shutil.copy2(source, canonical, follow_symlinks=False)
        canonical.chmod(canonical.stat().st_mode | 0o111)

    validate_host_executable(root, CANONICAL_SERVER, "Canonical Darling server")
    symlink_audit = audit_darling_symlinks(root)
    elf_architectures = audit_darling_elf_architectures(root)
    return {
        "darling_path": CANONICAL_DARLING.as_posix(),
        "darling_sha256": sha256(darling_resolved),
        "darlingserver_source_path": candidate_absolute(root, source_entry),
        "darlingserver_canonical_path": CANONICAL_SERVER.as_posix(),
        "darlingserver_sha256": source_digest,
        "symlink_audit": "passed",
        "elf_architecture_audit": "passed",
        "elf_architecture_inventory": elf_architectures,
        "darling_runtime_bindings": symlink_audit["runtime_bindings"],
        "pruned_optional_symlinks": symlink_audit["pruned_optional_links"],
    }



def write_normalization_record(destination: Path, metadata: dict[str, object]) -> Path:
    record = destination / "usr/share/defender/darling-runtime-normalization.json"
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps({
        "schema": "defenderos-darling-runtime-normalization-v2",
        **metadata,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    record.chmod(0o644)
    return record


def update_existing_source_record(destination: Path, metadata: dict[str, object]) -> None:
    source_record = destination / "usr/share/defender/darling-runtime-source.json"
    if not source_record.is_file():
        return
    try:
        record = json.loads(source_record.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"existing Darling source record is invalid: {exc}")
    if not isinstance(record, dict):
        fail("existing Darling source record is not a JSON object")
    record["schema"] = "defenderos-darling-runtime-source-v2"
    record.update(metadata)
    source_record.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    source_record.chmod(0o644)

def extract_release(args: argparse.Namespace, destination: Path) -> tuple[list[dict[str, object]], str]:
    archive = args.archive.resolve()
    expected = args.sha256.lower()
    if not archive.is_file():
        fail(f"archive does not exist: {archive}")
    if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
        fail("expected SHA-256 is invalid")
    actual = sha256(archive)
    if actual != expected:
        fail(f"archive SHA-256 mismatch: expected {expected}, received {actual}")

    records: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="defender-darling-") as temporary_name:
        temporary = Path(temporary_name)
        safe_extract(archive, temporary)
        packages = sorted(temporary.rglob("*.deb"))
        if not packages:
            fail("release archive contains no Debian packages")
        seen_packages: set[str] = set()
        for package in packages:
            architecture = control_field(package, "Architecture")
            if architecture not in {"amd64", "all"}:
                continue
            name = control_field(package, "Package")
            version = control_field(package, "Version")
            key = f"{name}:{architecture}"
            if key in seen_packages:
                fail(f"duplicate package identity in release archive: {key}")
            seen_packages.add(key)
            package_root = temporary / "payloads" / f"{len(records):04d}-{name}"
            package_root.mkdir(parents=True, exist_ok=False)
            completed = subprocess.run(
                ["dpkg-deb", "-x", str(package), str(package_root)], check=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace",
            )
            if completed.returncode != 0:
                fail(f"failed to extract {package.name}: {completed.stderr.strip()}")
            server_paths = [
                "/" + path.relative_to(package_root).as_posix()
                for path in sorted(package_root.rglob("darlingserver"))
                if path.is_file() or path.is_symlink()
            ]
            merge_payload(package_root, destination)
            records.append({
                "package": name,
                "version": version,
                "architecture": architecture,
                "darlingserver_paths": server_paths,
            })
    return records, actual


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--release")
    parser.add_argument("--asset")
    parser.add_argument("--destination", type=Path, default=Path("/"))
    parser.add_argument(
        "--normalize-existing", action="store_true",
        help="normalize an already materialized Darling runtime root",
    )
    args = parser.parse_args()

    destination = args.destination.resolve()
    if not destination.is_dir():
        fail(f"destination is not a directory: {destination}")

    if args.normalize_existing:
        if any(value is not None for value in (args.archive, args.sha256, args.release, args.asset)):
            fail("--normalize-existing cannot be combined with release archive arguments")
        metadata = normalize_darling_runtime(destination)
        write_normalization_record(destination, metadata)
        update_existing_source_record(destination, metadata)
        print(json.dumps(metadata, sort_keys=True))
        return 0

    if None in (args.archive, args.sha256, args.release, args.asset):
        fail("--archive, --sha256, --release, and --asset are required")

    records, actual = extract_release(args, destination)
    metadata = normalize_darling_runtime(destination)
    write_normalization_record(destination, metadata)

    provenance = destination / "usr/share/defender/darling-runtime-source.json"
    provenance.parent.mkdir(parents=True, exist_ok=True)
    provenance.write_text(json.dumps({
        "schema": "defenderos-darling-runtime-source-v2",
        "source": "darlinghq/darling GitHub release",
        "release": args.release,
        "asset": args.asset,
        "archive_sha256": actual,
        "packages": records,
        **metadata,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    provenance.chmod(0o644)
    print(
        f"Darling runtime extracted from {len(records)} amd64/all packages; "
        f"darlingserver source {metadata['darlingserver_source_path']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
