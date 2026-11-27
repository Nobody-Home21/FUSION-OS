#!/usr/bin/env python3
"""Materialize Android APEX payloads for immutable DefenderOS staging.

Android normally loop-mounts APEX payload images during boot. DefenderOS stages a
manifest-complete filesystem without runtime loop mounts, so this build helper
extracts each signed APEX payload into its canonical /apex mount directory.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"Android APEX extraction: {message}")


def safe_zip_member(name: str) -> None:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts:
        fail(f"unsafe APEX ZIP member: {name!r}")


def read_apex(apex_path: Path, temporary: Path) -> tuple[Path, str, str | None]:
    current = apex_path
    for depth in range(2):
        try:
            with zipfile.ZipFile(current) as archive:
                for member in archive.infolist():
                    safe_zip_member(member.filename)
                names = set(archive.namelist())
                if "original_apex" in names:
                    if depth != 0:
                        fail(f"nested compressed APEX is invalid: {apex_path}")
                    expanded = temporary / (apex_path.name + ".original.apex")
                    with archive.open("original_apex") as source, expanded.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    current = expanded
                    continue

                name = apex_path.name
                version: str | None = None
                if "apex_manifest.json" in names:
                    try:
                        manifest = json.loads(archive.read("apex_manifest.json").decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        fail(f"invalid apex_manifest.json in {apex_path}: {exc}")
                    name = str(manifest.get("name", name))
                    raw_version = manifest.get("version")
                    if raw_version is not None:
                        version = str(raw_version)
                else:
                    for suffix in (".capex", ".apex"):
                        if name.endswith(suffix):
                            name = name[: -len(suffix)]
                            break
                if not SAFE_NAME.fullmatch(name):
                    fail(f"unsafe APEX package name {name!r} in {apex_path}")
                if version is not None and not version.isdigit():
                    fail(f"unsafe APEX version {version!r} in {apex_path}")
                if "apex_payload.img" not in names:
                    fail(f"APEX payload image is missing: {apex_path}")
                payload = temporary / (name + ".payload.img")
                with archive.open("apex_payload.img") as source, payload.open("wb") as target:
                    shutil.copyfileobj(source, target)
                return payload, name, version
        except zipfile.BadZipFile as exc:
            fail(f"invalid APEX archive {current}: {exc}")
    fail(f"could not resolve compressed APEX: {apex_path}")




def rooted_symlink_target(root: Path, link: Path) -> Path:
    raw = os.readlink(link)
    if raw.startswith("/"):
        candidate = root.joinpath(*PurePosixPath(raw).parts[1:])
    else:
        candidate = link.parent / raw
    normalized = Path(os.path.normpath(str(candidate)))
    try:
        normalized.relative_to(root)
    except ValueError:
        fail(f"APEX symlink escapes Android root: {link} -> {raw}")
    return normalized


def normalize_rooted_symlink(root: Path, link: Path) -> Path:
    target = rooted_symlink_target(root, link)
    relative = os.path.relpath(target, start=link.parent)
    link.unlink()
    link.symlink_to(relative)
    return target


def populated_directory(root: Path, path: Path) -> bool:
    if path.is_symlink():
        target = rooted_symlink_target(root, path)
        if not target.is_dir():
            path.unlink()
            return False
        normalize_rooted_symlink(root, path)
        return any(target.iterdir())
    if path.exists():
        if not path.is_dir():
            fail(f"APEX mount path is not a directory: {path}")
        return any(path.iterdir())
    return False


def extract_ext4(payload: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        ["debugfs", "-R", f"rdump / {destination}", str(payload)],
        check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    if completed.returncode != 0:
        fail(
            f"debugfs could not extract {payload.name}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    if not any(destination.iterdir()):
        fail(f"extracted APEX payload is empty: {payload}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    if not (root / "system").is_dir():
        fail(f"Android root has no system directory: {root}")

    search_roots = [
        root / "system/apex",
        root / "system_ext/apex",
        root / "product/apex",
        root / "vendor/apex",
    ]
    packages: list[Path] = []
    for directory in search_roots:
        if directory.is_dir():
            packages.extend(sorted(directory.glob("*.apex")))
            packages.extend(sorted(directory.glob("*.capex")))
    packages = sorted(set(packages))
    apex_root = root / "apex"
    if apex_root.is_symlink():
        fail(f"Android /apex root must not itself be a symbolic link: {apex_root}")
    apex_root.mkdir(parents=True, exist_ok=True)

    # Imported Android root filesystems may preserve absolute symlinks such as
    # /apex/com.android.art -> /apex/com.android.art@<version>. Convert them
    # to root-relative links so build-time verification cannot escape the root.
    for child in sorted(apex_root.iterdir(), key=lambda item: item.name):
        if child.is_symlink():
            target = rooted_symlink_target(root, child)
            if target.exists():
                normalize_rooted_symlink(root, child)
            else:
                child.unlink()

    if not packages and not any(apex_root.iterdir()):
        fail("no APEX packages or materialized /apex tree were found")

    extracted = 0
    if packages:
        with tempfile.TemporaryDirectory(prefix="defender-apex-") as temporary_name:
            temporary = Path(temporary_name)
            for package in packages:
                payload, name, version = read_apex(package, temporary)
                destination = apex_root / name
                if populated_directory(root, destination):
                    # Prefer an already materialized image tree and never overwrite it.
                    continue
                extract_ext4(payload, destination)
                extracted += 1
                if version:
                    versioned = apex_root / f"{name}@{version}"
                    if versioned.is_symlink() and not rooted_symlink_target(root, versioned).exists():
                        versioned.unlink()
                    if not versioned.exists():
                        shutil.copytree(destination, versioned, symlinks=True)

    required_modules = ("com.android.runtime", "com.android.art")
    missing = [name for name in required_modules if not populated_directory(root, apex_root / name)]
    if missing:
        fail("required APEX modules were not materialized: " + ", ".join(missing))
    print(f"Materialized {extracted} Android APEX payloads under {apex_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
