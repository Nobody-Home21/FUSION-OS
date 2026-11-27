#!/usr/bin/env python3
"""Shared fail-closed policy for dangling Android runtime symlinks.

Android Generic System Images and container-oriented roots can retain links into
optional device partitions that are absent from the selected userspace image.
DefenderOS may omit only links that are proven to belong to those optional
partition families. All executable, framework, security, and unknown dangling
links remain fatal in the universal runtime stager.
"""
from __future__ import annotations

import argparse
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
from typing import Iterable

# Kernel-module trees belong to the source Android kernel, not the DefenderOS
# kernel. They are never loaded by the Android userspace personality.
KNOWN_OPTIONAL_KERNEL_MODULE_LINKS: frozenset[str] = frozenset({
    "/system/lib/modules",
    "/system/lib64/modules",
    "/system_dlkm/lib/modules",
    "/vendor/lib/modules",
    "/vendor/lib64/modules",
    "/vendor_dlkm/lib/modules",
    "/odm/lib/modules",
    "/odm/lib64/modules",
    "/odm_dlkm/lib/modules",
})

# These partitions contain device-specific or kernel-coupled payloads and can
# be absent from a generic x86-64 userspace image. Product and system_ext are
# deliberately excluded because they can contain required framework code.
OPTIONAL_PARTITION_SOURCE_PREFIXES: tuple[str, ...] = (
    "/odm",
    "/odm_dlkm",
    "/system_dlkm",
    "/vendor_dlkm",
    "/vendor/odm",
)

# Accept the common logical and system-as-root aliases for the same optional
# partition families. A dangling source link is omittable only when both its
# source and normalized target remain in this set.
OPTIONAL_PARTITION_TARGET_PREFIXES: tuple[str, ...] = (
    "/odm",
    "/odm_dlkm",
    "/system_dlkm",
    "/vendor_dlkm",
    "/vendor/odm",
    "/system/odm",
    "/system/odm_dlkm",
    "/system/system_dlkm",
    "/system/vendor_dlkm",
    "/system/vendor/odm",
)


def _clean_absolute(path: str) -> str:
    if "\x00" in path or "\n" in path or "\r" in path:
        raise ValueError(f"unsafe Android symlink path: {path!r}")
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        raise ValueError(f"Android symlink path is not absolute: {path!r}")
    if normalized == "//" or normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def normalize_link_target(source_path: str, target: str) -> str:
    """Return a lexical absolute target without following host symlinks."""
    source = _clean_absolute(source_path)
    if "\x00" in target or "\n" in target or "\r" in target:
        raise ValueError(f"unsafe Android symlink target for {source}: {target!r}")
    if target.startswith("/"):
        candidate = target
    else:
        candidate = posixpath.join(posixpath.dirname(source), target)
    return _clean_absolute(candidate)


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def classify_optional_dangling_link(source_path: str, target: str) -> str | None:
    """Return an omission reason only for an approved optional Android link."""
    source = _clean_absolute(source_path)
    normalized_target = normalize_link_target(source, target)

    if source in KNOWN_OPTIONAL_KERNEL_MODULE_LINKS:
        return "android-kernel-module-tree-not-present"

    source_optional = any(_under(source, prefix) for prefix in OPTIONAL_PARTITION_SOURCE_PREFIXES)
    target_optional = any(
        _under(normalized_target, prefix) for prefix in OPTIONAL_PARTITION_TARGET_PREFIXES
    )
    if source_optional and target_optional:
        return "android-optional-partition-payload-not-present"
    return None


def _root_target(root: Path, source_path: str, target: str) -> Path:
    normalized = normalize_link_target(source_path, target)
    return root / normalized.lstrip("/")


def find_and_prune(root: Path) -> list[dict[str, str]]:
    root = root.resolve()
    if not root.is_dir():
        raise SystemExit(f"Android runtime policy root is missing: {root}")

    pruned: list[dict[str, str]] = []
    # Sorting guarantees deterministic provenance and package hashes.
    for link in sorted((path for path in root.rglob("*") if path.is_symlink()), key=lambda p: p.as_posix()):
        source_path = "/" + link.relative_to(root).as_posix()
        target = os.readlink(link)
        target_path = _root_target(root, source_path, target)
        if target_path.exists() or target_path.is_symlink():
            continue
        reason = classify_optional_dangling_link(source_path, target)
        if reason is None:
            continue
        link.unlink()
        record = {"path": source_path, "target": target, "reason": reason}
        pruned.append(record)
        print(f"Pruned optional Android runtime symlink: {source_path} -> {target} ({reason})")
    return pruned


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prune = subparsers.add_parser("prune")
    prune.add_argument("--root", type=Path, required=True)
    prune.add_argument("--output", type=Path, required=True)
    classify = subparsers.add_parser("classify")
    classify.add_argument("--path", required=True)
    classify.add_argument("--target", required=True)
    args = parser.parse_args(argv)

    if args.command == "prune":
        _write_json(args.output, find_and_prune(args.root))
        return 0
    reason = classify_optional_dangling_link(args.path, args.target)
    if reason is None:
        return 1
    print(reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
