#!/usr/bin/env python3
"""Selectively stage licensed firmware for DefenderOS.

The source checkout is never executed. Each selection must name the source-relative
file, destination name, device class, license/provenance reference and optional
expected SHA-256. Symlinks and path escapes are rejected.
"""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, shutil, sys

MAX_BYTES = 4 * 1024 * 1024
ALLOWED_CLASSES = {"cpu-microcode", "gpu", "apu", "network", "storage", "wireless", "usb", "platform"}


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_source(root: pathlib.Path, relative: str) -> pathlib.Path:
    rel = pathlib.PurePosixPath(relative)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"unsafe source path: {relative}")
    candidate = root.joinpath(*rel.parts)
    if candidate.is_symlink():
        raise ValueError(f"symlink rejected: {relative}")
    resolved = candidate.resolve(strict=True)
    resolved.relative_to(root.resolve(strict=True))
    if not resolved.is_file():
        raise ValueError(f"not a regular file: {relative}")
    return resolved


def safe_name(name: str) -> str:
    if not name or len(name) > 90 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for c in name):
        raise ValueError(f"invalid destination name: {name}")
    return name


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", required=True, type=pathlib.Path)
    parser.add_argument("--selection", required=True, type=pathlib.Path)
    parser.add_argument("--destination", required=True, type=pathlib.Path)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--source-pin", required=True)
    args = parser.parse_args()

    selection = json.loads(args.selection.read_text(encoding="utf-8"))
    items = selection.get("files")
    if not isinstance(items, list) or not items:
        raise ValueError("selection must contain a non-empty files array")
    args.destination.mkdir(parents=True, exist_ok=True)
    catalog = {"schema": 1, "sourceId": args.source_id, "sourcePin": args.source_pin, "files": []}

    for item in items:
        if not isinstance(item, dict):
            raise ValueError("selection entries must be objects")
        source_rel = item.get("source")
        destination_name = safe_name(item.get("destination", ""))
        firmware_class = item.get("class")
        license_ref = item.get("license")
        provenance = item.get("provenance")
        devices = item.get("devices", [])
        if firmware_class not in ALLOWED_CLASSES:
            raise ValueError(f"unsupported class for {destination_name}")
        if not isinstance(license_ref, str) or not license_ref.strip() or license_ref.lower() in {"unknown", "none"}:
            raise ValueError(f"explicit redistributable license required for {destination_name}")
        if not isinstance(provenance, str) or not provenance.strip():
            raise ValueError(f"provenance required for {destination_name}")
        source = safe_source(args.source_root, source_rel)
        size = source.stat().st_size
        if size <= 0 or size > MAX_BYTES:
            raise ValueError(f"firmware size rejected for {destination_name}: {size}")
        digest = sha256(source)
        expected = item.get("sha256")
        if expected and expected.lower() != digest:
            raise ValueError(f"SHA-256 mismatch for {destination_name}")
        target = args.destination / destination_name
        if target.exists() and target.is_symlink():
            raise ValueError(f"destination symlink rejected: {target}")
        shutil.copyfile(source, target)
        target.with_name(target.name + ".SHA").write_text(digest + "\n", encoding="ascii")
        catalog["files"].append({
            "name": destination_name,
            "class": firmware_class,
            "bytes": size,
            "sha256": digest,
            "license": license_ref,
            "provenance": provenance,
            "devices": devices,
        })

    catalog_path = args.destination / "FIRMWARE-CATALOG.json"
    catalog_path.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"staged {len(catalog['files'])} firmware file(s) into {args.destination}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"firmware import failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
