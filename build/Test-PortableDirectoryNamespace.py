#!/usr/bin/env python3
"""Regression coverage for portable case-insensitive directory normalization."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path, PurePosixPath

BUILD_DIR = Path(__file__).resolve().parent
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))

from RuntimeComposition import RootSpec, RuntimePlanner, portable_path_key


def load_stage_module():
    path = BUILD_DIR / "Stage-UniversalRuntimeRoot.py"
    spec = importlib.util.spec_from_file_location("defender_stage_runtime_directory", path)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load Stage-UniversalRuntimeRoot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_path(root: Path, absolute: str) -> Path:
    return root.joinpath(*PurePosixPath(absolute).parts[1:])


def write_file(root: Path, absolute: str, payload: bytes, mode: int = 0o644) -> None:
    path = source_path(root, absolute)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.chmod(mode)


def main() -> int:
    stage = load_stage_module()
    with tempfile.TemporaryDirectory(prefix="defender-portable-directory-") as td:
        base = Path(td)
        root = base / "root"
        planner = RuntimePlanner((RootSpec("linux-rootfs", root, "linux", 10),), base / "analysis")

        # Reproduces the production CMap/cmap directory collision while preserving
        # distinct font resources under one deterministic visible directory.
        write_file(root, "/usr/share/fonts/CMap/Adobe-Japan1", b"font-a\n")
        write_file(root, "/usr/share/fonts/cmap/Adobe-Korea1", b"font-b\n")
        # Reproduces a child file collision caused by merging the two directory
        # spellings. The alternate payload must move into the content vault.
        write_file(root, "/usr/share/fonts/CMap/Registry", b"registry-upper\n")
        write_file(root, "/usr/share/fonts/cmap/registry", b"registry-lower\n")

        for absolute in (
            "/usr/share/fonts/CMap/Adobe-Japan1",
            "/usr/share/fonts/cmap/Adobe-Korea1",
            "/usr/share/fonts/CMap/Registry",
            "/usr/share/fonts/cmap/registry",
        ):
            planner.add_file("desktop", "linux-rootfs", absolute, "portable-directory-regression")

        planner.normalize_portable_paths()
        if len(planner.portable_directory_normalizations) != 1:
            raise SystemExit("CMap/cmap directory collision was not normalized exactly once")
        record = planner.portable_directory_normalizations[0]
        if record["portable_key"] != "/usr/share/fonts/cmap":
            raise SystemExit("portable directory key mismatch")
        if record["selected_component"] != "CMap":
            raise SystemExit("human-readable CMap spelling was not selected")
        if "/usr/share/fonts/CMap/Adobe-Korea1" not in planner.files:
            raise SystemExit("cmap subtree was not merged into CMap")
        if any(path.startswith("/usr/share/fonts/cmap/") for path in planner.files):
            raise SystemExit("lowercase cmap directory survived normalization")
        if len(planner.portable_case_variants) != 1:
            raise SystemExit("differing child resource was not preserved in the case vault")

        image = base / "image"
        planner.stage_files(image)
        stage.write_portable_case_descriptor(image, planner)
        stage.validate_portable_staged_namespace(image)

        directory_keys: dict[str, str] = {}
        for path in sorted(image.rglob("*")):
            if not path.is_dir():
                continue
            relative = path.relative_to(image).as_posix()
            key = relative.casefold()
            previous = directory_keys.get(key)
            if previous is not None and previous != relative:
                raise SystemExit(f"staged directory collision: {previous}, {relative}")
            directory_keys[key] = relative

        descriptor = json.loads(
            (image / "SYSTEM/RUNTIME/portable-case-map.json").read_text(encoding="utf-8")
        )
        if descriptor.get("directory_normalization_count") != 1:
            raise SystemExit("portable directory descriptor count mismatch")
        if not descriptor.get("directory_normalizations"):
            raise SystemExit("portable directory descriptor is empty")

        # Executable/configuration trees are never merged merely because their
        # directory names differ only by case.
        unsafe_root = base / "unsafe"
        write_file(unsafe_root, "/opt/Tool/bin/run", b"#!/bin/sh\n", 0o755)
        write_file(unsafe_root, "/opt/tool/share/data", b"data\n")
        unsafe = RuntimePlanner((RootSpec("linux-rootfs", unsafe_root, "linux", 10),), base / "unsafe-analysis")
        unsafe.add_file("desktop", "linux-rootfs", "/opt/Tool/bin/run", "negative")
        unsafe.add_file("desktop", "linux-rootfs", "/opt/tool/share/data", "negative")
        try:
            unsafe.normalize_portable_paths()
        except RuntimeError as exc:
            if "portable runtime directory preflight" not in str(exc):
                raise
        else:
            raise SystemExit("unsafe executable directory collision was accepted")

        print(json.dumps({
            "schema": "defenderos-portable-directory-namespace-regression-v1",
            "checks": {
                "cmap_directory_case_merge": True,
                "directory_subtree_content_preserved": True,
                "differing_child_variant_vaulted": True,
                "staged_directory_namespace_casefold_unique": True,
                "portable_directory_descriptor_integrity": True,
                "unsafe_executable_directory_collision_rejected": True,
                "portable_directory_key_stable": portable_path_key("/usr/share/fonts/CMap") == "/usr/share/fonts/cmap",
            },
        }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
