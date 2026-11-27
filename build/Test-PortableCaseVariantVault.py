#!/usr/bin/env python3
"""Regression coverage for lossless portable case-collision preservation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
from pathlib import Path, PurePosixPath

BUILD_DIR = Path(__file__).resolve().parent
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))

from RuntimeComposition import RootSpec, RuntimePlanner


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_stage_module():
    path = BUILD_DIR / "Stage-UniversalRuntimeRoot.py"
    spec = importlib.util.spec_from_file_location("defender_stage_runtime", path)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load Stage-UniversalRuntimeRoot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_path(root: Path, absolute: str) -> Path:
    return root.joinpath(*PurePosixPath(absolute).parts[1:])


def main() -> int:
    stage = load_stage_module()
    pairs = (
        ("/system/product/media/audio/notifications/Arcturus.ogg",
         "/system/product/media/audio/notifications/arcturus.ogg"),
        ("/system/product/media/audio/notifications/Vega.ogg",
         "/system/product/media/audio/notifications/vega.ogg"),
        ("/system/product/media/audio/ringtones/Andromeda.ogg",
         "/system/product/media/audio/ringtones/ANDROMEDA.ogg"),
        ("/system/product/media/audio/ringtones/CanisMajor.ogg",
         "/system/product/media/audio/ringtones/CANISMAJOR.ogg"),
        ("/system/product/media/audio/ringtones/Hydra.ogg",
         "/system/product/media/audio/ringtones/hydra.ogg"),
        ("/system/product/media/audio/ringtones/Perseus.ogg",
         "/system/product/media/audio/ringtones/PERSEUS.ogg"),
        ("/system/product/media/audio/ringtones/UrsaMinor.ogg",
         "/system/product/media/audio/ringtones/URSAMINOR.ogg"),
    )
    with tempfile.TemporaryDirectory(prefix="defender-portable-case-vault-") as td:
        base = Path(td)
        android = base / "android"
        analysis = base / "analysis"
        image = base / "image"
        planner = RuntimePlanner((
            RootSpec("linux-rootfs", Path("/"), "linux", 10),
            RootSpec("android-root", android, "android", 40),
        ), analysis)

        expected_alternates: dict[str, bytes] = {}
        for index, (selected, alternate) in enumerate(pairs):
            selected_payload = b"OggS" + b"selected-" + str(index).encode("ascii") + b"\n"
            alternate_payload = b"OggS" + b"alternate-" + str(index).encode("ascii") + b"\n"
            for absolute, payload in ((selected, selected_payload), (alternate, alternate_payload)):
                path = source_path(android, absolute)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
                planner.add_file("android", "android-root", absolute, "portable-case-vault-regression")
            expected_alternates[alternate] = alternate_payload

        planner.normalize_portable_paths()
        if len(planner.portable_case_variants) != len(pairs):
            raise SystemExit("portable case vault did not preserve every alternate payload")
        for selected, alternate in pairs:
            if selected not in planner.files:
                raise SystemExit(f"selected spelling missing after normalization: {selected}")
            if alternate in planner.files:
                raise SystemExit(f"alternate spelling remained in primary namespace: {alternate}")

        planner.stage_files(image)
        descriptor_path = stage.write_portable_case_descriptor(image, planner)
        descriptor = json.loads(descriptor_path.read_text(encoding="utf-8"))
        if descriptor.get("schema") != "defenderos-portable-case-map-v1":
            raise SystemExit("portable case descriptor schema mismatch")
        if descriptor.get("variant_count") != len(pairs):
            raise SystemExit("portable case descriptor count mismatch")

        seen: dict[str, str] = {}
        for path in sorted(image.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(image).as_posix()
            key = relative.casefold()
            if key in seen:
                raise SystemExit(f"staged portable namespace collision: {seen[key]}, {relative}")
            seen[key] = relative

        by_requested = {item["requested_path"]: item for item in descriptor["variants"]}
        for alternate, payload in expected_alternates.items():
            item = by_requested.get(alternate)
            if item is None:
                raise SystemExit(f"missing portable case descriptor entry: {alternate}")
            preserved = image / "SYSTEM/RUNTIME/LINUX" / item["preserved_path"].lstrip("/")
            if not preserved.is_file():
                raise SystemExit(f"preserved portable case payload is missing: {preserved}")
            if preserved.read_bytes() != payload:
                raise SystemExit(f"preserved portable case payload changed: {alternate}")
            if item["bytes"] != len(payload) or item["sha256"] != sha256(preserved):
                raise SystemExit(f"portable case descriptor integrity mismatch: {alternate}")

        unsafe_root = base / "unsafe"
        for absolute, payload in (("/etc/Defender.conf", b"A"), ("/etc/defender.conf", b"B")):
            path = source_path(unsafe_root, absolute)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        unsafe = RuntimePlanner((RootSpec("linux-rootfs", unsafe_root, "linux", 10),), base / "unsafe-analysis")
        unsafe.add_file("enterprise", "linux-rootfs", "/etc/Defender.conf", "negative")
        unsafe.add_file("enterprise", "linux-rootfs", "/etc/defender.conf", "negative")
        try:
            unsafe.normalize_portable_paths()
        except RuntimeError as exc:
            if "portable runtime namespace preflight" not in str(exc):
                raise
        else:
            raise SystemExit("unsafe configuration case collision was accepted")

        print(json.dumps({
            "schema": "defenderos-portable-case-vault-regression-v1",
            "checks": {
                "exact_seven_collision_corpus": True,
                "deterministic_visible_spelling": True,
                "all_alternate_payloads_preserved": True,
                "descriptor_integrity": True,
                "staged_namespace_casefold_unique": True,
                "unsafe_configuration_collision_rejected": True,
            },
            "variant_count": len(pairs),
        }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
