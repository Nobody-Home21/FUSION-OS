#!/usr/bin/env python3
"""Regression tests for manifest-driven universal runtime export."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "build/Transfer-UniversalRuntimeImage.py"
spec = importlib.util.spec_from_file_location("defender_runtime_transfer", MODULE_PATH)
if spec is None or spec.loader is None:
    raise SystemExit("could not load Transfer-UniversalRuntimeImage.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create_image(root: Path, *, collision: bool = False) -> Path:
    files = {
        "SYSTEM/RUNTIME/LINUX/product/media/audio/notifications/Arcturus.ogg": b"OggS\x00defender-arcturus-audio\n",
        "SYSTEM/SVC/WINRT.DEXE": b"\x7fELFdefender-runtime-launcher\n",
        "CONFIG/runtime.conf": b"runtime=enabled\n",
    }
    if collision:
        files["SYSTEM/RUNTIME/LINUX/product/media/audio/notifications/arcturus.OGG"] = b"collision\n"
    for relative, content in files.items():
        path = root.joinpath(*Path(relative).parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o755 if relative.endswith(".DEXE") else 0o644)
    directories = sorted({
        parent.as_posix()
        for relative in files
        for parent in Path(relative).parents
        if parent.as_posix() != "."
    })
    records = []
    for relative in sorted(files):
        path = root.joinpath(*Path(relative).parts)
        records.append({
            "path": Path(relative).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": digest(path),
            "executable": bool(path.stat().st_mode & 0o100),
        })
    manifest = {
        "schema": 4,
        "architecture": "x86_64",
        "composition_model": "deterministic-multi-root-elf-graph-v1",
        "components": ["windows", "audio"],
        "component_sources": {"windows": "linux-rootfs", "audio": "linux-rootfs"},
        "file_count": len(records),
        "directory_count": len(directories),
        "directories": directories,
        "files": records,
    }
    manifest_path = root / "SYSTEM/RUNTIME/runtime-manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (manifest_path.parent / "runtime-manifest.sha256").write_text(
        digest(manifest_path) + "  runtime-manifest.json\n", encoding="ascii"
    )
    return root


def expect_failure(action, marker: str) -> None:
    try:
        action()
    except module.IntegrityError as exc:
        if marker not in str(exc):
            raise AssertionError(f"failure did not contain {marker!r}: {exc}") from exc
    else:
        raise AssertionError(f"expected failure containing {marker!r}")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="defender-runtime-transfer-") as temporary_name:
        temporary = Path(temporary_name)
        source = create_image(temporary / "source")
        destination = temporary / "destination"
        stale = destination / "SYSTEM/RUNTIME/LINUX/product/media/audio/notifications/Arcturus.ogg"
        stale.parent.mkdir(parents=True, exist_ok=True)
        stale.write_bytes(b"truncated")

        report = module.transfer_runtime_image(source, destination, retries=3)
        assert report["transfer_model"] == "manifest-driven-transactional-cross-filesystem-v1"
        assert report["destination_reverified_after_commit"] is True
        assert report["source_reverified_before_commit"] is True
        assert stale.read_bytes() == b"OggS\x00defender-arcturus-audio\n"
        module.verify_runtime_image(destination)
        print("stale-destination-length-repaired", file=sys.stderr)

        modified = source / "SYSTEM/RUNTIME/LINUX/product/media/audio/notifications/Arcturus.ogg"
        modified.write_bytes(b"changed-after-manifest")
        expect_failure(lambda: module.verify_runtime_image(source), "Arcturus.ogg")
        print("source-manifest-drift-detected", file=sys.stderr)

        collision_root = create_image(temporary / "collision", collision=True)
        expect_failure(lambda: module.verify_runtime_image(collision_root), "case-insensitive duplicate")
        print("windows-casefold-collision-rejected", file=sys.stderr)

        # The transfer is transactional: an invalid source must not replace the
        # previously verified destination tree.
        previous_hash = digest(stale)
        expect_failure(lambda: module.transfer_runtime_image(source, destination, retries=2), "integrity verification")
        assert digest(stale) == previous_hash
        print("failed-transfer-preserves-committed-destination", file=sys.stderr)

        shutil.rmtree(destination)
        report_path = temporary / "reports/transfer.json"
        valid_source = create_image(temporary / "valid-source")
        report = module.transfer_runtime_image(valid_source, destination, retries=3)
        module.write_report(report_path, report)
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
        assert parsed["manifest_sha256"] == report["manifest_sha256"]
        print("transactional-export-report-written", file=sys.stderr)

    print(json.dumps({
        "schema": "defenderos-universal-runtime-transfer-regression-v1",
        "checks": {
            "stale_destination_length_repaired": True,
            "source_manifest_drift_detected": True,
            "windows_casefold_collision_rejected": True,
            "failed_transfer_preserves_committed_destination": True,
            "transactional_export_report_written": True,
        },
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
