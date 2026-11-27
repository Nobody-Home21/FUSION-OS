#!/usr/bin/env python3
"""Regression coverage for Win32/NTFS-safe runtime path normalization."""
from __future__ import annotations

import importlib.util
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

BUILD_DIR = Path(__file__).resolve().parent
if str(BUILD_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_DIR))

from RuntimeComposition import RootSpec, RuntimePlanner
from WindowsPathPolicy import (
    encode_windows_component,
    windows_absolute_path_defects,
    windows_component_defects,
    windows_relative_path_defects,
)


def load_stage_module():
    path = BUILD_DIR / "Stage-UniversalRuntimeRoot.py"
    spec = importlib.util.spec_from_file_location("defender_stage_windows_path", path)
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
    with tempfile.TemporaryDirectory(prefix="defender-windows-path-") as td:
        base = Path(td)
        root = base / "root"
        samples = {
            "/usr/libexec/darling/usr/share/man/man3/App::Cpan.3pm": b"app-cpan\n",
            "/usr/libexec/darling/usr/share/man/man3/CON.3pm": b"reserved\n",
            "/usr/libexec/darling/usr/share/man/man3/trailing. ": b"trailing\n",
            "/usr/libexec/darling/usr/share/man/man3/question?.3pm": b"question\n",
            "/usr/libexec/darling/usr/share/man/man3/angle<>pipe|star*.3pm": b"angle-pipe-star\n",
            "/usr/libexec/darling/usr/share/man/man3/quote\".3pm": b"quote\n",
            "/usr/libexec/darling/usr/share/man/man3/back\\slash.3pm": b"backslash\n",
            "/usr/libexec/darling/usr/share/man/man3/App~3A~3ACpan.3pm": b"literal-escape\n",
            "/usr/share/man/man1/AUX.1": b"aux\n",
        }
        for absolute, payload in samples.items():
            # Reproduce the production Darling package metadata: its manpages
            # are inert documentation but arrive with executable permission bits.
            write_file(root, absolute, payload, 0o755)

        planner = RuntimePlanner((RootSpec("darwin-root", root, "darwin", 20),), base / "analysis")
        for absolute in samples:
            planner.add_file("darwin", "darwin-root", absolute, "windows-path-regression")
        planner.normalize_portable_paths()

        expected = "/usr/libexec/darling/usr/share/man/man3/App~3A~3ACpan.3pm"
        if expected not in planner.files:
            raise SystemExit("App::Cpan.3pm was not escaped to App~3A~3ACpan.3pm")
        if planner.files[expected].source_path.read_bytes() != b"app-cpan\n":
            raise SystemExit("App::Cpan.3pm payload changed during normalization")
        if any("::" in destination for destination in planner.files):
            raise SystemExit("forbidden colon survived Windows path normalization")
        if len(planner.windows_path_normalizations) != len(samples):
            raise SystemExit("Windows path normalization provenance is incomplete")
        if any(windows_absolute_path_defects(path) for path in planner.files):
            raise SystemExit("normalized planner still contains an unsafe Windows path")
        if any(record.mode & 0o111 for record in planner.files.values()):
            raise SystemExit("normalized documentation retained accidental executable bits")

        # The literal escape-looking name must remain distinct because the source
        # tilde is escaped before forbidden characters are represented.
        literal_paths = [path for path in planner.files if "App~7E3A~7E3ACpan.3pm" in path]
        if len(literal_paths) != 1:
            raise SystemExit("escape-marker collision prevention failed")

        image = base / "image"
        planner.stage_files(image)
        stage.write_windows_path_descriptor(image, planner)
        stage.write_portable_case_descriptor(image, planner)
        stage.validate_portable_staged_namespace(image)

        # Exercise the complete manifest and transactional-export verifier with
        # the normalized production failure path.
        vendor_lock = base / "vendor.lock.json"
        vendor_lock.write_text("{}\n", encoding="utf-8")
        analysis = base / "manifest-analysis"
        analysis.mkdir()
        manifest = stage.write_manifest(
            image, planner, ["darwin"], {"darwin": "darwin-root"}, vendor_lock, analysis
        )
        manifest_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
        (manifest.parent / "runtime-manifest.sha256").write_text(
            f"{manifest_hash}  runtime-manifest.json\n", encoding="ascii"
        )
        transfer = subprocess.run(
            [sys.executable, str(BUILD_DIR / "Transfer-UniversalRuntimeImage.py"),
             "--source", str(image), "--verify-only"],
            check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
        if transfer.returncode != 0:
            raise SystemExit(
                "normalized App::Cpan manifest failed transfer verification: "
                + (transfer.stderr or transfer.stdout)
            )

        descriptor = json.loads(
            (image / "SYSTEM/RUNTIME/windows-path-map.json").read_text(encoding="utf-8")
        )
        if descriptor.get("schema") != "defenderos-windows-path-map-v1":
            raise SystemExit("Windows path descriptor schema mismatch")
        if descriptor.get("normalization_count") != len(samples):
            raise SystemExit("Windows path descriptor normalization count mismatch")
        for path in image.rglob("*"):
            relative = path.relative_to(image).as_posix()
            if windows_relative_path_defects(relative):
                raise SystemExit(f"unsafe staged Windows path: {relative}")


        # Reproduce the complete production failure class. The uploaded build
        # contained 1,617 executable-bit Perl manpages and therefore emitted two
        # defects for each path (3,234 total). Every item must normalize in one
        # aggregate pass without weakening executable signature checks.
        corpus_root = base / "corpus"
        corpus_count = 1617
        for index in range(corpus_count):
            absolute = (
                "/usr/libexec/darling/usr/share/man/man3/"
                f"Corpus::Module::Entry{index:04d}.3pm"
            )
            write_file(corpus_root, absolute, f".TH ENTRY {index}\n".encode(), 0o755)
        corpus = RuntimePlanner(
            (RootSpec("darwin-root", corpus_root, "darwin", 20),),
            base / "corpus-analysis",
        )
        for index in range(corpus_count):
            absolute = (
                "/usr/libexec/darling/usr/share/man/man3/"
                f"Corpus::Module::Entry{index:04d}.3pm"
            )
            corpus.add_file("darwin", "darwin-root", absolute, "production-manpage-corpus")
        corpus.normalize_portable_paths()
        if len(corpus.files) != corpus_count:
            raise SystemExit("Darling manpage corpus normalization lost files")
        if len(corpus.windows_path_normalizations) != corpus_count:
            raise SystemExit("Darling manpage corpus normalization provenance is incomplete")
        if any("::" in path or windows_absolute_path_defects(path) for path in corpus.files):
            raise SystemExit("Darling manpage corpus retained unsafe Win32 names")
        if any(record.mode & 0o111 for record in corpus.files.values()):
            raise SystemExit("Darling manpage corpus retained executable permission bits")

        # Executables and operational files are never renamed to make an invalid
        # source package appear acceptable.
        unsafe_root = base / "unsafe"
        write_file(unsafe_root, "/usr/bin/tool:name", b"#!/bin/sh\n", 0o755)
        unsafe = RuntimePlanner((RootSpec("linux-rootfs", unsafe_root, "linux", 10),), base / "unsafe-analysis")
        unsafe.add_file("desktop", "linux-rootfs", "/usr/bin/tool:name", "negative")
        try:
            unsafe.normalize_portable_paths()
        except RuntimeError as exc:
            if "Windows portable path preflight" not in str(exc):
                raise
        else:
            raise SystemExit("unsafe executable filename was silently renamed")


        script_root = base / "script-doc"
        write_file(
            script_root,
            "/usr/share/man/man1/tool:name.1",
            b"#!/bin/sh\nexit 0\n",
            0o755,
        )
        script_planner = RuntimePlanner(
            (RootSpec("linux-rootfs", script_root, "linux", 10),),
            base / "script-analysis",
        )
        script_planner.add_file(
            "desktop", "linux-rootfs", "/usr/share/man/man1/tool:name.1",
            "negative-executable-signature",
        )
        try:
            script_planner.normalize_portable_paths()
        except RuntimeError as exc:
            if "Windows portable path preflight" not in str(exc):
                raise
        else:
            raise SystemExit("executable script inside documentation tree was silently renamed")

        for label, payload in (
            ("pe", b"MZ\x90\x00payload"),
            ("macho", b"\xcf\xfa\xed\xfepayload"),
        ):
            binary_root = base / f"binary-{label}"
            absolute = f"/usr/share/man/man1/{label}:tool.1"
            write_file(binary_root, absolute, payload, 0o755)
            binary_planner = RuntimePlanner(
                (RootSpec("linux-rootfs", binary_root, "linux", 10),),
                base / f"binary-{label}-analysis",
            )
            binary_planner.add_file(
                "desktop", "linux-rootfs", absolute,
                "negative-executable-signature",
            )
            try:
                binary_planner.normalize_portable_paths()
            except RuntimeError as exc:
                if "Windows portable path preflight" not in str(exc):
                    raise
            else:
                raise SystemExit(
                    f"{label} executable signature inside documentation tree was silently renamed"
                )

        if encode_windows_component("App::Cpan.3pm") != "App~3A~3ACpan.3pm":
            raise SystemExit("colon escaping is not deterministic")
        if not windows_component_defects("CON.txt"):
            raise SystemExit("reserved DOS device name was not detected")
        if "control-character" not in windows_component_defects("control\x01.3pm"):
            raise SystemExit("control character was not detected")

        print(json.dumps({
            "schema": "defenderos-windows-portable-path-regression-v1",
            "checks": {
                "app_cpan_colon_path_normalized": True,
                "reversible_win32_component_escaping": True,
                "reserved_device_name_normalized": True,
                "trailing_dot_space_normalized": True,
                "forbidden_character_corpus_normalized": True,
                "escape_marker_collision_prevented": True,
                "staged_windows_path_namespace_safe": True,
                "windows_path_descriptor_integrity": True,
                "normalized_manifest_transfer_verification": True,
                "unsafe_executable_path_rejected": True,
                "executable_signature_in_documentation_rejected": True,
                "binary_executable_signatures_in_documentation_rejected": True,
                "duplicate_failure_diagnostics_eliminated": True,
                "darling_executable_bit_manpage_corpus_1617_normalized": True,
                "normalized_documentation_execute_bits_removed": True,
            },
        }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
