#!/usr/bin/env python3
"""Manifest-driven, transactional export for the DefenderOS universal runtime image.

The WSL build creates the runtime on ext4, while the Windows build consumes it
from a DrvFs/NTFS source tree.  A generic rsync quick-check is insufficient for
this security boundary: every file is copied from the immutable runtime
manifest, verified while streaming, verified again at the destination, and the
entire destination directory is committed transactionally.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
import unicodedata
import time
import uuid
from typing import Any

from WindowsPathPolicy import windows_relative_key, windows_relative_path_defects

SCHEMA = 4
ARCHITECTURE = "x86_64"
COMPOSITION_MODEL = "deterministic-multi-root-elf-graph-v1"
ALLOWED_TOP_LEVEL = {"SYSTEM", "CONFIG", "PROGRAMDATA", "SHARES", "SPOOL", "USERS", "TEMP"}
MANIFEST_RELATIVE = PurePosixPath("SYSTEM/RUNTIME/runtime-manifest.json")
SIDECAR_RELATIVE = PurePosixPath("SYSTEM/RUNTIME/runtime-manifest.sha256")
COPY_BUFFER_BYTES = 1024 * 1024


class IntegrityError(RuntimeError):
    pass


def portable_relative_key(value: PurePosixPath | str) -> str:
    return windows_relative_key(value)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(COPY_BUFFER_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return total, digest.hexdigest()


def safe_relative(value: Any, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise IntegrityError(f"unsafe {label} path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise IntegrityError(f"unsafe {label} path: {value!r}")
    if not path.parts or path.parts[0] not in ALLOWED_TOP_LEVEL:
        raise IntegrityError(f"{label} path is outside the allowed image roots: {value}")
    defects = windows_relative_path_defects(path.as_posix())
    if defects:
        raise IntegrityError(
            f"unsafe Windows {label} path: {value!r} ({', '.join(defects)})"
        )
    return path


def host_path(root: Path, relative: PurePosixPath) -> Path:
    return root.joinpath(*relative.parts)


def require_regular_file(path: Path, label: str) -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise IntegrityError(f"{label} is missing: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise IntegrityError(f"{label} must not be a symbolic link: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise IntegrityError(f"{label} is not a regular file: {path}")
    return info


def require_directory(path: Path, label: str) -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise IntegrityError(f"{label} is missing: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise IntegrityError(f"{label} must not be a symbolic link: {path}")
    if not stat.S_ISDIR(info.st_mode):
        raise IntegrityError(f"{label} is not a directory: {path}")
    return info


def load_manifest(root: Path) -> tuple[dict[str, Any], bytes, str, list[dict[str, Any]], list[PurePosixPath]]:
    root = root.resolve()
    if root == Path("/"):
        raise IntegrityError("refusing to use the host root as a universal runtime image")
    require_directory(root, "universal runtime root")
    manifest_path = host_path(root, MANIFEST_RELATIVE)
    sidecar_path = host_path(root, SIDECAR_RELATIVE)
    require_regular_file(manifest_path, "universal runtime manifest")
    require_regular_file(sidecar_path, "universal runtime manifest sidecar")

    manifest_bytes = manifest_path.read_bytes()
    manifest_hash = sha256_bytes(manifest_bytes)
    sidecar = sidecar_path.read_text(encoding="ascii").strip()
    expected_sidecar = f"{manifest_hash}  runtime-manifest.json"
    if sidecar != expected_sidecar:
        raise IntegrityError(
            "universal runtime manifest sidecar mismatch: "
            f"expected {expected_sidecar!r}, received {sidecar!r}"
        )
    try:
        manifest = json.loads(manifest_bytes)
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"universal runtime manifest JSON is invalid: {exc}") from exc
    if manifest.get("schema") != SCHEMA:
        raise IntegrityError(f"unsupported universal runtime manifest schema: {manifest.get('schema')!r}")
    if manifest.get("architecture") != ARCHITECTURE:
        raise IntegrityError(f"unsupported universal runtime architecture: {manifest.get('architecture')!r}")
    if manifest.get("composition_model") != COMPOSITION_MODEL:
        raise IntegrityError(f"unsupported universal runtime composition model: {manifest.get('composition_model')!r}")

    raw_files = manifest.get("files")
    raw_directories = manifest.get("directories")
    if not isinstance(raw_files, list) or not isinstance(raw_directories, list):
        raise IntegrityError("universal runtime manifest file/directory inventories are missing")

    records: list[dict[str, Any]] = []
    file_keys: set[str] = set()
    for raw in raw_files:
        if not isinstance(raw, dict):
            raise IntegrityError("universal runtime manifest contains a non-object file record")
        relative = safe_relative(raw.get("path"), "file")
        key = portable_relative_key(relative.as_posix())
        if key in file_keys:
            raise IntegrityError(f"case-insensitive duplicate universal runtime file path: {relative}")
        file_keys.add(key)
        expected_bytes = raw.get("bytes")
        expected_hash = raw.get("sha256")
        if not isinstance(expected_bytes, int) or expected_bytes < 0:
            raise IntegrityError(f"invalid byte length in universal runtime manifest: {relative}")
        if not isinstance(expected_hash, str) or len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
            raise IntegrityError(f"invalid SHA-256 in universal runtime manifest: {relative}")
        records.append({
            "relative": relative,
            "bytes": expected_bytes,
            "sha256": expected_hash,
            "executable": bool(raw.get("executable", False)),
        })

    directories: list[PurePosixPath] = []
    directory_keys: set[str] = set()
    for raw in raw_directories:
        relative = safe_relative(raw, "directory")
        key = portable_relative_key(relative.as_posix())
        if key in directory_keys:
            raise IntegrityError(f"case-insensitive duplicate universal runtime directory path: {relative}")
        if key in file_keys:
            raise IntegrityError(f"universal runtime path is both a file and directory: {relative}")
        directory_keys.add(key)
        directories.append(relative)

    if manifest.get("file_count") != len(records):
        raise IntegrityError(
            f"universal runtime manifest file_count mismatch: declared {manifest.get('file_count')!r}, actual {len(records)}"
        )
    return manifest, manifest_bytes, manifest_hash, records, directories


def inventory_actual_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for current, directory_names, file_names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in list(directory_names):
            path = current_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise IntegrityError(f"universal runtime image contains a symbolic-link directory: {path}")
            if not stat.S_ISDIR(info.st_mode):
                raise IntegrityError(f"universal runtime image contains a non-directory tree entry: {path}")
        for name in file_names:
            path = current_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise IntegrityError(f"universal runtime image contains a symbolic-link file: {path}")
            if not stat.S_ISREG(info.st_mode):
                raise IntegrityError(f"universal runtime image contains a non-regular file: {path}")
            relative = path.relative_to(root).as_posix()
            key = portable_relative_key(relative)
            if key in files:
                raise IntegrityError(f"case-insensitive duplicate file in universal runtime image: {relative}")
            files[key] = path
    return files


def verify_runtime_image(root: Path) -> dict[str, Any]:
    root = root.resolve()
    manifest, manifest_bytes, manifest_hash, records, directories = load_manifest(root)
    defects: list[str] = []
    expected_keys = {portable_relative_key(record["relative"].as_posix()) for record in records}
    expected_keys.add(portable_relative_key(MANIFEST_RELATIVE.as_posix()))
    expected_keys.add(portable_relative_key(SIDECAR_RELATIVE.as_posix()))

    for relative in directories:
        path = host_path(root, relative)
        try:
            require_directory(path, "manifested runtime directory")
        except IntegrityError as exc:
            defects.append(str(exc))

    for record in records:
        relative: PurePosixPath = record["relative"]
        path = host_path(root, relative)
        try:
            info = require_regular_file(path, "manifested runtime file")
        except IntegrityError as exc:
            defects.append(str(exc))
            continue
        actual_bytes, actual_hash = sha256_file(path)
        if info.st_size != record["bytes"] or actual_bytes != record["bytes"]:
            defects.append(
                f"runtime file length mismatch: {relative.as_posix()}: "
                f"expected {record['bytes']} bytes, actual {actual_bytes} bytes"
            )
        if actual_hash != record["sha256"]:
            defects.append(
                f"runtime file SHA-256 mismatch: {relative.as_posix()}: "
                f"expected {record['sha256']}, actual {actual_hash}"
            )

    try:
        actual = inventory_actual_files(root)
    except IntegrityError as exc:
        defects.append(str(exc))
        actual = {}
    for key, path in sorted(actual.items()):
        if key not in expected_keys:
            defects.append(f"unmanifested universal runtime file: {path.relative_to(root).as_posix()}")
    for key in sorted(expected_keys):
        if actual and key not in actual:
            defects.append(f"manifested universal runtime file is missing: {key}")

    if defects:
        shown = defects[:64]
        suffix = "" if len(defects) <= len(shown) else f"\n  ... {len(defects) - len(shown)} additional defect(s)"
        raise IntegrityError(
            f"universal runtime integrity verification found {len(defects)} defect(s):\n  - "
            + "\n  - ".join(shown)
            + suffix
        )
    return {
        "root": str(root),
        "manifest_sha256": manifest_hash,
        "manifest_bytes": len(manifest_bytes),
        "files": len(records),
        "directories": len(directories),
        "architecture": manifest["architecture"],
        "composition_model": manifest["composition_model"],
    }


def fsync_best_effort(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EBADF, errno.EROFS):
            raise


def copy_manifested_file(source: Path, destination: Path, expected_bytes: int,
                         expected_hash: str, retries: int) -> int:
    destination.parent.mkdir(parents=True, exist_ok=True)
    source_info = require_regular_file(source, "runtime export source file")
    attempts = 0
    last_error = ""
    while attempts < retries:
        attempts += 1
        temporary = destination.parent / f".{destination.name}.defender-transfer-{os.getpid()}-{uuid.uuid4().hex}"
        try:
            before = source.lstat()
            if before.st_size != expected_bytes:
                raise IntegrityError(
                    f"source changed before transfer: {source}: expected {expected_bytes} bytes, actual {before.st_size} bytes"
                )
            digest = hashlib.sha256()
            total = 0
            with source.open("rb") as input_stream, temporary.open("xb") as output_stream:
                while True:
                    chunk = input_stream.read(COPY_BUFFER_BYTES)
                    if not chunk:
                        break
                    output_stream.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
                output_stream.flush()
                fsync_best_effort(output_stream.fileno())
            after = source.lstat()
            source_identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            source_identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            if source_identity_before != source_identity_after:
                raise IntegrityError(f"source changed during transfer: {source}")
            streamed_hash = digest.hexdigest()
            if total != expected_bytes or streamed_hash != expected_hash:
                raise IntegrityError(
                    f"source no longer matches its runtime manifest: {source}: "
                    f"expected {expected_bytes}/{expected_hash}, actual {total}/{streamed_hash}"
                )
            try:
                os.chmod(temporary, stat.S_IMODE(source_info.st_mode))
            except OSError:
                pass
            os.replace(temporary, destination)
            actual_bytes, actual_hash = sha256_file(destination)
            if actual_bytes != expected_bytes or actual_hash != expected_hash:
                raise IntegrityError(
                    f"destination verification failed after transfer: {destination}: "
                    f"expected {expected_bytes}/{expected_hash}, actual {actual_bytes}/{actual_hash}"
                )
            return attempts
        except (OSError, IntegrityError) as exc:
            last_error = str(exc)
            temporary.unlink(missing_ok=True)
            destination.unlink(missing_ok=True)
            if attempts < retries:
                time.sleep(0.05 * attempts)
    raise IntegrityError(
        f"failed to transfer manifested runtime file after {retries} attempt(s): {source} -> {destination}: {last_error}"
    )


def replace_directory_transactionally(temporary: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    backup = destination.parent / f".{destination.name}.defender-backup-{uuid.uuid4().hex}"
    had_destination = destination.exists()
    try:
        if had_destination:
            os.replace(destination, backup)
        os.replace(temporary, destination)
    except Exception:
        if destination.exists() and destination != temporary:
            shutil.rmtree(destination, ignore_errors=True)
        if had_destination and backup.exists():
            os.replace(backup, destination)
        raise
    finally:
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)


def transfer_runtime_image(source: Path, destination: Path, retries: int) -> dict[str, Any]:
    source = source.resolve()
    destination = destination.absolute()
    if source == destination:
        raise IntegrityError("source and destination universal runtime image paths must be different")
    source_summary = verify_runtime_image(source)
    manifest, _, manifest_hash, records, directories = load_manifest(source)

    temporary = destination.parent / f".{destination.name}.defender-transfer-{uuid.uuid4().hex}"
    if temporary.exists():
        shutil.rmtree(temporary)
    temporary.mkdir(parents=True)
    retry_count = 0
    try:
        for relative in sorted(directories, key=lambda item: (len(item.parts), item.as_posix())):
            source_directory = host_path(source, relative)
            destination_directory = host_path(temporary, relative)
            destination_directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(destination_directory, stat.S_IMODE(source_directory.lstat().st_mode))
            except OSError:
                pass
        for record in records:
            attempts = copy_manifested_file(
                host_path(source, record["relative"]),
                host_path(temporary, record["relative"]),
                record["bytes"],
                record["sha256"],
                retries,
            )
            retry_count += attempts - 1
        for relative in (MANIFEST_RELATIVE, SIDECAR_RELATIVE):
            source_path = host_path(source, relative)
            size, digest = sha256_file(source_path)
            attempts = copy_manifested_file(
                source_path,
                host_path(temporary, relative),
                size,
                digest,
                retries,
            )
            retry_count += attempts - 1

        temporary_summary = verify_runtime_image(temporary)
        if temporary_summary["manifest_sha256"] != manifest_hash:
            raise IntegrityError("transactional runtime export changed the manifest identity")
        # Re-verify the source immediately before commit.  This detects a late
        # writer in the WSL build tree rather than exporting a mixed snapshot.
        final_source_summary = verify_runtime_image(source)
        if final_source_summary["manifest_sha256"] != manifest_hash:
            raise IntegrityError("source runtime manifest changed during export")
        replace_directory_transactionally(temporary, destination)
        destination_summary = verify_runtime_image(destination)
        if destination_summary["manifest_sha256"] != manifest_hash:
            raise IntegrityError("committed runtime export has the wrong manifest identity")
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise

    return {
        "schema": "defenderos-universal-runtime-transfer-v1",
        "transfer_model": "manifest-driven-transactional-cross-filesystem-v1",
        "source": source_summary,
        "destination": destination_summary,
        "manifest_sha256": manifest_hash,
        "files_transferred": len(records) + 2,
        "directories_materialized": len(directories),
        "copy_retries": retry_count,
        "case_insensitive_path_gate": True,
        "source_reverified_before_commit": True,
        "destination_reverified_after_commit": True,
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    fd, name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
            stream.flush()
            fsync_best_effort(stream.fileno())
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--retries", type=int, default=3)
    args = parser.parse_args()
    if args.retries < 1 or args.retries > 10:
        raise SystemExit("--retries must be between 1 and 10")
    try:
        if args.verify_only:
            if args.destination is not None:
                raise IntegrityError("--destination is not valid with --verify-only")
            report = {
                "schema": "defenderos-universal-runtime-verification-v1",
                "status": "passed",
                **verify_runtime_image(args.source),
            }
        else:
            if args.destination is None:
                raise IntegrityError("--destination is required unless --verify-only is used")
            report = transfer_runtime_image(args.source, args.destination, args.retries)
            report["status"] = "passed"
        if args.report:
            write_report(args.report, report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except IntegrityError as exc:
        print(str(exc), file=os.sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
