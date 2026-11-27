#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path


def fail(message: str) -> None:
    raise RuntimeError(message)


def read_json_report(path: Path) -> object:
    if path.is_symlink() or not path.is_file():
        fail(f"runtime analysis report is not a regular file: {path}")
    data = path.read_bytes()
    if not data.strip():
        fail(f"runtime analysis report is empty: {path}")
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"runtime analysis report is invalid JSON: {path}: {exc}")


def collect_reports(source_directories: list[Path]) -> dict[str, Path]:
    reports: dict[str, Path] = {}
    for directory in source_directories:
        directory = directory.resolve()
        if not directory.is_dir():
            fail(f"runtime analysis source directory is missing: {directory}")
        candidates = sorted(directory.glob("*.json"), key=lambda item: item.name.casefold())
        if not candidates:
            fail(f"runtime analysis source directory contains no JSON reports: {directory}")
        for candidate in candidates:
            name = candidate.name
            previous = reports.get(name)
            if previous is not None:
                fail(f"duplicate runtime analysis report name: {name}: {previous} and {candidate}")
            read_json_report(candidate)
            reports[name] = candidate
    return reports


def validate_required_reports(reports: dict[str, Path], required_names: list[str]) -> None:
    missing = sorted(set(required_names).difference(reports))
    if missing:
        fail("runtime analysis publication is missing required reports: " + ", ".join(missing))

    kernel_path = reports.get("kernel-contracts.json")
    if kernel_path is not None:
        kernel = read_json_report(kernel_path)
        if not isinstance(kernel, dict) or kernel.get("schema") != "defenderos-kernel-compatibility-contracts-v1":
            fail("kernel-contracts.json has an unsupported schema")
        missing_contracts = kernel.get("missing")
        if not isinstance(missing_contracts, list) or missing_contracts:
            fail("kernel-contracts.json does not attest all mandatory contracts")

    self_test_path = reports.get("composition-self-test.json")
    if self_test_path is not None:
        self_test = read_json_report(self_test_path)
        if not isinstance(self_test, dict) or self_test.get("schema") != "defenderos-runtime-composition-test-v1":
            fail("composition-self-test.json has an unsupported schema")
        if self_test.get("transactional_commit") is not True:
            fail("composition-self-test.json does not attest transactional commit")


def publish_reports(reports: dict[str, Path], destination_directory: Path) -> list[str]:
    destination_directory = destination_directory.resolve()
    destination_directory.mkdir(parents=True, exist_ok=True)
    staged: list[tuple[Path, Path]] = []
    try:
        for name, source in sorted(reports.items()):
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{name}.", suffix=".tmp", dir=destination_directory
            )
            temporary = Path(temporary_name)
            try:
                with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
                    shutil.copyfileobj(input_file, output, length=1024 * 1024)
                    output.flush()
                    os.fsync(output.fileno())
                temporary.chmod(0o644)
                read_json_report(temporary)
            except Exception:
                temporary.unlink(missing_ok=True)
                raise
            staged.append((temporary, destination_directory / name))

        for temporary, destination in staged:
            os.replace(temporary, destination)

        try:
            directory_fd = os.open(destination_directory, os.O_RDONLY)
        except OSError:
            directory_fd = -1
        if directory_fd >= 0:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)
        raise
    return sorted(reports)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate and atomically publish runtime-analysis JSON reports without deleting unrelated reports."
    )
    parser.add_argument("--source-directory", action="append", type=Path, required=True)
    parser.add_argument("--destination-directory", type=Path, required=True)
    parser.add_argument("--required-name", action="append", default=[])
    args = parser.parse_args()

    reports = collect_reports(args.source_directory)
    validate_required_reports(reports, args.required_name)
    published = publish_reports(reports, args.destination_directory)
    print(json.dumps({
        "schema": "defenderos-runtime-analysis-publication-v1",
        "destination": str(args.destination_directory.resolve()),
        "published": published,
        "preserves_unrelated_reports": True,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        raise SystemExit(str(exc))
