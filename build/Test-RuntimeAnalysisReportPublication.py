#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLISHER = ROOT / "build/Publish-RuntimeAnalysisReports.py"


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PUBLISHER), *arguments],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="defender-runtime-report-publication-") as temporary:
        base = Path(temporary)
        composition = base / "composition"
        checks = base / "checks"
        destination = base / "destination"
        destination.mkdir()

        write_json(composition / "dependency-graph.json", {"nodes": 1, "edges": []})
        write_json(checks / "kernel-contracts.json", {
            "schema": "defenderos-kernel-compatibility-contracts-v1",
            "contracts": [],
            "missing": [],
        })
        write_json(checks / "composition-self-test.json", {
            "schema": "defenderos-runtime-composition-test-v1",
            "transactional_commit": True,
        })
        write_json(destination / "loader-verification.json", {"status": "passed"})

        result = run(
            "--source-directory", str(composition),
            "--source-directory", str(checks),
            "--destination-directory", str(destination),
            "--required-name", "dependency-graph.json",
            "--required-name", "kernel-contracts.json",
            "--required-name", "composition-self-test.json",
        )
        if result.returncode != 0:
            raise SystemExit(result.stderr or result.stdout)
        if not (destination / "loader-verification.json").is_file():
            raise SystemExit("publisher deleted an unrelated final-build report")
        for name in ("dependency-graph.json", "kernel-contracts.json", "composition-self-test.json"):
            if not (destination / name).is_file():
                raise SystemExit(f"publisher did not produce {name}")

        sentinel = (destination / "dependency-graph.json").read_bytes()
        (composition / "dependency-graph.json").write_text("{not-json\n", encoding="utf-8")
        failed = run(
            "--source-directory", str(composition),
            "--source-directory", str(checks),
            "--destination-directory", str(destination),
        )
        if failed.returncode == 0:
            raise SystemExit("publisher accepted invalid JSON")
        if (destination / "dependency-graph.json").read_bytes() != sentinel:
            raise SystemExit("failed publication modified the committed destination")

        duplicate = base / "duplicate"
        write_json(duplicate / "kernel-contracts.json", {"schema": "duplicate"})
        failed = run(
            "--source-directory", str(checks),
            "--source-directory", str(duplicate),
            "--destination-directory", str(destination),
        )
        if failed.returncode == 0 or "duplicate runtime analysis report name" not in failed.stderr:
            raise SystemExit("publisher did not reject duplicate report ownership")

    print(json.dumps({
        "schema": "defenderos-runtime-analysis-publication-test-v1",
        "atomic_invalid_json_rejection": True,
        "duplicate_report_rejection": True,
        "unrelated_report_preservation": True,
        "required_report_publication": True,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
