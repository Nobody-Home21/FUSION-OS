#!/usr/bin/env python3
"""Regression tests for fail-closed Android runtime symlink staging."""
from __future__ import annotations
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
STAGER_PATH = BUILD / "Stage-UniversalRuntimeRoot.py"
PREPARE_PATH = BUILD / "Prepare-AndroidRuntimeRoot.sh"
POLICY_PATH = BUILD / "AndroidRuntimeSymlinkPolicy.py"
if str(BUILD) not in sys.path:
    sys.path.insert(0, str(BUILD))
from AndroidRuntimeSymlinkPolicy import classify_optional_dangling_link

from RuntimeComposition import RootSpec, RuntimePlanner


def assert_omitted(source_path: str, target: str, reason: str) -> None:
    with tempfile.TemporaryDirectory(prefix="defender-android-link-") as temp:
        base = Path(temp)
        android = base / "android"
        output = base / "output"
        link = android / source_path.lstrip("/")
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
        planner = RuntimePlanner([
            RootSpec("linux-rootfs", android, "linux", 10),
            RootSpec("android-root", android, "android", 40),
        ], base / "analysis")
        top = "/" + source_path.strip("/").split("/", 1)[0]
        count = planner.add_tree("android", "android-root", top, plugin_tree=False)
        if count != 0:
            raise SystemExit(f"optional dangling link unexpectedly staged {count} files: {source_path}")
        expected = [{"root": "android-root", "path": source_path, "target": target, "reason": reason}]
        if planner.omitted_links != expected:
            raise SystemExit(f"unexpected omitted-link record: {planner.omitted_links!r}; expected {expected!r}")


assert_omitted(
    "/system/lib/modules",
    "/vendor/lib/modules",
    "android-kernel-module-tree-not-present",
)
assert_omitted(
    "/odm/app",
    "/vendor/odm/app",
    "android-optional-partition-payload-not-present",
)

# Optional-partition links cannot point into required framework or executable
# trees. Only source and target paths within the approved optional families are
# omittable.
if classify_optional_dangling_link("/odm/bin/tool", "/system/bin/tool") is not None:
    raise SystemExit("optional-partition policy accepted a required system executable target")

with tempfile.TemporaryDirectory(prefix="defender-android-link-reject-") as temp:
    base = Path(temp)
    android = base / "android"
    output = base / "output"
    (android / "system/etc").mkdir(parents=True)
    (android / "system/etc/security").symlink_to("/missing/security")
    planner = RuntimePlanner([
        RootSpec("linux-rootfs", android, "linux", 10),
        RootSpec("android-root", android, "android", 40),
    ], base / "analysis")
    try:
        planner.add_tree("android", "android-root", "/system", plugin_tree=False)
    except RuntimeError as exc:
        if "target is missing" not in str(exc):
            raise
    else:
        raise SystemExit("non-allowlisted dangling Android symlink was accepted")

with tempfile.TemporaryDirectory(prefix="defender-android-prepare-") as temp:
    android = Path(temp) / "android"
    for path in (
        "system/bin", "apex/com.android.runtime/bin", "vendor/lib", "odm"
    ):
        (android / path).mkdir(parents=True, exist_ok=True)
    for name in ("init", "servicemanager", "app_process64", "cmd", "am", "dalvikvm64"):
        target = android / "system/bin" / name
        target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        target.chmod(0o755)
    linker = android / "system/bin/linker64"
    linker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    linker.chmod(0o755)
    (android / "system/lib").mkdir(parents=True, exist_ok=True)
    (android / "system/lib/modules").symlink_to("/vendor/lib/modules")
    (android / "odm/app").symlink_to("/vendor/odm/app")
    completed = subprocess.run(
        ["sh", str(PREPARE_PATH), str(android), "test@sha256:fixture"],
        check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if completed.returncode != 0:
        raise SystemExit(f"Android normalizer failed: {completed.stderr}")
    for relative in ("system/lib/modules", "odm/app"):
        candidate = android / relative
        if candidate.exists() or candidate.is_symlink():
            raise SystemExit(f"Android normalizer did not remove optional dangling link: /{relative}")
    record = json.loads((android / "defender-runtime-source.json").read_text(encoding="utf-8"))
    expected = [
        {
            "path": "/odm/app",
            "reason": "android-optional-partition-payload-not-present",
            "target": "/vendor/odm/app",
        },
        {
            "path": "/system/lib/modules",
            "reason": "android-kernel-module-tree-not-present",
            "target": "/vendor/lib/modules",
        },
    ]
    if record.get("schema") != "defenderos-android-runtime-source-v2":
        raise SystemExit(f"unexpected Android provenance schema: {record!r}")
    if record.get("pruned_optional_dangling_symlinks") != expected:
        raise SystemExit(f"unexpected normalizer provenance: {record!r}")

print("Android runtime symlink policy passed.")
