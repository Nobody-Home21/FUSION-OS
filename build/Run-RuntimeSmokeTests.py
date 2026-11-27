#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

BUILD_DIR = Path(__file__).resolve().parent
ISOLATED_RUNNER = BUILD_DIR / "Run-IsolatedRuntimeCommand.sh"
RUNNER_SCHEMA = "private-mount-pid-namespace-v1"


@dataclass(frozen=True)
class SmokeTest:
    name: str
    executable: str
    arguments: tuple[str, ...]
    mandatory: bool
    companions: tuple[str, ...] = ()
    expected_output: str | None = None
    environment: dict[str, str] = field(default_factory=dict)


TESTS = (
    SmokeTest(
        "windows-wine",
        "/usr/lib/x86_64-linux-gnu/wine/wine",
        ("--version",),
        True,
        companions=("/usr/lib/x86_64-linux-gnu/wine/wineserver",),
        expected_output=r"(?im)^wine-[0-9]",
        environment={
            "WINEARCH": "win64",
            "WINEDEBUG": "-all",
            "WINEDLLOVERRIDES": "winemenubuilder.exe=d;mscoree=d;mshtml=d",
            "WINEPREFIX": "/tmp/defender-wine-smoke-prefix",
        },
    ),
    SmokeTest("ftp-curl", "/usr/bin/curl", ("--version",), True),
    SmokeTest("desktop-weston", "/usr/bin/weston", ("--version",), True),
    SmokeTest("audio-pipewire", "/usr/bin/pipewire", ("--version",), True),
    SmokeTest("enterprise-sssd", "/usr/sbin/sssd", ("--version",), True),
    SmokeTest("samba-client", "/usr/bin/smbclient", ("--version",), True),
    SmokeTest("usb-inventory", "/usr/bin/lsusb", ("--version",), False),
    SmokeTest("camera-control", "/usr/bin/v4l2-ctl", ("--version",), False),
)


def staged_path(root: Path, absolute: str) -> Path:
    return root.joinpath(*PurePosixPath(absolute).parts[1:])


def smoke_environment(test: SmokeTest) -> dict[str, str]:
    environment = {
        "HOME": "/tmp/defender-smoke-home",
        "USER": "root",
        "LOGNAME": "root",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": "/tmp",
        "XDG_RUNTIME_DIR": "/tmp/defender-smoke-runtime",
    }
    environment.update(test.environment)
    return environment


def namespace_command(root: Path, test: SmokeTest) -> list[str]:
    unshare = shutil.which("unshare") or "unshare"
    bash = shutil.which("bash") or "/bin/bash"
    return [
        unshare,
        "--mount",
        "--pid",
        "--fork",
        "--kill-child",
        "--propagation",
        "private",
        bash,
        str(ISOLATED_RUNNER),
        str(root),
        test.executable,
        *test.arguments,
    ]


def output_tail(value: str, limit: int = 4000) -> str:
    return value[-limit:]


def wine_runtime_tree_defects(root: Path) -> list[str]:
    wine_root = staged_path(root, "/usr/lib/x86_64-linux-gnu/wine")
    if not wine_root.is_dir():
        return ["/usr/lib/x86_64-linux-gnu/wine"]
    defects: list[str] = []
    if not any(path.is_file() for path in wine_root.rglob("ntdll.so")):
        defects.append("Wine Unix ntdll.so provider")
    if not any(path.is_file() for path in wine_root.rglob("ntdll.dll")):
        defects.append("Wine PE ntdll.dll provider")
    return defects


def execute_test(root: Path, test: SmokeTest, timeout: int) -> dict[str, object]:
    executable = staged_path(root, test.executable)
    missing = [path for path in (test.executable, *test.companions) if not staged_path(root, path).is_file()]
    if missing:
        return {
            "name": test.name,
            "executable": test.executable,
            "arguments": list(test.arguments),
            "status": "missing",
            "mandatory": test.mandatory,
            "missing": missing,
            "runner": RUNNER_SCHEMA,
        }
    if test.name == "windows-wine":
        wine_defects = wine_runtime_tree_defects(root)
        if wine_defects:
            return {
                "name": test.name,
                "executable": test.executable,
                "arguments": list(test.arguments),
                "status": "incomplete-runtime",
                "mandatory": test.mandatory,
                "missing": wine_defects,
                "runner": RUNNER_SCHEMA,
            }
    non_executable = [
        path for path in (test.executable, *test.companions)
        if not os.access(staged_path(root, path), os.X_OK)
    ]
    if non_executable:
        return {
            "name": test.name,
            "executable": test.executable,
            "arguments": list(test.arguments),
            "status": "not-executable",
            "mandatory": test.mandatory,
            "not_executable": non_executable,
            "runner": RUNNER_SCHEMA,
        }
    command = namespace_command(root, test)
    try:
        completed = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=smoke_environment(test),
        )
        combined = completed.stdout + "\n" + completed.stderr
        output_valid = test.expected_output is None or re.search(test.expected_output, combined) is not None
        status = "passed" if completed.returncode == 0 and output_valid else "failed"
        item: dict[str, object] = {
            "name": test.name,
            "executable": test.executable,
            "arguments": list(test.arguments),
            "status": status,
            "mandatory": test.mandatory,
            "exit_code": completed.returncode,
            "stdout": output_tail(completed.stdout),
            "stderr": output_tail(completed.stderr),
            "runner": RUNNER_SCHEMA,
            "expected_output_matched": output_valid,
        }
        if completed.returncode == 125:
            item["failure_class"] = "isolated-runner-setup"
        elif completed.returncode != 0:
            item["failure_class"] = "runtime-command"
        elif not output_valid:
            item["failure_class"] = "unexpected-output"
        else:
            item["failure_class"] = "none"
        return item
    except OSError as exc:
        return {
            "name": test.name,
            "executable": test.executable,
            "arguments": list(test.arguments),
            "status": "runner-error",
            "mandatory": test.mandatory,
            "stdout": "",
            "stderr": str(exc),
            "runner": RUNNER_SCHEMA,
            "failure_class": "isolated-runner-launch",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "name": test.name,
            "executable": test.executable,
            "arguments": list(test.arguments),
            "status": "timeout",
            "mandatory": test.mandatory,
            "stdout": output_tail(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": output_tail(exc.stderr or "") if isinstance(exc.stderr, str) else "",
            "runner": RUNNER_SCHEMA,
            "failure_class": "timeout",
        }


def failure_summary(item: dict[str, object]) -> str:
    details = [f"runtime smoke test failed: {item['name']} ({item['status']})"]
    if "exit_code" in item:
        details.append(f"exit code: {item['exit_code']}")
    stderr = str(item.get("stderr", "")).strip()
    stdout = str(item.get("stdout", "")).strip()
    if stderr:
        details.append("stderr:\n" + stderr)
    if stdout:
        details.append("stdout:\n" + stdout)
    missing = item.get("missing")
    if missing:
        details.append("missing: " + ", ".join(str(value) for value in missing))
    not_executable = item.get("not_executable")
    if not_executable:
        details.append("not executable: " + ", ".join(str(value) for value in not_executable))
    return "\n".join(details)


def structural_result(root: Path, name: str, required: list[str], note: str) -> dict[str, object]:
    missing = [path for path in required if not staged_path(root, path).is_file()]
    return {
        "name": name,
        "status": "passed" if not missing else "failed",
        "mandatory": True,
        "missing": missing,
        "note": note,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    root = args.image / "SYSTEM/RUNTIME/LINUX"
    if not root.is_dir():
        raise SystemExit(f"staged Linux runtime root is missing: {root}")
    if not ISOLATED_RUNNER.is_file():
        raise SystemExit(f"isolated runtime command runner is missing: {ISOLATED_RUNNER}")
    if shutil.which("unshare") is None:
        raise SystemExit("isolated runtime smoke tests require util-linux unshare")
    if args.timeout < 1 or args.timeout > 300:
        raise SystemExit("--timeout must be between 1 and 300 seconds")

    results: list[dict[str, object]] = []
    failures: list[dict[str, object]] = []
    for test in TESTS:
        item = execute_test(root, test, args.timeout)
        results.append(item)
        if test.mandatory and item["status"] != "passed":
            failures.append(item)

    darwin = structural_result(
        root,
        "darwin-structural",
        ["/usr/bin/darling", "/usr/libexec/darling/darlingserver"],
        "Darling live prefix, namespace, and Mach-O execution are enforced by the QEMU certification gate.",
    )
    results.append(darwin)
    if darwin["status"] != "passed":
        failures.append(darwin)

    android = structural_result(
        root,
        "android-structural",
        [
            "/system/bin/init", "/system/bin/servicemanager", "/system/bin/app_process64",
            "/system/bin/dalvikvm64", "/system/bin/cmd", "/system/bin/am",
        ],
        "Live ART/Binder/APK execution is enforced by the QEMU runtime gate.",
    )
    results.append(android)
    if android["status"] != "passed":
        failures.append(android)

    report = {
        "schema": "defenderos-runtime-smoke-tests-v2",
        "scope": "private mount and PID namespace over the staged root; hardware and full GUI tests require QEMU",
        "runner": RUNNER_SCHEMA,
        "results": results,
        "failures": failures,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if failures:
        raise SystemExit(failure_summary(failures[0]) + f"\nreport: {args.output}")
    print(f"runtime smoke tests passed: {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
