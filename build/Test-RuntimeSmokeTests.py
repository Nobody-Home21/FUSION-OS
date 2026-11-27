#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import stat
import subprocess
import shutil
import shlex
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--integration", action="store_true")
args = parser.parse_args()
MODULE_PATH = ROOT / "build/Run-RuntimeSmokeTests.py"
spec = importlib.util.spec_from_file_location("defender_runtime_smoke", MODULE_PATH)
if spec is None or spec.loader is None:
    raise SystemExit("could not load runtime smoke-test module")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

checks: dict[str, bool] = {}
wine = next(test for test in module.TESTS if test.name == "windows-wine")

environment = module.smoke_environment(wine)
checks["host_loader_environment_removed"] = all(
    name not in environment for name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH")
)
checks["wine_environment_deterministic"] = (
    environment.get("WINEARCH") == "win64"
    and environment.get("WINEPREFIX") == "/tmp/defender-wine-smoke-prefix"
    and environment.get("WINEDEBUG") == "-all"
    and environment.get("HOME") == "/tmp/defender-smoke-home"
    and environment.get("XDG_RUNTIME_DIR") == "/tmp/defender-smoke-runtime"
)

with tempfile.TemporaryDirectory(prefix="defender-smoke-test-") as temporary_name:
    staged_root = Path(temporary_name)
    for absolute in (wine.executable, *wine.companions):
        target = module.staged_path(staged_root, absolute)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"synthetic")
        target.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    for relative in ("x86_64-unix/ntdll.so", "x86_64-windows/ntdll.dll"):
        provider = module.staged_path(staged_root, "/usr/lib/x86_64-linux-gnu/wine") / relative
        provider.parent.mkdir(parents=True, exist_ok=True)
        provider.write_bytes(b"synthetic-provider")

    pe_provider = module.staged_path(staged_root, "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/ntdll.dll")
    pe_provider.unlink()
    incomplete = module.execute_test(staged_root, wine, 30)
    checks["wine_runtime_tree_required"] = (
        incomplete.get("status") == "incomplete-runtime"
        and "Wine PE ntdll.dll provider" in incomplete.get("missing", [])
    )
    pe_provider.write_bytes(b"synthetic-provider")

    command = module.namespace_command(staged_root, wine)
    checks["private_namespace_command"] = all(marker in command for marker in (
        "--mount", "--pid", "--fork", "--kill-child", "--propagation", "private"
    )) and str(module.ISOLATED_RUNNER) in command and any(value.endswith("bash") for value in command)

    successful = subprocess.CompletedProcess(command, 0, stdout="wine-11.0\n", stderr="")
    with patch.object(module.subprocess, "run", return_value=successful):
        item = module.execute_test(staged_root, wine, 30)
    checks["wine_version_probe_passes"] = (
        item.get("status") == "passed"
        and item.get("expected_output_matched") is True
        and item.get("runner") == module.RUNNER_SCHEMA
    )

    failed = subprocess.CompletedProcess(command, 1, stdout="", stderr="wine loader failed\n")
    with patch.object(module.subprocess, "run", return_value=failed):
        item = module.execute_test(staged_root, wine, 30)
    summary = module.failure_summary(item)
    checks["failure_diagnostics_preserved"] = (
        item.get("status") == "failed"
        and item.get("failure_class") == "runtime-command"
        and "exit code: 1" in summary
        and "wine loader failed" in summary
    )

    companion = module.staged_path(staged_root, wine.companions[0])
    companion.chmod(stat.S_IRUSR | stat.S_IWUSR)
    item = module.execute_test(staged_root, wine, 30)
    checks["wine_companion_executable_required"] = (
        item.get("status") == "not-executable" and wine.companions[0] in item.get("not_executable", [])
    )
    companion.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

    with patch.object(module.subprocess, "run", side_effect=OSError("unshare launch denied")):
        item = module.execute_test(staged_root, wine, 30)
    checks["runner_launch_error_preserved"] = (
        item.get("status") == "runner-error"
        and item.get("failure_class") == "isolated-runner-launch"
        and "unshare launch denied" in item.get("stderr", "")
    )

    companion.unlink()
    item = module.execute_test(staged_root, wine, 30)
    checks["wine_companion_required"] = (
        item.get("status") == "missing" and wine.companions[0] in item.get("missing", [])
    )

runner_text = module.ISOLATED_RUNNER.read_text(encoding="utf-8")
checks["private_proc_mount"] = "mount -t proc" in runner_text and "nosuid,nodev,noexec" in runner_text
checks["minimal_device_projection"] = all(
    marker in runner_text for marker in ("null zero random urandom", "mount --bind", "dev/shm")
)
checks["namespace_cleanup"] = all(marker in runner_text for marker in (
    "trap cleanup", "umount -l", "ephemeral_trees", "defender-wine-smoke-prefix", "tmp/.wine-0",
))
checks["host_root_refused"] = "refusing to use the host root" in runner_text and "readlink -f" in runner_text

if args.integration:
    probe_source = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int fail(const char *message)
{
    fprintf(stderr, "namespace probe: %s: %s\n", message, strerror(errno));
    return 1;
}

int main(void)
{
    char self[PATH_MAX];
    char marker[PATH_MAX];
    unsigned char random_byte = 0;
    ssize_t count = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (count <= 0) return fail("/proc/self/exe is unavailable");
    self[count] = '\0';

    int fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return fail("/dev/null is unavailable");
    if (write(fd, "x", 1) != 1) return fail("/dev/null is not writable");
    close(fd);

    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail("/dev/urandom is unavailable");
    if (read(fd, &random_byte, 1) != 1) return fail("/dev/urandom is not readable");
    close(fd);

    const char *home = getenv("HOME");
    if (!home || home[0] != '/') {
        errno = EINVAL;
        return fail("HOME is not an isolated absolute path");
    }
    if (snprintf(marker, sizeof(marker), "%s/probe-marker", home) >= (int)sizeof(marker)) {
        errno = ENAMETOOLONG;
        return fail("HOME marker path is too long");
    }
    fd = open(marker, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) return fail("isolated HOME is not writable");
    close(fd);

    struct stat st;
    if (stat("/dev/shm", &st) != 0 || !S_ISDIR(st.st_mode)) {
        errno = ENOENT;
        return fail("isolated /dev/shm is unavailable");
    }
    puts("namespace-probe-ok");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="defender-smoke-integration-") as temporary_name:
        temporary = Path(temporary_name)
        staged_root = temporary / "root"
        executable = module.staged_path(staged_root, "/usr/bin/defender-smoke-probe")
        executable.parent.mkdir(parents=True, exist_ok=True)
        source = temporary / "probe.c"
        source.write_text(probe_source, encoding="utf-8")
        compiler_text = os.environ.get("MUSL_CC") or shutil.which("musl-gcc") or os.environ.get("CC", "cc")
        compiler = shlex.split(compiler_text)
        if not compiler:
            raise SystemExit("isolated smoke namespace probe compiler is blank")
        compile_result = subprocess.run(
            [*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", str(source), "-o", str(executable)],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if compile_result.returncode != 0:
            raise SystemExit("could not build isolated smoke namespace probe:\n" + compile_result.stderr)
        executable.chmod(0o755)
        probe = module.SmokeTest(
            "isolated-namespace-probe",
            "/usr/bin/defender-smoke-probe",
            (),
            True,
            expected_output=r"(?m)^namespace-probe-ok$",
        )
        result = module.execute_test(staged_root, probe, 30)
        checks["isolated_namespace_integration"] = result.get("status") == "passed"
        if result.get("status") != "passed":
            raise SystemExit(module.failure_summary(result))

failed_checks = [name for name, passed in checks.items() if not passed]
if failed_checks:
    raise SystemExit("runtime smoke-test regressions failed: " + ", ".join(failed_checks))
print(json.dumps({"schema": "defenderos-runtime-smoke-regression-v1", "checks": checks}, indent=2, sort_keys=True))
