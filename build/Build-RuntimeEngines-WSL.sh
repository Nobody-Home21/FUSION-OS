#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

SOURCE_ROOT=
WORK_ROOT=/opt/defender/build/source
ANDROID_ROOT=/opt/defender/runtime-roots/android
DARWIN_ROOT=/opt/defender/runtime-roots/darling
WINDOWS_ROOT=
DEPENDENCY_LOCK=
TOOLCHAIN_LOCK=/opt/defender/toolchain/toolchain-lock.json
JOBS=4
PROVIDER_MODE=universal
CLEAN_WORKTREE=0

usage() {
  cat <<'USAGE'
Usage: Build-RuntimeEngines-WSL.sh [options]

Required:
  --source-root PATH            DefenderOS source tree visible in WSL.
  --dependency-lock PATH        Verified compatibility dependency lock.

Optional:
  --work-root PATH              WSL-local source worktree.
  --android-root PATH           Materialized Android root.
  --darwin-root PATH            Materialized Darling root.
  --windows-root PATH           Optional Wine/runtime root override.
  --toolchain-lock PATH         WSL toolchain lock.
  --jobs N                      Parallel build jobs (1-64).
  --build-certified-packages    Attempt optional certified DWR4/DMR1 packaging.
  --require-certified-packages  Require certified DWR4/DMR1 packages.
  --clean-worktree              Delete the WSL-local worktree first.
  -h, --help                    Show this help.
USAGE
}

fail() {
  printf 'WSL runtime build: %s\n' "$*" >&2
  exit 2
}

need_value() {
  (($# >= 2)) || fail "$1 requires a value"
}

while (($#)); do
  case "$1" in
    --source-root) need_value "$@"; SOURCE_ROOT=$2; shift 2 ;;
    --work-root) need_value "$@"; WORK_ROOT=$2; shift 2 ;;
    --android-root) need_value "$@"; ANDROID_ROOT=$2; shift 2 ;;
    --darwin-root) need_value "$@"; DARWIN_ROOT=$2; shift 2 ;;
    --windows-root) need_value "$@"; WINDOWS_ROOT=$2; shift 2 ;;
    --dependency-lock) need_value "$@"; DEPENDENCY_LOCK=$2; shift 2 ;;
    --toolchain-lock) need_value "$@"; TOOLCHAIN_LOCK=$2; shift 2 ;;
    --jobs) need_value "$@"; JOBS=$2; shift 2 ;;
    --build-certified-packages) PROVIDER_MODE=optional; shift ;;
    --require-certified-packages) PROVIDER_MODE=required; shift ;;
    --clean-worktree) CLEAN_WORKTREE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || fail 'run this script as root inside the dedicated WSL distribution'
[[ -d $SOURCE_ROOT ]] || fail "source root is missing: ${SOURCE_ROOT:-<blank>}"
[[ -f $DEPENDENCY_LOCK ]] || fail "dependency lock is missing: ${DEPENDENCY_LOCK:-<blank>}"
[[ -f $TOOLCHAIN_LOCK ]] || fail "toolchain lock is missing: $TOOLCHAIN_LOCK"
[[ $JOBS =~ ^[0-9]+$ && $JOBS -ge 1 && $JOBS -le 64 ]] || fail '--jobs must be between 1 and 64'

for command_name in python3 rsync cc ar readelf musl-gcc bash unshare mount umount chroot readlink; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command is unavailable: $command_name"
done

python3 - "$DEPENDENCY_LOCK" "$TOOLCHAIN_LOCK" <<'PY'
from __future__ import annotations
import hashlib
import json
import pathlib
import sys

dependency_path = pathlib.Path(sys.argv[1])
toolchain_path = pathlib.Path(sys.argv[2])
dependency = json.loads(dependency_path.read_text(encoding="utf-8-sig"))
if dependency.get("schema") != "defenderos-compatibility-dependencies-wsl-v3":
    raise SystemExit("unsupported compatibility dependency lock schema")
expected = dependency.get("build_environment", {}).get("toolchain_lock_sha256", "")
actual = hashlib.sha256(toolchain_path.read_bytes()).hexdigest()
if expected != actual:
    raise SystemExit(f"WSL toolchain lock changed after dependency staging: expected {expected}, received {actual}")
if dependency.get("build_environment", {}).get("container_engine") is not False:
    raise SystemExit("dependency lock does not assert a container-engine-free build")
PY

for required in \
  "$ANDROID_ROOT/system/bin/init" \
  "$ANDROID_ROOT/system/bin/servicemanager" \
  "$ANDROID_ROOT/system/bin/app_process64" \
  "$ANDROID_ROOT/system/bin/dalvikvm64" \
  "$ANDROID_ROOT/system/bin/cmd" \
  "$ANDROID_ROOT/system/bin/am" \
  "$ANDROID_ROOT/defender-runtime-source.json" \
  "$DARWIN_ROOT/usr/bin/darling" \
  "$DARWIN_ROOT/usr/libexec/darling/darlingserver" \
  "$DARWIN_ROOT/usr/share/defender/darling-runtime-source.json"; do
  [[ -e $required ]] || fail "required compatibility runtime file is missing: $required"
done

if [[ -n $WINDOWS_ROOT ]]; then
  [[ -e $WINDOWS_ROOT/usr/lib/x86_64-linux-gnu/wine/wine ]] || \
    fail "Windows runtime override lacks Wine: $WINDOWS_ROOT/usr/lib/x86_64-linux-gnu/wine/wine"
  [[ -e $WINDOWS_ROOT/usr/lib/x86_64-linux-gnu/wine/wineserver ]] || \
    fail "Windows runtime override lacks wineserver: $WINDOWS_ROOT/usr/lib/x86_64-linux-gnu/wine/wineserver"
fi

if ((CLEAN_WORKTREE)); then
  rm -rf -- "$WORK_ROOT"
fi
mkdir -p -- "$WORK_ROOT"

# Preserve explicitly supplied certified runtime services while replacing all
# ordinary source and generated content with the Windows source-tree state.
for family in windows-runtime mac-runtime; do
  source_runtime=$SOURCE_ROOT/artifacts/$family/runtime
  local_runtime=$WORK_ROOT/artifacts/$family/runtime
  if [[ -d $source_runtime ]]; then
    mkdir -p -- "$local_runtime"
    rsync -a --no-owner --no-group --delete -- "$source_runtime/" "$local_runtime/"
  fi
done

rsync -a --no-owner --no-group --delete \
  --exclude '/.git/' \
  --exclude '/.cache/' \
  --exclude '/artifacts/' \
  --exclude '/**/bin/' \
  --exclude '/**/obj/' \
  -- "$SOURCE_ROOT/" "$WORK_ROOT/"

[[ -f $WORK_ROOT/build/Build-AllRuntimeEngines.sh ]] || \
  fail "runtime build controller was not synchronized: $WORK_ROOT/build/Build-AllRuntimeEngines.sh"
find "$WORK_ROOT/build" -maxdepth 1 -type f -name '*.sh' -exec chmod 0755 {} +

export LC_ALL=C.UTF-8
export LANG=C.UTF-8
export TZ=UTC
export JOBS
export DEFENDER_RUNTIME_ROOTFS=/
export DEFENDER_ANDROID_RUNTIME_ROOT=$ANDROID_ROOT
export DEFENDER_DARWIN_RUNTIME_ROOT=$DARWIN_ROOT
if [[ -n $WINDOWS_ROOT ]]; then
  export DEFENDER_WINDOWS_RUNTIME_ROOT=$WINDOWS_ROOT
else
  unset DEFENDER_WINDOWS_RUNTIME_ROOT || true
fi
export DEFENDER_PROVIDER_PACKAGE_MODE=$PROVIDER_MODE
unset DEFENDER_REQUIRE_RUNTIME_PACKAGES || true

cd -- "$WORK_ROOT"
python3 "$WORK_ROOT/build/Test-DefinitiveRuntimeCompositionSource.py"
# Build the final runtime image and its loader/smoke reports first.  The
# composition preflight then publishes its isolated analysis and qualification
# reports without deleting those final-build reports.
bash "$WORK_ROOT/build/Build-AllRuntimeEngines.sh"
bash "$WORK_ROOT/build/Preflight-UniversalRuntimeComposition.sh"

for family in windows-runtime mac-runtime universal-runtime runtime-analysis; do
  source_output=$WORK_ROOT/artifacts/$family
  destination_output=$SOURCE_ROOT/artifacts/$family
  [[ -d $source_output ]] || fail "runtime build did not produce: $source_output"
  mkdir -p -- "$destination_output"
  if [[ $family = universal-runtime ]]; then
    # The runtime image crosses the ext4 -> DrvFs/NTFS boundary.  Export it
    # from its immutable manifest rather than trusting rsync's size/mtime
    # quick-check.  The image directory is replaced only after every source
    # and destination file has passed length and SHA-256 verification.
    rsync -a --no-owner --no-group --delete --exclude '/image/'       -- "$source_output/" "$destination_output/"
    python3 "$WORK_ROOT/build/Transfer-UniversalRuntimeImage.py"       --source "$source_output/image"       --destination "$destination_output/image"       --report "$SOURCE_ROOT/artifacts/reports/universal-runtime-transfer.json"       --retries 3
  else
    rsync -a --no-owner --no-group --delete -- "$source_output/" "$destination_output/"
  fi
done

REPORT_PATH=$SOURCE_ROOT/artifacts/reports/wsl-runtime-build.json
mkdir -p -- "$(dirname -- "$REPORT_PATH")"
python3 - \
  "$REPORT_PATH" "$WORK_ROOT" "$DEPENDENCY_LOCK" "$TOOLCHAIN_LOCK" \
  "$ANDROID_ROOT" "$DARWIN_ROOT" "$JOBS" "$PROVIDER_MODE" <<'PY'
from __future__ import annotations
import hashlib
import json
import os
import pathlib
import sys
import tempfile
from datetime import datetime, timezone

report_path, work_root, dependency_lock, toolchain_lock, android_root, darwin_root, jobs, provider_mode = sys.argv[1:]
manifest = pathlib.Path(work_root) / "artifacts/universal-runtime/image/SYSTEM/RUNTIME/runtime-manifest.json"
if not manifest.is_file():
    raise SystemExit(f"universal runtime manifest is missing: {manifest}")
manifest_bytes = manifest.read_bytes()
parsed = json.loads(manifest_bytes)
report = {
    "schema": "defenderos-wsl-runtime-build-v2",
    "completed_utc": datetime.now(timezone.utc).isoformat(),
    "build_environment": "WSL2 Ubuntu 26.04 x86_64",
    "container_engine": False,
    "work_root": work_root,
    "dependency_lock": dependency_lock,
    "dependency_lock_sha256": hashlib.sha256(pathlib.Path(dependency_lock).read_bytes()).hexdigest(),
    "toolchain_lock": toolchain_lock,
    "toolchain_lock_sha256": hashlib.sha256(pathlib.Path(toolchain_lock).read_bytes()).hexdigest(),
    "android_root": android_root,
    "darwin_root": darwin_root,
    "jobs": int(jobs),
    "provider_package_mode": provider_mode,
    "runtime_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    "runtime_components": parsed.get("components", []),
    "runtime_files": parsed.get("file_count", 0),
    "composition_model": parsed.get("composition_model", ""),
    "runtime_analysis": str(pathlib.Path(work_root) / "artifacts/runtime-analysis"),
}
path = pathlib.Path(report_path)
fd, temporary_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
os.close(fd)
temporary = pathlib.Path(temporary_name)
try:
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
finally:
    temporary.unlink(missing_ok=True)
PY

printf 'All WSL runtime engines and the universal runtime image were built successfully.\n'
printf '  Runtime image: %s\n' "$SOURCE_ROOT/artifacts/universal-runtime/image"
printf '  Build report:  %s\n' "$REPORT_PATH"
