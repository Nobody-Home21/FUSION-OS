#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${DEFENDER_UNIVERSAL_RUNTIME_OUTPUT:-"$ROOT/artifacts/universal-runtime"}
ANALYSIS=${DEFENDER_RUNTIME_ANALYSIS_OUTPUT:-"$ROOT/artifacts/runtime-analysis"}
ROOTFS=${DEFENDER_RUNTIME_ROOTFS:-/}
CC=${MUSL_CC:-musl-gcc}
for tool in python3 readelf "$CC"; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing runtime preflight tool: $tool" >&2; exit 2; }
done
mkdir -p "$OUT" "$ANALYSIS"
PREFLIGHT_WORK=$(mktemp -d "$OUT/.composition-preflight.XXXXXX")
PREFLIGHT_ANALYSIS=$(mktemp -d "$OUT/.composition-analysis.XXXXXX")
CHECK_REPORTS=$(mktemp -d "$OUT/.composition-checks.XXXXXX")
cleanup() {
  rm -rf -- "$PREFLIGHT_WORK" "$PREFLIGHT_ANALYSIS" "$CHECK_REPORTS"
}
trap cleanup EXIT

LAUNCHER="$PREFLIGHT_WORK/defender-universal-launcher"
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -static "$ROOT/ports/universal-runtime/service/defender_universal_launcher.c" \
  -Wl,-z,relro,-z,now,-z,noexecstack -o "$LAUNCHER"
chmod 0755 "$LAUNCHER"
set -- --rootfs "$ROOTFS" --output "$PREFLIGHT_WORK/unused-image" --analyze-only \
  --analysis-output "$PREFLIGHT_ANALYSIS" --launcher "$LAUNCHER" \
  --config "$ROOT/ports/universal-runtime/config" \
  --vendor-lock "$ROOT/ports/universal-runtime/vendor.lock.json"
for component in samba nfs netatalk ftp printing desktop gpu audio camera usb enterprise windows android darwin; do
  set -- "$@" --component "$component"
done
[ -z "${DEFENDER_ANDROID_RUNTIME_ROOT:-}" ] || set -- "$@" --android-root "$DEFENDER_ANDROID_RUNTIME_ROOT"
[ -z "${DEFENDER_DARWIN_RUNTIME_ROOT:-}" ] || set -- "$@" --darwin-root "$DEFENDER_DARWIN_RUNTIME_ROOT"
[ -z "${DEFENDER_WINDOWS_RUNTIME_ROOT:-}" ] || set -- "$@" --windows-root "$DEFENDER_WINDOWS_RUNTIME_ROOT"
python3 "$ROOT/build/Stage-UniversalRuntimeRoot.py" "$@"

capture_json() {
  local output=$1
  shift
  local temporary
  temporary=$(mktemp "$CHECK_REPORTS/.capture.XXXXXX")
  if "$@" > "$temporary"; then
    python3 - "$temporary" "$output" <<'PY'
from __future__ import annotations
import json
import os
import pathlib
import sys
source = pathlib.Path(sys.argv[1])
destination = pathlib.Path(sys.argv[2])
data = source.read_bytes()
if not data.strip():
    raise SystemExit(f"JSON-producing preflight command returned an empty document: {destination.name}")
try:
    json.loads(data.decode("utf-8-sig"))
except (UnicodeDecodeError, json.JSONDecodeError) as exc:
    raise SystemExit(f"JSON-producing preflight command returned invalid JSON for {destination.name}: {exc}")
destination.parent.mkdir(parents=True, exist_ok=True)
os.replace(source, destination)
PY
  else
    local status=$?
    rm -f -- "$temporary"
    return "$status"
  fi
}

KERNEL_TEMP="$CHECK_REPORTS/.kernel-contracts.json.tmp"
python3 "$ROOT/build/Test-KernelCompatibilityContracts.py" \
  --root "$ROOT" --output "$KERNEL_TEMP"
mv -f -- "$KERNEL_TEMP" "$CHECK_REPORTS/kernel-contracts.json"
python3 "$ROOT/build/Test-DarlingRuntimeSymlinkPolicy.py"
capture_json "$CHECK_REPORTS/runtime-smoke-self-test.json" \
  python3 "$ROOT/build/Test-RuntimeSmokeTests.py" --integration
capture_json "$CHECK_REPORTS/runtime-transfer-self-test.json" \
  python3 "$ROOT/build/Test-UniversalRuntimeTransfer.py"
capture_json "$CHECK_REPORTS/portable-case-vault-self-test.json" \
  python3 "$ROOT/build/Test-PortableCaseVariantVault.py"
capture_json "$CHECK_REPORTS/portable-directory-self-test.json" \
  python3 "$ROOT/build/Test-PortableDirectoryNamespace.py"
capture_json "$CHECK_REPORTS/windows-path-self-test.json" \
  python3 "$ROOT/build/Test-WindowsPortablePathNamespace.py"
capture_json "$CHECK_REPORTS/composition-self-test.json" \
  python3 "$ROOT/build/Test-RuntimeComposition.py"
capture_json "$CHECK_REPORTS/runtime-analysis-publication-self-test.json" \
  python3 "$ROOT/build/Test-RuntimeAnalysisReportPublication.py"

required_reports=(
  all-elf-files.json dependency-graph.json unresolved-dependencies.json
  path-collisions.json soname-collisions.json interpreter-report.json
  symbol-version-report.json symlink-report.json plugin-report.json
  root-ownership.json root-provenance.json soname-providers.json
  deduplications.json staging-plan.json kernel-contracts.json
  runtime-smoke-self-test.json runtime-transfer-self-test.json
  portable-case-vault-self-test.json portable-directory-self-test.json
  windows-path-self-test.json composition-self-test.json
  runtime-analysis-publication-self-test.json
)
publish_arguments=(
  --source-directory "$PREFLIGHT_ANALYSIS"
  --source-directory "$CHECK_REPORTS"
  --destination-directory "$ANALYSIS"
)
for report_name in "${required_reports[@]}"; do
  publish_arguments+=(--required-name "$report_name")
done
python3 "$ROOT/build/Publish-RuntimeAnalysisReports.py" "${publish_arguments[@]}"
echo "Fusion OS complete runtime-composition preflight passed."
