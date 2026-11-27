#!/usr/bin/env sh
set -eu
umask 022

ROOT=${1:-/opt/defender/runtime-roots/android}
SOURCE_REFERENCE=${2:-unknown}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
POLICY_SCRIPT="$SCRIPT_DIR/AndroidRuntimeSymlinkPolicy.py"
PRUNE_RECORD=$(mktemp)
cleanup() {
  rm -f -- "$PRUNE_RECORD"
}
trap cleanup EXIT HUP INT TERM

fail() {
  echo "Android runtime bootstrap: $*" >&2
  exit 2
}

[ -d "$ROOT" ] || fail "runtime root does not exist: $ROOT"
[ -d "$ROOT/system" ] || fail "the source image has no /system tree"
[ -f "$POLICY_SCRIPT" ] || fail "Android symlink policy helper is missing: $POLICY_SCRIPT"
mkdir -p "$ROOT/system/bin"

# Prune only links approved by the shared fail-closed Android policy. This
# includes source-kernel module trees and absent device-specific optional
# partitions such as ODM. Product, system_ext, framework, executable, and
# unknown dangling links are deliberately left for the stager to reject.
python3 "$POLICY_SCRIPT" prune --root "$ROOT" --output "$PRUNE_RECORD"

find_runtime_file() {
  name=$1
  shift
  for candidate in "$@"; do
    if [ -e "$ROOT$candidate" ] || [ -L "$ROOT$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  candidate=$(find "$ROOT/system" "$ROOT/apex" "$ROOT/system_ext" "$ROOT/product" "$ROOT/vendor" \
    \( -type f -o -type l \) -name "$name" -print 2>/dev/null | LC_ALL=C sort | head -n 1 || true)
  [ -n "$candidate" ] || return 1
  printf '/%s\n' "${candidate#"$ROOT"/}"
}

ensure_standard_path() {
  name=$1
  target="/system/bin/$name"
  shift
  if [ -e "$ROOT$target" ]; then
    return 0
  fi
  if [ -L "$ROOT$target" ]; then
    rm -f "$ROOT$target"
  fi
  source=$(find_runtime_file "$name" "$@" || true)
  [ -n "$source" ] || fail "required Android executable was not found: $name"
  relative=$(realpath -m -s --relative-to="$(dirname "$ROOT$target")" "$ROOT$source")
  ln -s "$relative" "$ROOT$target"
}

ensure_standard_path init /system/bin/init /init
ensure_standard_path servicemanager /system/bin/servicemanager
ensure_standard_path app_process64 /system/bin/app_process64
ensure_standard_path cmd /system/bin/cmd
ensure_standard_path am /system/bin/am
ensure_standard_path dalvikvm64 \
  /system/bin/dalvikvm64 \
  /apex/com.android.art/bin/dalvikvm64 \
  /apex/com.android.art/bin/dalvikvm

[ -e "$ROOT/system/bin/linker64" ] || \
[ -e "$ROOT/apex/com.android.runtime/bin/linker64" ] || \
  fail "Android 64-bit dynamic linker was not found"

for executable in init servicemanager app_process64 cmd dalvikvm64; do
  path="$ROOT/system/bin/$executable"
  [ -e "$path" ] || fail "normalized executable is missing: /system/bin/$executable"
  description=$(file -L "$path")
  if printf '%s' "$description" | grep -q 'ELF'; then
    printf '%s' "$description" | grep -Eq 'x86-64|x86_64' || \
      fail "required executable is not x86-64: /system/bin/$executable"
  fi
done
[ -e "$ROOT/system/bin/am" ] || fail "normalized executable is missing: /system/bin/am"

python3 - "$ROOT/defender-runtime-source.json" "$SOURCE_REFERENCE" "$PRUNE_RECORD" <<'PY'
import json
import os
import sys
path, reference, prune_record = sys.argv[1:]
with open(prune_record, 'r', encoding='utf-8') as stream:
    pruned = json.load(stream)
temporary = path + '.tmp'
with open(temporary, 'w', encoding='utf-8', newline='\n') as stream:
    json.dump({
        'schema': 'defenderos-android-runtime-source-v2',
        'source': 'daemonless OCI registry artifact',
        'resolved_reference': reference,
        'architecture': 'x86_64',
        'normalized_layout': True,
        'pruned_optional_dangling_symlinks': pruned,
    }, stream, indent=2, sort_keys=True)
    stream.write('\n')
os.chmod(temporary, 0o644)
os.replace(temporary, path)
PY

echo "Android x86-64 runtime root normalized at $ROOT"
