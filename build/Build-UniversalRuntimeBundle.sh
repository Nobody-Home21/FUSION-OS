#!/usr/bin/env sh
set -eu
umask 077

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${DEFENDER_UNIVERSAL_RUNTIME_OUTPUT:-"$ROOT/artifacts/universal-runtime"}
ROOTFS=${DEFENDER_RUNTIME_ROOTFS:-/}
CC=${MUSL_CC:-musl-gcc}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required universal-runtime build tool: $1" >&2
    exit 2
  }
}

require_tool python3
require_tool readelf
require_tool "$CC"

rm -rf "$OUT/obj"
mkdir -p "$OUT/obj" "$OUT"
LAUNCHER="$OUT/obj/defender-universal-launcher"
CFLAGS="-std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2"
LDFLAGS="-Wl,-z,relro,-z,now,-z,noexecstack"
"$CC" $CFLAGS -static "$ROOT/ports/universal-runtime/service/defender_universal_launcher.c" \
  $LDFLAGS -o "$LAUNCHER"
chmod 0755 "$LAUNCHER"

set -- --rootfs "$ROOTFS" --output "$OUT/image" --launcher "$LAUNCHER" \
  --config "$ROOT/ports/universal-runtime/config" \
  --vendor-lock "$ROOT/ports/universal-runtime/vendor.lock.json" \
  --analysis-output "$ROOT/artifacts/runtime-analysis"
for component in samba nfs netatalk ftp printing desktop gpu audio camera usb enterprise windows android darwin; do
  set -- "$@" --component "$component"
done
if test -n "${DEFENDER_ANDROID_RUNTIME_ROOT:-}"; then
  set -- "$@" --android-root "$DEFENDER_ANDROID_RUNTIME_ROOT"
fi
if test -n "${DEFENDER_DARWIN_RUNTIME_ROOT:-}"; then
  set -- "$@" --darwin-root "$DEFENDER_DARWIN_RUNTIME_ROOT"
fi
if test -n "${DEFENDER_WINDOWS_RUNTIME_ROOT:-}"; then
  set -- "$@" --windows-root "$DEFENDER_WINDOWS_RUNTIME_ROOT"
fi
python3 "$ROOT/build/Stage-UniversalRuntimeRoot.py" "$@"

python3 - "$OUT/image" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = root / "SYSTEM/RUNTIME/runtime-manifest.json"
sidecar = root / "SYSTEM/RUNTIME/runtime-manifest.sha256"
data = manifest.read_bytes()
parsed = json.loads(data)
if parsed.get("schema") != 4 or parsed.get("architecture") != "x86_64":
    raise SystemExit("invalid universal runtime manifest")
if parsed.get("composition_model") != "deterministic-multi-root-elf-graph-v1":
    raise SystemExit("invalid universal runtime composition model")
expected = hashlib.sha256(data).hexdigest() + "  runtime-manifest.json\n"
if not sidecar.is_file() or sidecar.read_text(encoding="ascii") != expected:
    raise SystemExit("transactional runtime manifest sidecar is missing or invalid")
print(parsed["architecture"], "multi-root universal runtime manifest verified")
PY

echo "Universal protocol and compatibility image staged at $OUT/image"
