#!/usr/bin/env sh
set -eu
umask 077

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/third_party/mac-runtime/src"
OUT="$ROOT/artifacts/mac-runtime"
ABI="$ROOT/ports/mac-runtime/include"
PROVIDERS="$ROOT/ports/mac-runtime/providers"
SERVICE="$ROOT/ports/mac-runtime/service"
PTHREAD="$ROOT/ports/pthread-lite"
JOBS=${JOBS:-4}
CC=${CC:-cc}
AR=${AR:-ar}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required tool: $1" >&2
    exit 2
  }
}

require_tool "$CC"
require_tool "$AR"
require_tool python3

# Host adapters and diagnostics are reproducible build outputs. The certified
# runtime directory is deliberately preserved because it is populated only by
# a separate DefenderOS cross-build and certification pipeline.
rm -rf "$OUT/obj" "$OUT/lib" "$OUT/host-diagnostics" \
  "$OUT/build-darling" "$OUT/build-libobjc2" "$OUT/darling" \
  "$OUT/gnustep" "$OUT/swift"
mkdir -p "$OUT/obj" "$OUT/lib" "$OUT/host-diagnostics" \
  "$OUT/runtime" "$OUT/manifests" "$OUT/packages"
cat > "$OUT/runtime/README.txt" <<'EOF'
This directory accepts only certified DefenderOS-native provider services:
  <provider>.elf
  <provider>.capabilities.json
Images must be static x86-64 ET_EXEC files marked OSABI 0xDF / ABI 1. Host
Linux executables, shared objects, adapter-only images, and diagnostic
bridges are rejected by Package-MacRuntimeProviders.py.
EOF

COMMON_CFLAGS="-std=c11 -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror -fstack-protector-strong"
COMMON_LDFLAGS="-Wl,-z,relro,-z,now,-z,noexecstack"

for provider in darling gnustep swift-runtime macho-loader dmg pkg-installer apfs metal rosetta; do
  "$CC" $COMMON_CFLAGS -I"$ABI" -c "$PROVIDERS/$provider/provider.c" \
    -o "$OUT/obj/$provider-provider.o"
  "$CC" -shared $COMMON_LDFLAGS -Wl,--no-undefined \
    "$OUT/obj/$provider-provider.o" -o "$OUT/lib/libdefender-$provider-provider.so"
done

"$CC" $COMMON_CFLAGS -I"$ABI" -I"$SERVICE" -I"$ROOT/ports/native-runtime/include" \
  -c "$SERVICE/defender_mac_runtime_service_v1.c" -o "$OUT/obj/mac-service.o"
"$CC" $COMMON_CFLAGS -DDEFENDEROS_PTHREAD_LITE=1 \
  -I"$PTHREAD/include" -I"$ABI" -I"$SERVICE" -I"$ROOT/ports/native-runtime/include" \
  -c "$SERVICE/defenderos_mac_runtime_transport_v1.c" -o "$OUT/obj/mac-transport.o"
"$CC" $COMMON_CFLAGS -I"$PTHREAD/include" -I"$ROOT/ports/native-runtime/include" \
  -c "$PTHREAD/src/pthread_lite.c" -o "$OUT/obj/pthread-lite.o"
"$CC" -c "$PTHREAD/src/pthread_clone.S" -o "$OUT/obj/pthread-clone.o"
"$AR" rcs "$OUT/lib/libdefender-mac-runtime-service.a" \
  "$OUT/obj/mac-service.o" "$OUT/obj/mac-transport.o" \
  "$OUT/obj/pthread-lite.o" "$OUT/obj/pthread-clone.o"

# Compile host diagnostics only. These dynamically linked Linux executables
# prove adapter/service contracts compile, but they are never placed in the
# certified runtime directory and therefore can never be signed as DMR1 images.
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong \
  -I"$ABI" -I"$SERVICE" \
  "$SERVICE/defender_mac_runtime_main.c" \
  "$PROVIDERS/darling/provider.c" "$PROVIDERS/darling/upstream.c" \
  "$SERVICE/defender_mac_runtime_service_v1.c" \
  "$SERVICE/defenderos_mac_runtime_transport_v1.c" \
  $COMMON_LDFLAGS -pthread -ldl -o "$OUT/host-diagnostics/darling-linux-host"


find_source() {
  test -d "$SRC" || return 0
  find "$SRC" -maxdepth 1 -type d -name "$1*" -print | sort | head -n 1
}

DARLING=$(find_source darling- || true)
if test -n "$DARLING"; then
  require_tool cmake
  require_tool ninja
  cmake -S "$DARLING" -B "$OUT/build-darling" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$OUT/darling" -DBUILD_TESTING=OFF
  cmake --build "$OUT/build-darling" -j "$JOBS"
  cmake --install "$OUT/build-darling"
fi

OBJC=$(find_source libobjc2- || true)
BASE=$(find_source gnustep-base- || true)
GUI=$(find_source gnustep-gui- || true)
if test -n "$OBJC"; then
  require_tool cmake
  require_tool ninja
  cmake -S "$OBJC" -B "$OUT/build-libobjc2" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$OUT/gnustep"
  cmake --build "$OUT/build-libobjc2" -j "$JOBS"
  cmake --install "$OUT/build-libobjc2"
fi
if test -n "$BASE"; then
  require_tool make
  (cd "$BASE" && ./configure --prefix="$OUT/gnustep" --disable-debug && \
    make -j"$JOBS" && make install)
fi
if test -n "$GUI"; then
  require_tool make
  (cd "$GUI" && ./configure --prefix="$OUT/gnustep" --disable-debug && \
    make -j"$JOBS" && make install)
fi

SWIFT=$(find_source swift- || true)
if test -n "$SWIFT" && test -x "$SWIFT/utils/build-script"; then
  "$SWIFT/utils/build-script" --release --skip-build-benchmarks --skip-test-linux \
    --install-destdir "$OUT/swift"
fi

MODE=${DEFENDER_PROVIDER_PACKAGE_MODE:-universal}
case "$MODE" in
  universal)
    python3 - "$OUT/manifests/mac-runtime-packaging.json" <<'PYREPORT'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({
  "schema": "defenderos-provider-packaging-v2",
  "family": "macos",
  "status": "not-requested",
  "reason": "Universal runtime mode does not emit certified provider packages."
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYREPORT
    ;;
  optional)
    python3 "$ROOT/build/Package-MacRuntimeProviders.py" --root "$ROOT" --output "$OUT"
    ;;
  required)
    python3 "$ROOT/build/Package-MacRuntimeProviders.py" --root "$ROOT" --output "$OUT" --require-packages
    ;;
  *) echo "invalid DEFENDER_PROVIDER_PACKAGE_MODE: $MODE" >&2; exit 2 ;;
esac

echo "Mac runtime adapters and Darling contract diagnostic built at $OUT."
echo "Only separately cross-built and certified Fusion OS ELF services in $OUT/runtime can become DMR1 packages."
