#!/usr/bin/env sh
set -eu
umask 077

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/third_party/windows-runtime/src"
OUT="$ROOT/artifacts/windows-runtime"
ABI="$ROOT/ports/windows-runtime/include"
PROVIDERS="$ROOT/ports/windows-runtime/providers"
SERVICE="$ROOT/ports/windows-runtime/service"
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

# Preserve only the certified runtime staging directory. Every ordinary build
# output is recreated so stale adapters or host builds cannot leak into a
# release package.
rm -rf "$OUT/obj" "$OUT/lib" "$OUT/host-builds" \
  "$OUT/build-qemu" "$OUT/build-fex" "$OUT/build-wine" \
  "$OUT/build-dxvk" "$OUT/build-vkd3d" "$OUT/qemu" "$OUT/wine" \
  "$OUT/wine-mono" "$OUT/dxvk" "$OUT/vkd3d" "$OUT/libmspack"
mkdir -p "$OUT/obj" "$OUT/lib" "$OUT/host-builds" "$OUT/runtime" \
  "$OUT/manifests" "$OUT/packages"
cat > "$OUT/runtime/README.txt" <<'EOF'
This directory accepts only certified DefenderOS-native provider services:
  <provider>.elf
  <provider>.capabilities.json
Images must be static x86-64 ET_EXEC files marked OSABI 0xDF / ABI 1. Host
Linux executables, shared objects, adapter-only images, and incomplete wrappers
are rejected by Package-WindowsRuntimeProviders.py.
EOF

COMMON_CFLAGS="-std=c11 -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror -fstack-protector-strong"
COMMON_LDFLAGS="-Wl,-z,relro,-z,now,-z,noexecstack"

compile_adapter() {
  name=$1
  "$CC" $COMMON_CFLAGS -I"$ABI" -c "$PROVIDERS/$name/provider.c" \
    -o "$OUT/obj/$name-provider.o"
  "$CC" -shared $COMMON_LDFLAGS -Wl,--no-undefined \
    "$OUT/obj/$name-provider.o" -o "$OUT/lib/libdefender-$name-provider.so"
}

for provider in qemu-tcg fex coreclr mono dxvk vkd3d libmspack wine-msi nt-driver; do
  compile_adapter "$provider"
done

"$CC" $COMMON_CFLAGS -I"$ABI" \
  -c "$SERVICE/defender_windows_runtime_service_v1.c" \
  -o "$OUT/obj/defender-windows-runtime-service-v1.o"
"$CC" $COMMON_CFLAGS -DDEFENDEROS_PTHREAD_LITE=1 \
  -I"$PTHREAD/include" -I"$ABI" -I"$SERVICE" -I"$ROOT/ports/native-runtime/include" \
  -c "$SERVICE/defenderos_runtime_transport_v1.c" \
  -o "$OUT/obj/defenderos-runtime-transport-v1.o"
"$CC" $COMMON_CFLAGS -I"$PTHREAD/include" -I"$ROOT/ports/native-runtime/include" \
  -c "$PTHREAD/src/pthread_lite.c" -o "$OUT/obj/pthread-lite.o"
"$CC" -c "$PTHREAD/src/pthread_clone.S" -o "$OUT/obj/pthread-clone.o"
"$AR" rcs "$OUT/lib/libdefender-windows-runtime-service.a" \
  "$OUT/obj/defender-windows-runtime-service-v1.o" \
  "$OUT/obj/defenderos-runtime-transport-v1.o" \
  "$OUT/obj/pthread-lite.o" "$OUT/obj/pthread-clone.o"

# Upstream projects below are host-side integration builds. They are never
# copied into runtime/ and cannot be packaged until a separate DefenderOS
# cross-build produces a static, marked service image and readiness descriptor.
if test -d "$SRC/qemu-11.0.2"; then
  require_tool make
  mkdir -p "$OUT/build-qemu"
  (cd "$OUT/build-qemu" && "$SRC/qemu-11.0.2/configure" \
    --prefix="$OUT/qemu" \
    --target-list=i386-linux-user,x86_64-linux-user,arm-linux-user,aarch64-linux-user \
    --disable-system --disable-docs --disable-gtk --disable-sdl --disable-curses \
    --disable-vnc --disable-werror --enable-tcg && make -j"$JOBS" && make install)
fi

if test -d "$SRC/fex-FEX-2605" && test "$(uname -m)" = aarch64; then
  require_tool cmake
  require_tool ninja
  cmake -S "$SRC/fex-FEX-2605" -B "$OUT/build-fex" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DENABLE_TESTS=False -DENABLE_TOOLS=False
  cmake --build "$OUT/build-fex" -j "$JOBS"
fi

if test -d "$SRC/dotnet-runtime-10.0.10"; then
  dotnet_arch=$(uname -m | sed s/x86_64/x64/ | sed s/aarch64/arm64/)
  (cd "$SRC/dotnet-runtime-10.0.10" && ./build.sh -subset clr+libs+host \
    -configuration Release -runtimeFlavor coreclr -os linux -arch "$dotnet_arch" -cross)
  (cd "$SRC/dotnet-runtime-10.0.10" && ./build.sh -subset mono+libs+host \
    -configuration Release -runtimeFlavor mono -os linux -arch "$dotnet_arch" -cross)
fi

if test -d "$SRC/wine-mono-11.2.0"; then
  require_tool make
  (cd "$SRC/wine-mono-11.2.0" && ./autogen.sh --prefix="$OUT/wine-mono" --disable-nls && \
    make -j"$JOBS" && make install)
fi

if test -d "$SRC/wine-11.13"; then
  require_tool make
  mkdir -p "$OUT/build-wine"
  (cd "$OUT/build-wine" && "$SRC/wine-11.13/configure" --prefix="$OUT/wine" \
    --without-x --without-wayland --without-alsa --without-pulse --disable-tests && \
    make -j"$JOBS" && make install)
fi

if test -d "$SRC/dxvk-master-0ff9cd3"; then
  require_tool meson
  require_tool ninja
  meson setup "$OUT/build-dxvk" "$SRC/dxvk-master-0ff9cd3" \
    --buildtype release --prefix "$OUT/dxvk"
  meson compile -C "$OUT/build-dxvk" -j "$JOBS"
  meson install -C "$OUT/build-dxvk"
fi

if test -d "$SRC/vkd3d-proton-3.0"; then
  require_tool meson
  require_tool ninja
  meson setup "$OUT/build-vkd3d" "$SRC/vkd3d-proton-3.0" \
    --buildtype release --prefix "$OUT/vkd3d"
  meson compile -C "$OUT/build-vkd3d" -j "$JOBS"
  meson install -C "$OUT/build-vkd3d"
fi

if test -d "$SRC/libmspack-1.11"; then
  require_tool autoreconf
  require_tool make
  (cd "$SRC/libmspack-1.11/libmspack" && autoreconf -fi && \
    ./configure --prefix="$OUT/libmspack" --enable-static --disable-shared && \
    make -j"$JOBS" && make install)
fi

MODE=${DEFENDER_PROVIDER_PACKAGE_MODE:-universal}
case "$MODE" in
  universal)
    python3 - "$OUT/manifests/windows-runtime-packaging.json" <<'PYREPORT'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({
  "schema": "defenderos-provider-packaging-v2",
  "family": "windows",
  "status": "not-requested",
  "reason": "Universal runtime mode does not emit certified provider packages."
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYREPORT
    ;;
  optional)
    python3 "$ROOT/build/Package-WindowsRuntimeProviders.py" --root "$ROOT" --output "$OUT"
    ;;
  required)
    python3 "$ROOT/build/Package-WindowsRuntimeProviders.py" --root "$ROOT" --output "$OUT" --require-packages
    ;;
  *) echo "invalid DEFENDER_PROVIDER_PACKAGE_MODE: $MODE" >&2; exit 2 ;;
esac

echo "Windows runtime adapters and available host-side upstream projects built at $OUT."
echo "Only separately cross-built and certified Fusion OS ELF services in $OUT/runtime can become DWR4 packages."
