#!/usr/bin/env bash
set -euo pipefail
usage(){ echo "Usage: $0 --mesa-source DIR [--build-dir DIR] [--llvm enabled|disabled]" >&2; }
source_dir=''; build_dir='artifacts/mesa-build'; llvm='enabled'
while (($#)); do case "$1" in --mesa-source) source_dir=$2; shift 2;; --build-dir) build_dir=$2; shift 2;; --llvm) llvm=$2; shift 2;; *) usage; exit 2;; esac; done
[[ -d "$source_dir" ]] || { usage; exit 2; }
for tool in meson ninja; do command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 4; }; done
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
rm -rf "$build_dir"
meson setup "$build_dir" "$source_dir" --cross-file "$root/ports/mesa/defenderos-cross.ini" \
  --native-file "$root/ports/mesa/mesa-defenderos-native.ini" -Dllvm="$llvm"
ninja -C "$build_dir"
find "$build_dir" -type f \( -name '*.a' -o -name '*.so' \) -print0 | sort -z | xargs -0 sha256sum > "$build_dir/DEFENDER_MESA_SHA256"
echo "Mesa software provider build completed in $build_dir; provider binaries were built without conformance claims."
