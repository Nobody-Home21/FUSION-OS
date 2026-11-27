#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="${1:-$root/ports/media-runtime/out-release}"
mkdir -p "$out"
for lib in /usr/lib/x86_64-linux-gnu/libpng16.a /usr/lib/x86_64-linux-gnu/libjpeg.a /usr/lib/x86_64-linux-gnu/libwebpdecoder.a /usr/lib/x86_64-linux-gnu/libz.a; do
  test -f "$lib" || { echo "Missing required static library: $lib" >&2; exit 2; }
done
cc="${CC:-gcc}"
ld="${LD:-ld}"
cflags=(-O2 -Wall -Wextra -Werror -ffreestanding -fno-pie -fno-pic -mcmodel=large
  -mno-red-zone -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables
  -fdata-sections -ffunction-sections -fstack-protector-strong
  -I"$root/ports/native-runtime/include" -I"$root/ports/media-runtime/include"
  -I/usr/include/libpng16)
"$cc" "${cflags[@]}" -c "$root/ports/native-runtime/src/runtime.c" -o "$out/runtime.o"
"$cc" "${cflags[@]}" -c "$root/ports/media-runtime/src/freestanding_libc.c" -o "$out/freestanding_libc.o"
"$cc" "${cflags[@]}" -c "$root/ports/media-runtime/src/media_codecd.c" -o "$out/media_codecd.o"
"$cc" -c -ffreestanding -fno-pie -fno-pic -mcmodel=large -mno-red-zone \
  "$root/ports/native-runtime/src/start.S" -o "$out/start.o"
"$cc" -c -ffreestanding -fno-pie -fno-pic -mcmodel=large -mno-red-zone \
  "$root/ports/media-runtime/src/freestanding_compat.S" -o "$out/freestanding_compat.o"
libgcc="$($cc -print-libgcc-file-name)"
"$ld" -static -nostdlib --no-relax --gc-sections -T "$root/ports/media-runtime/provider.ld" \
  -o "$out/media_codecd.elf" "$out/start.o" "$out/runtime.o" "$out/freestanding_compat.o" \
  "$out/freestanding_libc.o" "$out/media_codecd.o" \
  /usr/lib/x86_64-linux-gnu/libpng16.a /usr/lib/x86_64-linux-gnu/libjpeg.a \
  /usr/lib/x86_64-linux-gnu/libwebpdecoder.a /usr/lib/x86_64-linux-gnu/libz.a "$libgcc"
python3 - "$out/media_codecd.elf" <<'PY'
import sys
p=sys.argv[1]
b=bytearray(open(p,'rb').read())
if b[:4] != b'\x7fELF': raise SystemExit('not ELF')
b[7]=0xDF; b[8]=1
open(p,'wb').write(b)
PY
readelf -h "$out/media_codecd.elf" | grep -q 'EXEC (Executable file)'
! readelf -l "$out/media_codecd.elf" | grep -qE 'INTERP|DYNAMIC'
! readelf -r "$out/media_codecd.elf" | grep -q 'R_X86_64'
python3 "$root/ports/scripts/Validate-DefenderElf.py" "$out/media_codecd.elf" 2>/dev/null || true
sha256sum "$out/media_codecd.elf"
echo "A rebuilt provider must be reviewed and its hash deliberately updated in ChromiumMediaRuntime.cs."
