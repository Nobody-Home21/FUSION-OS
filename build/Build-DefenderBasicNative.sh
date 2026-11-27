#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
runtime="$root/ports/native-runtime"
basic_runtime="$root/ports/defender-basic-runtime"
source_dir="$root/ports/defender-basic-native/src"
out_dir="${1:-$root/artifacts/defender-basic/native}"
cc="${CC:-clang}"
ld="${LD_LLD:-ld.lld}"
command -v "$cc" >/dev/null 2>&1 || { echo "Compiler not found: $cc" >&2; exit 1; }
command -v "$ld" >/dev/null 2>&1 || { echo "Linker not found: $ld" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
rm -rf "$out_dir"
mkdir -p "$out_dir"
common=(
  --target=x86_64-unknown-none-elf -std=c11 -ffreestanding -fno-pie -fno-pic
  -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables
  -mno-red-zone -mcmodel=large -ffunction-sections -fdata-sections -O2
  -Wall -Wextra -Werror -I"$runtime/include" -I"$basic_runtime/include"
)
"$cc" --target=x86_64-unknown-none-elf -ffreestanding -fno-pie -fno-pic -fno-stack-protector \
  -mno-red-zone -c "$runtime/src/start.S" -o "$temporary/start.o"
"$cc" "${common[@]}" -c "$runtime/src/runtime.c" -o "$temporary/native-runtime.o"
"$cc" "${common[@]}" -c "$basic_runtime/src/defender_basic_runtime.c" -o "$temporary/basic-runtime.o"

outputs=()
for source in "$source_dir"/*.c; do
  name="$(basename "$source" .c)"
  object="$temporary/$name.o"
  output="$out_dir/${name^^}.DEXE"
  "$cc" "${common[@]}" -c "$source" -o "$object"
  "$ld" -nostdlib -static --build-id=none -z noexecstack --gc-sections \
    -T "$runtime/runtime.ld" "$temporary/start.o" "$temporary/native-runtime.o" \
    "$temporary/basic-runtime.o" "$object" -o "$output"
  python3 - "$output" <<'PY'
import pathlib,sys
path=pathlib.Path(sys.argv[1]); data=bytearray(path.read_bytes())
if len(data)<64 or data[:4]!=b'\x7fELF': raise SystemExit(f'{path}: invalid ELF')
data[7]=0xDF; data[8]=1; path.write_bytes(data)
PY
  python3 "$root/ports/scripts/Validate-DefenderElf.py" "$output"
  outputs+=("$output")
done
python3 - "$out_dir" "${outputs[@]}" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1]); files=[pathlib.Path(p) for p in sys.argv[2:]]
manifest={'schema':'defender-basic-native-tools-v1','target':'Fusion OS ELF64 x86-64 OSABI 0xDF ABI 1','files':[]}
for p in sorted(files):
 b=p.read_bytes(); manifest['files'].append({'file':p.name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()})
(out/'defender-basic-native.json').write_text(json.dumps(manifest,indent=2)+'\n')
PY
echo "Built ${#outputs[@]} Fusion Basic native applications in $out_dir"
