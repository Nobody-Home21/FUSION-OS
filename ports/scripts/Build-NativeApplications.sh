#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source_dir="$root/ports/native-apps"
runtime_dir="$root/ports/native-runtime"
out_dir="${1:-$root/ports/out-native}"
compiler="${CC:-clang}"
linker="${LD_LLD:-ld.lld}"
command -v "$compiler" >/dev/null 2>&1 || { echo "Compiler not found: $compiler" >&2; exit 1; }
command -v "$linker" >/dev/null 2>&1 || { echo "Linker not found: $linker" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
rm -rf "$out_dir"
mkdir -p "$out_dir"

common=(
  --target=x86_64-unknown-none-elf -std=c11 -ffreestanding
  -fno-pie -fno-pic -fno-stack-protector -fno-builtin
  -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-red-zone -mcmodel=large
  -ffunction-sections -fdata-sections -O2 -Wall -Wextra -Werror
  -I"$runtime_dir/include"
)
"$compiler" --target=x86_64-unknown-none-elf -ffreestanding -fno-pie -fno-pic \
  -fno-stack-protector -mno-red-zone -c "$runtime_dir/src/start.S" -o "$temporary/start.o"
"$compiler" "${common[@]}" -c "$runtime_dir/src/runtime.c" -o "$temporary/runtime.o"

outputs=()
for source in "$source_dir"/*.c; do
  name="$(basename "$source" .c)"
  object="$temporary/$name.o"
  output="$out_dir/$name.elf"
  "$compiler" "${common[@]}" -c "$source" -o "$object"
  "$linker" -nostdlib -static --build-id=none -z noexecstack --gc-sections \
    -T "$runtime_dir/runtime.ld" "$temporary/start.o" "$temporary/runtime.o" "$object" -o "$output"
  python3 - "$output" <<'PY'
import pathlib, sys
path=pathlib.Path(sys.argv[1])
data=bytearray(path.read_bytes())
if len(data) < 16 or data[:4] != b'\x7fELF':
    raise SystemExit(f'{path}: invalid ELF')
data[7]=0xDF
data[8]=1
path.write_bytes(data)
PY
  python3 "$root/ports/scripts/Validate-DefenderElf.py" "$output"
  outputs+=("$output")
done

python3 - "$out_dir" "$compiler" "$linker" "${outputs[@]}" <<'PY'
import hashlib, json, pathlib, subprocess, sys
out=pathlib.Path(sys.argv[1])
compiler=sys.argv[2]
linker=sys.argv[3]
files=[pathlib.Path(v) for v in sys.argv[4:]]
roles={
    'curl.elf':'network', 'dig.elf':'network', 'ifconfig.elf':'network',
    'netstat.elf':'network', 'route.elf':'network', 'ssh-status.elf':'ssh',
    'media-status.elf':'media', 'mediainfo.elf':'media'
}
manifest={
    'schema':1,
    'format':'Fusion OS ELF64 OSABI 0xDF ABI 1',
    'target':'x86_64-unknown-none-elf',
    'compiler':subprocess.check_output([compiler,'--version'], text=True).splitlines()[0],
    'linker':subprocess.check_output([linker,'--version'], text=True).splitlines()[0],
    'applications':[]
}
for path in sorted(files):
    payload=path.read_bytes()
    manifest['applications'].append({
        'file':path.name,
        'role':roles.get(path.name,'utility'),
        'bytes':len(payload),
        'sha256':hashlib.sha256(payload).hexdigest()
    })
(out/'native-applications.json').write_text(json.dumps(manifest,indent=2)+'\n')
PY

echo "Built ${#outputs[@]} Fusion OS native applications in $out_dir"
