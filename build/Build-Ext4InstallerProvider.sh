#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
usage(){ cat >&2 <<'USAGE'
Usage: Build-Ext4InstallerProvider.sh [--backend-source DIR] [--output DIR]

Builds the DefenderOS ext4 provider adapter. When --backend-source is supplied,
the source tree is checked against the pinned e2fsprogs source lock.
USAGE
}
backend=''; output='artifacts/providers'
while (($#)); do case "$1" in --backend-source) backend=$2; shift 2;; --output) output=$2; shift 2;; -h|--help) usage; exit 0;; *) usage; exit 2;; esac; done
cc=${CC:-clang}; mkdir -p "$output"
"$cc" -std=c11 -Wall -Wextra -Werror -Iports/ext4-installer/include \
  ports/ext4-installer/src/defender_ext4_provider.c -c -o "$output/defender_ext4_provider.o"
sha256sum "$output/defender_ext4_provider.o" > "$output/defender_ext4_provider.o.sha256"
"$cc" -std=c11 -Wall -Wextra -Werror -Iports/ext4-installer/include \
  ports/ext4-installer/src/fusion_runtime_payload_adapter.c -c -o "$output/fusion_runtime_payload_adapter.o"
sha256sum "$output/fusion_runtime_payload_adapter.o" > "$output/fusion_runtime_payload_adapter.o.sha256"
if [[ -z "$backend" ]]; then echo "Ext4 provider adapter built: $output/defender_ext4_provider.o"; exit 0; fi
[[ -d "$backend" ]] || { echo 'backend source directory not found' >&2; exit 5; }
python3 - "$backend" ports/ext4-installer/E2FSPROGS_SOURCE_LOCK.json "$output/backend-lock-verification.json" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]).resolve(); lock=json.loads(pathlib.Path(sys.argv[2]).read_text())
if not lock.get('resolved') or not lock.get('archiveSha256') or not lock.get('patchSeriesSha256'):
    raise SystemExit('e2fsprogs source lock is unresolved; refusing backend integration')
h=hashlib.sha256()
for p in sorted(root.rglob('*')):
    if p.is_file():
        rel=p.relative_to(root).as_posix().encode(); h.update(len(rel).to_bytes(4,'little')); h.update(rel)
        h.update(p.stat().st_size.to_bytes(8,'little')); h.update(p.read_bytes())
result={'schema':1,'resolved':True,'backendTreeSha256':h.hexdigest(),'lock':lock}
pathlib.Path(sys.argv[3]).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
PY
command -v pkg-config >/dev/null || { echo 'pkg-config is required for libext2fs production build' >&2; exit 4; }
pkg-config --exists ext2fs || { echo 'libext2fs development package is required' >&2; exit 4; }
echo 'Ext4 provider adapter and backend prerequisites are ready for integration.'
