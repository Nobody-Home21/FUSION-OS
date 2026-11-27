#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m py_compile build/FusionCompactPayload.py build/Verify-FusionIsoCompact.py build/Compose-FusionIsoManifest.py
bash -n build/New-DefenderBootableIso.sh build/Build-Ext4InstallerProvider.sh
python3 build/Test-FusionCompactPayload.py
python3 build/Test-FusionIsoZeroCopy.py
python3 build/Test-FusionIsoStaging.py
python3 build/Test-IncrementalIsoSource.py
python3 build/Test-Phase7InstallerNative.py
python3 build/Test-Phase9FusionNative.py
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc=${CC:-clang}
"$cc" -std=c11 -Wall -Wextra -Werror -Iports/ext4-installer/include \
  ports/ext4-installer/src/fusion_runtime_payload_adapter.c build/Test-FusionRuntimeProviderABI.c \
  -o "$work/abi-smoke"
"$work/abi-smoke"
printf '[FUSION OS] Compact payload and legacy regression checks PASSED.\n'
