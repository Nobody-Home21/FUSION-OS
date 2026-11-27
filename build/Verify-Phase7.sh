#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
for command in python3 clang-cl lld-link llvm-objdump openssl; do
  command -v "$command" >/dev/null || { echo "missing $command" >&2; exit 2; }
done
bash -n build/New-DefenderBootableIso.sh
python3 build/Test-Phase7InstallerNative.py
python3 build/Test-WindowsNativeCore.py
python3 build/Test-Phase6Compatibility.py
python3 build/Test-VMwareVirtualBoxProfiles.py
python3 build/Test-Phase5SourceContracts.py
