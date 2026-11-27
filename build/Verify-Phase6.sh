#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
sh build/Verify-Phase5.sh
python3 build/Test-Phase6Compatibility.py
# Additional first-party Win64 PE loader fixtures require LLVM's objdump.
# Do not make the existing compatibility checks or ISO build require a new host tool.
if command -v clang-cl >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1 && \
   command -v llvm-objdump >/dev/null 2>&1; then
    python3 build/Test-WindowsNativeCore.py
else
    printf 'SKIP: Win64 native core fixture test (clang-cl/lld-link/llvm-objdump unavailable).\n'
fi
printf '\nPASS: Phase 6 source/host validation. Guest kernel boot and execution UNVERIFIED.\n'
