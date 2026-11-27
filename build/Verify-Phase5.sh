#!/bin/sh
# Host/source regression gate only. Not NativeAOT, EFI, QEMU, or hardware certification.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
sh build/Verify-Phase4.sh
python3 build/Test-Phase5COW.py
python3 build/Test-Phase5ABI.py
python3 build/Test-Phase5AndroidInventory.py
python3 build/Test-Phase5SignedBoot.py
python3 build/Test-Phase5SourceContracts.py
printf '\nPASS: Phase 5 host and source validation. Kernel compilation/boot remains UNVERIFIED.\n'
