#!/bin/sh
# Host/source regression gate. Does not certify DefenderOS kernel boot or hardware.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
python3 build/Test-ExplorerModernization.py
python3 build/Test-Phase2SourceContracts.py
python3 build/Test-Phase2HostWorkflows.py
python3 build/Test-Phase3SourceContracts.py
python3 build/Test-Phase3DurableTransfers.py
python3 build/Test-Phase3ManagedInstaller.py
python3 build/Test-Phase3BootSmoke.py
python3 build/Test-Phase4Recovery.py
python3 build/Test-Phase4TreeTransactions.py
python3 build/Test-Phase4FaultInjection.py
python3 build/Test-Phase4NativeFormats.py
python3 build/Test-KernelCompatibilityContracts.py --root "$ROOT" --output "$ROOT/../kernel-contracts-phase4.json"
printf '\nHost and source-level regression gate passed. UEFI, QEMU, and hardware remain untested.\n'
