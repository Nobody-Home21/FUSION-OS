# Fusion OS 0.61 Ubuntu USB/IP Package Hotfix

## Failure

Ubuntu 26.04 (`resolute`) does not publish a package named `usbip`. The
Fusion OS WSL bootstrap included that invalid name in one large `apt-get`
transaction, causing exit code 100 before any remaining packages could be
installed.

## Correction

- Replaced package `usbip` with `linux-tools-common`.
- Added explicit validation for `/usr/bin/usbip` and `/usr/bin/usbipd`.
- Added an `apt-cache show` preflight for every missing package before the
  installation transaction.
- Added a source consistency rule that rejects a future standalone `usbip`
  package dependency.

## Recovery

No WSL distribution reset is required. Apply the overlay and rerun:

```powershell
Set-Location 'C:\DefenderOS'
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```

APT will continue from the existing WSL distribution and install the corrected
package set.
