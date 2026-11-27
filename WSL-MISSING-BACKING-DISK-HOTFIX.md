# Fusion OS 0.61 WSL Missing-Backing-Disk Hotfix

## Failure

The WSL registration named `DefenderOS-Build` exists, but its registered backing file is missing:

```text
C:\DefenderOS\.cache\dependencies\wsl\DefenderOS-Build\ext4.vhdx
Wsl/Service/CreateInstance/MountDisk/HCS/ERROR_PATH_NOT_FOUND
```

This commonly occurs when the Fusion OS source/cache directory is replaced or moved while WSL still retains the old distribution registration.

## Correction

Transport contract v7 probes the dedicated build distribution before running a script. When the expected `ext4.vhdx` is absent or WSL reports a mount-path failure, it:

1. Terminates the dedicated distribution if possible.
2. Unregisters only `DefenderOS-Build`.
3. Removes the incomplete install directory.
4. Reuses or downloads the SHA-256-verified Ubuntu 26.04 WSL image.
5. Imports a fresh WSL 2 distribution.
6. Confirms `ext4.vhdx` exists.
7. Runs `/bin/true` and validates Ubuntu, architecture, and staged-script transport.

Other personal WSL distributions are never changed.

## Repair

Run elevated:

```powershell
.\build\Repair-DefenderWslBuildEnvironment.ps1
```

Then resume:

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```
