# Fusion OS Build Policy: No Docker

This source tree is configured for a native Windows and WSL 2 build.

## Enforced design

- No Docker Desktop prerequisite
- No Docker daemon
- No Docker CLI calls
- No container build file
- No `docker build`, `docker run`, `docker pull`, or `docker info`
- No local image-name fallback
- No dependence on a container engine for dependency acquisition

The Linux build environment is the dedicated `DefenderOS-Build` Ubuntu 26.04 WSL 2 distribution. Ubuntu packages are installed directly with `apt` and locked by package version and executable SHA-256.

Android is downloaded through the OCI Distribution HTTPS API by `build\Acquire-OciArtifact.py`, written to an OCI image layout, verified by SHA-256, and unpacked by `umoci`. Darling is downloaded from the pinned GitHub release and extracted with `dpkg-deb` semantics without executing maintainer scripts.

## One command

Run as Administrator:

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```


## Automatic repair of a missing WSL backing disk

If `DefenderOS-Build` remains registered but `.cache\dependencies\wsl\DefenderOS-Build\ext4.vhdx` is missing, the v7 bootstrap unregisters only that dedicated build distribution and recreates it from the verified Ubuntu cache. Run `REPAIR-WSL-BUILD-ENVIRONMENT.cmd` for an explicit repair.
