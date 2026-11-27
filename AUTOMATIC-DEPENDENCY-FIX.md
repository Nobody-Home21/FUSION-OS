# Automatic Dependency Fix — WSL 2 Edition

## Corrected failure

The earlier build stopped at:

```text
Android x86-64 runtime root was not found: C:\RuntimeRoots\Android
```

That path is no longer a required manual prerequisite. Android and Darling are now acquired, verified, materialized, and cached automatically inside a dedicated Ubuntu 26.04 WSL 2 build distribution.

## Correct default command

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```

Do not pass `-AndroidRuntimeRoot` or `-DarwinRuntimeRoot` unless you intentionally maintain custom roots.

## Dependency-only command

```powershell
.\build\Build-Everything.ps1 -DownloadDependenciesOnly
```

The command:

1. Verifies or enables WSL 2.
2. Imports a SHA-256-verified Canonical Ubuntu 26.04 WSL image as `DefenderOS-Build`.
3. Installs the declared native Ubuntu package closure.
4. Resolves and downloads the x86-64 Android OCI artifact through direct HTTPS registry requests.
5. Verifies every content digest and creates a local OCI layout.
6. Unpacks and normalizes Android ART, Bionic, Binder userspace, and APEX content.
7. Downloads and verifies the pinned Darling release.
8. Produces an immutable compatibility dependency lock and WSL toolchain lock.

## First-run restart

When WSL was not previously enabled, Windows may require a restart. Restart and rerun the same command; the process is safe to repeat.

## No container-engine dependency

The obsolete container build file and ignore file were removed. The build scripts contain no calls to `docker.exe`, no daemon checks, and no image-build commands. Linux compilation and package installation run directly inside WSL 2.

The direct OCI client accepts both current OCI media types and legacy registry media-type identifiers for interoperability. Those identifiers describe registry payload formats; they do not invoke or require Docker software.
