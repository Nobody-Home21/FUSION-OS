# Fusion OS Complete Build — Native Windows + WSL 2

This edition builds Fusion OS without Docker Desktop, a Docker daemon, the Docker CLI, or a container-image build step.

The Windows controller uses a dedicated **Ubuntu 26.04 x86-64 WSL 2 distribution** as the Linux compilation environment. The distribution is imported from Canonical's published WSL image only after its SHA-256 value is verified against Canonical's `SHA256SUMS` file.

## What the one-command build performs

1. Validates 64-bit Windows and Administrator elevation.
2. Enables or validates WSL 2.
3. Downloads and verifies the Canonical Ubuntu 26.04 WSL image when the dedicated build distribution does not exist.
4. Imports the image as `DefenderOS-Build`.
5. Installs the declared Ubuntu compiler, protocol-service, Wine, Mono, .NET, printing, storage, and runtime packages directly with `apt`.
6. Resolves the ReDroid Android x86-64 artifact through the OCI Distribution HTTPS API.
7. Selects exactly `linux/amd64`, verifies the manifest, configuration, and every layer by SHA-256, and creates a local OCI layout.
8. Unpacks the verified Android layout with `umoci`, materializes Android APEX contents, and validates ART/Bionic entry points.
9. Downloads the pinned Darling release, validates its release metadata, size, archive paths, and SHA-256, and extracts its Debian packages without running package-maintainer scripts.
10. Builds and stages the SMB, NFS, AppleTalk/AFP, FTP, IPP/CUPS, Wine, Linux, Android, and Darwin runtime payloads in the dedicated WSL filesystem.
11. Copies the manifest-bound runtime image back to the Windows source tree.
12. Installs or validates the isolated Windows .NET toolchain.
13. Publishes Defender.BrowserBroker.
14. Builds the EFI loader and NativeAOT kernel.
15. Creates or updates `DefenderOS-FirstBoot.vhdx`.
16. Injects the universal runtime and integrity manifests.
17. Produces build reports and SHA-256 attestations.
18. Starts QEMU unless `-NoRunQemu` is specified.

## Windows prerequisites

Use 64-bit Windows 10 or Windows 11 with hardware virtualization enabled. Install:

- Visual Studio 2022 Build Tools with **Desktop development with C++**
- MSVC x64/x86 build tools
- A supported Windows 10 or Windows 11 SDK
- QEMU for Windows with EDK2/OVMF firmware when automatic boot is required
- Windows PowerShell 5.1 or PowerShell 7
- WSL 2 support

The build controller can enable WSL with `wsl.exe --install --no-distribution`. Windows may require one restart before the command can continue.

Every Bash program is normalized to UTF-8/LF, copied to a randomly named root-only (`0600`) script inside WSL, executed by non-profile Bash with stdin closed, and removed afterward. No Bash source is embedded in a `bash -lc` native-process argument. This preserves quotes, command substitutions, arrays, parentheses, semicolons, and multiline source under both Windows PowerShell 5.1 and PowerShell 7, while preventing child tools from consuming the remaining build script through stdin.

Allow at least 30 GB of free space for the WSL distribution, Ubuntu packages, Android and Darling runtime roots, build intermediates, browser runtime, and VHDX.

## Extract the package

Use a short local path:

```text
C:\DefenderOS
```

Do not run the scripts from inside the ZIP or from a network share.

## Download and validate dependencies only

Open **PowerShell as Administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
Set-Location 'C:\DefenderOS'

.\build\Build-Everything.ps1 -DownloadDependenciesOnly
```

Or right-click:

```text
DOWNLOAD-DEPENDENCIES.cmd
```

The first invocation may enable WSL and request a Windows restart. After restarting, run the same command again. The operation is idempotent and reuses verified files.

## Validate the WSL command transport

A fast transport test is included. It deliberately exercises the quoting pattern that caused the previous `unexpected EOF while looking for matching ')'` failure:

```powershell
.\build\Test-WSLScriptTransport.ps1
```

Or run:

```text
TEST-WSL-TRANSPORT.cmd
```

Expected result:

```text
Fusion OS WSL script transport passed.
Transport    : Private UTF-8/LF WSL script file; stdin closed during execution
```

The complete build performs the same transport check automatically while validating the dedicated Ubuntu distribution.

## Build everything and start QEMU

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
Set-Location 'C:\DefenderOS'

.\build\Build-Everything.ps1 `
    -Clean `
    -RecreateVhdx
```

Equivalent graphical method:

1. Right-click `BUILD-EVERYTHING.cmd`.
2. Select **Run as administrator**.

## Build without starting QEMU

```powershell
.\build\Build-Everything.ps1 `
    -Clean `
    -RecreateVhdx `
    -NoRunQemu
```

## Incremental rebuild that preserves the current VHDX

After one successful clean build:

```powershell
.\build\Build-Everything.ps1
```

Do not combine `-Clean` with an existing VHDX unless `-RecreateVhdx` is also supplied. This guard prevents accidental removal of the installed-system image.

## Use an existing Windows Chrome archive

The archive must be the Windows x64 Chrome Headless Shell package:

```powershell
.\build\Build-Everything.ps1 `
    -ChromeHeadlessShellArchive 'C:\Users\yunior\Downloads\chrome-headless-shell-win64.zip' `
    -Clean `
    -RecreateVhdx
```

Optionally enforce its known SHA-256:

```powershell
.\build\Build-Everything.ps1 `
    -ChromeHeadlessShellArchive 'C:\Users\yunior\Downloads\chrome-headless-shell-win64.zip' `
    -ChromeHeadlessShellSha256 '<64 hexadecimal characters>' `
    -Clean `
    -RecreateVhdx
```

Do not pass the Linux Chrome archive to BrowserBroker.

## Offline rebuild

Complete one successful online dependency preparation first. Then use:

```powershell
.\build\Build-Everything.ps1 `
    -Offline `
    -SkipWslBootstrap `
    -SkipToolchainInstall `
    -NoRunQemu
```

Offline mode verifies the existing Canonical WSL installation, Ubuntu package closure, Android OCI layout, Android layer digests, Darling archive hash, dependency lock, and runtime-source attestations. It fails instead of contacting the network or silently substituting another artifact.

## Force a dependency refresh

```powershell
.\build\Build-Everything.ps1 `
    -DownloadDependenciesOnly `
    -ForceDependencyDownload
```

Rebuild the dedicated WSL distribution as well:

```powershell
.\build\Build-Everything.ps1 `
    -DownloadDependenciesOnly `
    -ForceDependencyDownload `
    -ForceWslRebuild
```

`-ForceWslRebuild` unregisters only the dedicated distribution named by `-WslDistribution`. It does not modify unrelated WSL distributions.

## Custom runtime roots

Expert-maintained x86-64 runtime roots remain supported:

```powershell
.\build\Build-Everything.ps1 `
    -AndroidRuntimeRoot 'C:\RuntimeRoots\Android' `
    -DarwinRuntimeRoot 'C:\RuntimeRoots\Darling' `
    -WindowsRuntimeRoot 'C:\RuntimeRoots\Wine' `
    -Clean `
    -RecreateVhdx
```

Required Android paths include:

```text
system\bin\init
system\bin\servicemanager
system\bin\app_process64
system\bin\cmd
system\bin\am
```

The legacy `usr\lib\android\system` layout is also recognized.

Required Darling paths include:

```text
usr\bin\darling
usr\libexec\darling\darlingserver
```

Required Windows runtime paths include:

```text
usr\lib\x86_64-linux-gnu\wine\wine
usr\lib\x86_64-linux-gnu\wine\wineserver
```

## Caches and locks

Windows-side cache:

```text
C:\DefenderOS\.cache\dependencies\
```

Important files:

```text
.cache\dependencies\dependency-lock.json
.cache\dependencies\darling\v0.1.20260608\debs_20260608.zip
.cache\dependencies\wsl\ubuntu-26.04-wsl-amd64.wsl
.cache\dependencies\wsl\DefenderOS-Build\
```

WSL-local data:

```text
/opt/defender/cache/android/
/opt/defender/runtime-roots/android/
/opt/defender/runtime-roots/darling/
/opt/defender/toolchain/toolchain-lock.json
/opt/defender/build/source/
```

## Expected outputs

```text
artifacts\DefenderOS-FirstBoot.vhdx

artifacts\browser-broker\publish\Defender.BrowserBroker.exe
artifacts\browser-broker\browser-broker-build.json
artifacts\browser-broker\build.log

artifacts\universal-runtime\image\SYSTEM\RUNTIME\runtime-manifest.json
artifacts\universal-runtime\image\SYSTEM\RUNTIME\runtime-manifest.sha256

artifacts\reports\compatibility-dependency-lock.json
artifacts\reports\wsl-toolchain-lock.json
artifacts\reports\wsl-runtime-build.json
artifacts\reports\dependency-manifest.json
artifacts\reports\installed-image-attestation.json
artifacts\reports\build-everything.json

artifacts\logs\build-everything-<UTC timestamp>.log
```

## Failure recovery

### WSL was enabled but Windows must restart

Restart Windows and rerun the same build command. Already downloaded files remain cached.

### Dedicated distribution is damaged

```powershell
.\build\Build-Everything.ps1 `
    -DownloadDependenciesOnly `
    -ForceWslRebuild `
    -ForceDependencyDownload
```

### Corporate proxy or TLS inspection

Configure the organization-approved proxy and trust chain for both Windows and the dedicated Ubuntu WSL distribution. Do not disable certificate validation. Windows downloads use `Invoke-WebRequest`; WSL package retrieval uses `apt`; OCI retrieval uses Python's verified HTTPS stack.

### Inspect the dedicated distribution

```powershell
wsl.exe --distribution DefenderOS-Build --user root
```

### Remove only the dedicated build distribution

```powershell
wsl.exe --terminate DefenderOS-Build
wsl.exe --unregister DefenderOS-Build
```

This removes its Linux package cache and runtime roots. The Windows source tree and VHDX remain unchanged.

## Security invariants

- No container engine is installed, required, or invoked.
- Canonical's WSL image is admitted only after SHA-256 verification.
- Android is restricted to the exact `linux/amd64` manifest selected from the OCI index.
- Every Android manifest, configuration object, and compressed layer is checked against its declared SHA-256.
- Offline mode rehashes the complete OCI dependency closure.
- Darling release metadata, archive size, archive path safety, and SHA-256 are validated.
- Runtime outputs are accepted only through `runtime-manifest.json` and its SHA-256 sidecar.
- Network-facing services remain manually activated until accounts, ACLs, certificates, and firewall policy are configured.

## Fusion OS 0.61 compatibility-expansion gate

The master build validates the 0.61 source contracts before staging and validates the resulting runtime image afterward. The checks cover runtime components, vendor-lock schema, service aliases, process roles, required packages, configuration files, MSI routing, NSS/PAM enterprise integration, and the no-Docker policy.

After a build, run the image gate directly when needed:

```powershell
.\build\Test-CompatibilityExpansion.ps1 `
    -RuntimeImage .\artifacts\universal-runtime\image `
    -ThrowOnFailure
```

Runtime diagnostics are available through:

```text
compatstatus
msirun
gpuctl
audioctl
cameractl
usbctl
domainctl
```

See `DEFENDEROS-0.61-COMPATIBILITY-EXPANSION.md` for feature scope and certification requirements.


## WSL v4 empty-stream transport verification

Before a complete build, run:

```powershell
.\build\Test-WSLScriptTransport.ps1
```

The v4 test verifies quoting, staged-script execution, and successful commands that produce no stdout or stderr. The complete build rejects earlier transport revisions.


## Automatic repair of a missing WSL backing disk

If `DefenderOS-Build` remains registered but `.cache\dependencies\wsl\DefenderOS-Build\ext4.vhdx` is missing, the v7 bootstrap unregisters only that dedicated build distribution and recreates it from the verified Ubuntu cache. Run `REPAIR-WSL-BUILD-ENVIRONMENT.cmd` for an explicit repair.

## Ubuntu 26.04 USB/IP package correction

Fusion OS installs USB/IP user-space commands through `linux-tools-common`.
Ubuntu 26.04 does not provide a standalone package named `usbip`. If an older
bootstrap failed with `E: Unable to locate package usbip`, apply the USB/IP
hotfix and rerun the same build command; recreating the WSL distribution is not
required.

## Darling server package-layout normalization

The build does not assume that the upstream Debian packages place
`darlingserver` directly under `/usr/libexec/darling`. The dependency bootstrap
validates the installed x86-64 host executable, records its source package path,
and materializes the stable Fusion OS runtime path automatically. Existing
Android OCI downloads and the Darling release ZIP are reused after this repair.

## Darling live-prefix symlink policy

Official Darling packages contain two classes of symbolic links. Internal package
links such as `etc -> private/etc`, `var -> private/var`, and `tmp -> private/tmp`
are materialized as ordinary files and directories. Host-namespace bindings such
as `dev -> /Volumes/SystemRoot/dev`, `DarlingEmulatedDrive -> /`, `mtab`,
`machine-id`, `nsswitch.conf`, `localtime`, `zoneinfo`, and `syslog` are valid
only after Darling constructs a live prefix. They are admitted by an exact
path-and-target allowlist, recorded in `darling-runtime-bindings.json`, and are
not copied as symbolic links into the symlink-free universal image.

Before composition, the build audits every selected runtime seed and data tree.
Unknown dangling links, loops, escapes, and malformed approved bindings are
reported together in one preflight error. The same policy is validated by
`build/Test-DarlingRuntimeSymlinkPolicy.py` from both `Build-Everything.ps1` and
`Preflight-UniversalRuntimeComposition.sh`.

## Android OCI dangling module links

Some Android userspace images expose `/system/lib/modules` or related DLKM paths as symlinks to Android-kernel module trees that are not included in the OCI userspace artifact. Fusion OS does not load Android kernel modules. The build removes only the explicit, known kernel-module symlink allowlist when the target is absent. Any other dangling Android symlink remains a hard failure. The policy is validated automatically by `build/Test-AndroidRuntimeSymlinkPolicy.py`.

## Android optional-partition symlink policy

Generic Android x86-64 roots can contain dangling structural links for absent
ODM and DLKM partitions. The build shares one fail-closed policy between
normalization and final staging. Only source-kernel module links and aliases
whose source and target both remain inside recognized optional device
partitions are omitted. Product, system_ext, framework, executable, security,
unknown, escaping, and looping links remain fatal. Approved omissions are
recorded in runtime provenance and the universal runtime manifest.

---

## Fusion OS 0.61 definitive runtime-composition gate

This source revision plans Windows/Wine, Linux, Android, and Darling inputs as
one deterministic runtime graph. It no longer resolves Darling or Wine host ELF
dependencies only within their private source roots.

Before the full build, the following command can be used independently:

```powershell
.\build\Test-CompleteRuntimeComposition.ps1
```

The default complete build uses universal mode and does not attempt signed
DWR4/DMR1 provider packaging:

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```

Use `-BuildCertifiedProviderPackages` only when optional certified service
images and a signing key are present. Use `-RequireCertifiedProviderPackages`
only for a release gate that must fail when those packages cannot be emitted.

The runtime image is committed transactionally only after zero unresolved ELF
dependencies, zero path collisions, zero incompatible shared-ABI providers,
successful loader verification, and successful mandatory staged-root smoke
tests. Smoke execution uses a private mount/PID namespace with private procfs,
minimal devices, isolated shared memory, and disposable runtime state; the
namespace itself is integration-tested before the expensive WSL stage. See
`DEFENDEROS-0.61-DEFINITIVE-RUNTIME-COMPOSITION.md` for the complete report
inventory and certification workflow.

## Darling symlink and package-coherence preflight

The build validates the complete Darling symlink policy before the expensive
runtime composition phase. New, cached, and override roots are normalized in
one pass. The normalizer records deferred live-prefix bindings and prunes only
exactly authorized optional aliases whose expected providers are absent.

## Universal runtime export integrity

The universal runtime is built on the dedicated WSL ext4 filesystem, but it is consumed by the Windows build from `artifacts\universal-runtime\image`. The image is therefore exported through `build/Transfer-UniversalRuntimeImage.py`; generic rsync is not the integrity boundary for this directory.

The export verifies the complete source manifest, streams and hashes every file, rejects Windows case-insensitive collisions, commits the destination transactionally, and verifies the committed Windows-side image. The resulting report is written to:

`artifacts\reports\universal-runtime-transfer.json`

`Build-Everything.ps1` requires this report whenever it builds a new universal runtime and confirms that its manifest SHA-256 matches the image validated by `UniversalRuntimeIntegrity.ps1`.

## Portable case-insensitive directory namespace

Before the universal runtime is staged, Fusion OS now normalizes directory
components that differ only by case inside approved static-resource trees. For
example, `/usr/share/fonts/CMap` and `/usr/share/fonts/cmap` are transactionally
merged into one deterministic directory spelling before manifest generation.
Differing child resources are preserved in the portable-case vault; executable,
ELF, configuration, and unapproved directory collisions remain fatal. The
master build runs `build/Test-PortableDirectoryNamespace.py` before the
expensive runtime build.

## Win32/NTFS portable path namespace

Before the universal runtime leaves ext4, the planner validates every path
component against the Win32 namespace contract. Approved inert resource names
that Windows cannot represent are reversibly escaped (`:` becomes `~3A`). DOS
device names, trailing dots/spaces, forbidden characters, control characters,
and overlong components are covered. Executable, library, and configuration
paths remain fail-closed. The master build runs
`build/Test-WindowsPortablePathNamespace.py` before the expensive runtime
composition phase.

### Darling manpage permission normalization

The Windows portable-path preflight recognizes inert files in nested
`share/man`, `share/doc`, and `share/info` trees even when an upstream package
incorrectly marks them executable. Executable signatures remain prohibited.
Reversibly renamed documentation is staged without execute bits, and the
original/normalized modes are included in runtime provenance.

## Optional A/V runtime and firmware production stages

The complete build now enables the restricted A/V runtime and a validated
firmware profile before compiling Defender.Kernel and Defender.Boot.

- `CONFIG\av-runtime.lock.json` pins the official FFmpeg source archive.
- `build\Build-OptionalAvRuntime.ps1` caches, builds, validates, and reuses the
  static-PIE decoder provider.
- `build\Build-FirmwareProfile.ps1` generates the default QEMU zero-payload
  catalog or a signed physical-hardware catalog.
- Generated media, runtime-firmware, and early-microcode trust pins are compiled
  into the kernel/boot loader.
- VHDX and ISO staging verify and attest the payload bytes.

The default build requires no physical firmware inputs:

```powershell
.\build\Build-Everything.ps1 -Configuration Release -NoRunQemu
```

For a physical profile, supply a completed profile, source directory, signing
certificate, and private key. See `OPTIONAL-AV-FIRMWARE-IMPLEMENTATION.md` for
the complete contract and resume commands.
