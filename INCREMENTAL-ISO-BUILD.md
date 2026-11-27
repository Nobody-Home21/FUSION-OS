> **18 November 2026 — WSL staging fix:** The default one-click ISO builder now maps the already verified universal runtime directly into the ISO instead of copying all 72,090 files into WSL `/tmp`. It first checks destination and temporary free space, runs an actual xorriso graft-merge smoke test, recomputes the signed manifest over the exact combined input files, and verifies critical files from the resulting ISO before publication. See `FUSION-OS-ISO-WSL-DISK-SPACE-REPAIR-20261118.md`. `-KeepStage` remains a deliberate full-copy diagnostic mode requiring additional disk space.

> **FUSION OS Phase 8 update:** `BUILD-ISO-ONECLICK.cmd` now automatically validates and stages `assets/boot/FusionSplash.dfs` into the signed ISO and EFI FAT image. The default ISO is `artifacts/FUSION-OS-v062-installer.iso`; local signing identities live under `%LOCALAPPDATA%\FusionOS\Signing` (with previous-identity reuse). See `FUSION-OS-PHASE8-IMPLEMENTATION.md`.

## Phase 7 — one-click ISO (recommended)

**Double-click `BUILD-ISO-ONECLICK.cmd`** in the existing source directory. No signer-file arguments or prompts are needed. The signing certificate/key are generated on the local Windows machine at first use and reused securely under `%LOCALAPPDATA%\DefenderOS\Signing`; the private key is never embedded in the ISO. Logs go to `artifacts\logs\oneclick-iso-*.log`. This mode requires the existing staged universal-runtime payload for a complete ISO, and preserves cached dependencies and compiled outputs. See `PHASE7_WINDOWS_NATIVE_INSTALLER_JADE.md` for the boot-installer and validation limitations.

---

# Fusion OS v0.62 — fixed NativeAOT syntax and resumable ISO builds

## What was broken

- `src/Defender.Kernel/DefenderKernel.cs:2021` encoded the apostrophe character incorrectly as `(byte)'\\''`. It is now the valid C# character literal `(byte)'\''`. The first syntax error caused cascading CS1003/CS1010/CS1012/CS1525 diagnostics.
- `BUILD-EVERYTHING.cmd` always passed `-Clean -RecreateVhdx`, invalidating compiled and downloaded work, and potentially removing an existing persistent disk. The launcher now defaults to `-Resume` **without** cleaning or recreating the VHDX.
- The browser broker script always deleted its `bin`/`obj` tree and forced a NuGet restore. These resets were removed; regular MSBuild incremental behavior is retained.
- Boot image native `.obj` files now reuse an exact source-content signature instead of being deleted on every invocation.

## Safest way to install this hotfix

Extract the patch overlay **on top of your original `DefenderOS_v062_Phase6` directory**, retaining these pre-existing directories:

- `artifacts/` (including the generated VHDX, runtime images, reports and compiled outputs)
- `.cache/` (downloaded runtime archives and source caches)
- `.dotnet/` (the pinned SDK)
- `src/**/bin/` and `src/**/obj/`, `tools/**/bin/` and `tools/**/obj/`
- The existing dedicated `DefenderOS-Build` WSL distribution

Do **not** delete or replace your working build tree with an empty new extraction: the distributed source ZIP intentionally does not contain the large downloaded or compiled caches. The overlay ZIP only modifies source/build scripts.

## Recommended fast ISO build

Open an appropriately provisioned Windows shell in the project root, with the pinned .NET SDK, Visual Studio x64 C++ tools, and the Fusion OS WSL distribution available. Supply your trusted **PEM** signing certificate and corresponding private key:

```bat
BUILD-ISO-FAST.cmd -PayloadSigningCert "C:\secure\release-signer.pem" -PayloadSigningKey "C:\secure\release-signer.key"
```

By default the ISO uses the already produced `artifacts\universal-runtime\image` payload, when valid, and writes:

```text
artifacts\DefenderOS-v062-installer.iso
artifacts\DefenderOS-v062-installer.iso.sha256
```

**How the incremental logic works:**

1. Verify SHA-256 of the boot/kernel source files and their previous compiled outputs against `artifacts\boot-kernel-build.stamp.json`.
2. If the stamp is valid, skip **all** .NET NativeAOT compile/restore, browser re-download, and kernel packaging; move directly to ISO assembly.
3. If the source changed, or outputs are absent/corrupted, rebuild the boot and kernel only using the existing dependency cache; reuse the browser broker when its own source and output hashes match.
4. Verify the available universal runtime from its integrity manifest without rebuilding Android, Darling, Wine, FFmpeg or the Fusion Basic payload.
5. Create a freshly signed ISO and verify its SHA-256, writing it atomically so that an assembly failure leaves the previous ISO intact.

**First run after applying this fix:** Because previous builds did not emit these new fingerprints, a one-time boot/kernel rebuild is expected. The invalid C# literal must be recompiled; it cannot safely be bypassed by using an older kernel binary. Subsequent runs with unchanged source will avoid NativeAOT entirely.

For a different payload root, specify `-PayloadDirectory "C:\path\to\INSTALL-tree"`. To force only the EFI/kernel recompile, add `-RebuildBinaries`.

For diagnostic ISO media **without** the universal runtime, explicitly add `-KernelOnlyIso`. This is not a complete OS installer. To retain the generated ISO staging tree, add `-KeepStage` (additional disk space required).

> **Signing and trust:** No release signing private key is included. `-PayloadSigningCert` and `-PayloadSigningKey` must be trusted by the intended boot/install verification configuration. The ISO packer verifies CMS signature integrity but does not automatically enroll a new signer as a trusted release authority. A signature created with an arbitrary self-signed certificate should not be treated as production-bootable. Pre-signed manifests may be reused only if the generated install tree matches exactly; changing the boot/kernel normally requires re-signing.

> **Completeness:** The default payload comes from the existing universal runtime image. Any additional A/V, TLS, Fusion Basic, or platform provider payloads required by a particular installer profile must be included in a properly prepared `-PayloadDirectory`. The ISO packaging command does not synthesize or rebuild those runtimes, and no boot test is implied.

## Full existing build, but with resume

The existing launcher now preserves caches by default:

```bat
BUILD-EVERYTHING.cmd -NoRunQemu
```

On `-Resume`, the main build attempts to reuse the fully validated universal runtime and compatible A/V and Fusion Basic artifacts. Rebuilds are triggered where the required artifacts or stamps cannot be verified. Existing VHDX data is updated transactionally rather than destroyed.

For a deliberate clean VHDX rebuild only:

```bat
BUILD-EVERYTHING.cmd -Clean -RecreateVhdx -NoRunQemu
```

**Warning:** Those flags intentionally discard persistent build/disk state. Do not use them for ordinary source edits or ISO regeneration.

## Cache validation and troubleshooting

- The boot/kernel build stamp is `artifacts\boot-kernel-build.stamp.json`.
- The browser broker stamp is `artifacts\browser-broker\browser-broker-build.stamp.json`.
- The Fusion Basic stamp is `artifacts\defender-basic\defender-basic-build.stamp.json`.
- Stamps are content-based and configuration-specific; changes invalidate only the relevant compiled stage. Missing/corrupt outputs are never accepted as cache hits.
- WSL ISO tooling (`xorriso`, `dosfstools`, `mtools`) is installed once if missing, not on every build. The EFI FAT32 image is sized from the actual boot payload; it is not fixed at 64 MiB.
- If boot or native compilation fails, consult `artifacts\reports\DefenderKernel.NativeAOT.log`. Do not delete the `obj/` or `artifacts/` caches to troubleshoot a C# syntax error.

## Validation limits

The supplied Linux analysis environment can run source/unit tests and shell syntax checks. It does **not** include the pinned Windows NativeAOT SDK, the MSVC x64 linker, PowerShell-on-Windows, or the Fusion OS WSL distribution. Therefore successful native publish, actual UEFI boot, VMware/VirtualBox boot, signed-ISO trust and full installer functionality must be validated on the intended Windows build host. This patch does not claim those tests have been completed.

## Phase 10 — optional compact SquashFS/Zstandard ISO

`BUILD-ISO-COMPACT.cmd` creates a separate signed compact candidate ISO with
`COMPAT-RUNTIME.SQFS` and a verified catalog. `BUILD-ISO-ONECLICK.cmd` continues
to use the existing full-directory media by default. The compressed runtime is
never duplicated under WSL `/tmp`; the final ISO is SHA-256 read back by direct
ISO9660 extents. The guest installer requires a certified compressed-runtime
provider before completing installation. See
`FUSION-OS-PHASE10-COMPACT-ISO.md` for the provider gate and limitations.
