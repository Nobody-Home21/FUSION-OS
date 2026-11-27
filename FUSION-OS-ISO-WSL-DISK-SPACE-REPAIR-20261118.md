# FUSION OS v0.62 — WSL ISO staging exhaustion repair

## Incident (18 November 2026)

**Input:** `oneclick-iso-20261118-185638.log`, 22,573 lines.

The one-click ISO orchestration accepted the cached NativeAOT kernel and EFI application, validated the 72,090-file universal runtime manifest, and reused the automatically managed payload-signing identity. The ISO creator then ran from approximately 18:56 to 19:54 without publishing a completed ISO. It emitted thousands of `cp: error writing '/tmp/tmp.../iso/INSTALL/...': No space left on device` failures, beginning while copying the compatibility-runtime tree.

**Root cause:** `build/New-DefenderBootableIso.sh` executed `cp -a "$payload_dir"/. "$stage/INSTALL/"` after `work=$(mktemp -d)`. This replicated the very large runtime under WSL `/tmp` even though the original was already available and verified in `artifacts/universal-runtime/image`. WSL storage capacity is separate from Windows volume capacity.

## Implementation

1. **Default full installer uses direct-source ISO grafts:** In the presence of a signing certificate and no explicit `--keep-stage`, the runtime is passed to xorriso via a `-graft-points` `INSTALL=<source>` input, followed by the small boot/installer overlay. No complete runtime copy is written into `/tmp`.
2. **Manifest integrity preserved:** `build/Compose-FusionIsoManifest.py` hashes source files in place and overlays the independent boot/firmware files into one lexically sorted signed manifest. The legacy SHA-256 line format is preserved. Source files are not modified.
3. **Fail-closed namespace checks:** Colliding source/overlay file paths, file/directory collisions, symlinks/special files, and stale input-side signature metadata are rejected before committing the ISO. Shared directories may merge.
4. **Real tool preflight:** Before traversing the runtime, a tiny xorriso ISO tests source/overlay directory grafting and verifies that both test files can be extracted unmodified. Unsupported xorriso behaviors fail early.
5. **Space checks:** Before staging, the builder checks *separately* the Windows ISO output drive and the WSL temporary filesystem, using measured runtime size, kernel size, and conservative slack. Insufficient space causes one actionable error instead of thousands of partial-copy errors.
6. **Post-authoring verification:** The generated ISO is reopened with xorriso; `PAYLOAD.MANIFEST`, `FusionSplash.dfs` and `DefenderKernel.dki` are extracted and compared byte-for-byte against the signed stage, and the universal runtime manifest is compared if present. EFI FAT32 splash readback, detached CMS verification, and atomic ISO/checksum publication remain intact.
7. **Opt-in diagnostic staging retained:** `--keep-stage` or a pre-signed payload without a private signing key uses the prior full-staging path, but now checks temporary capacity before copying.

## Apply the overlay (safe, incremental)

Extract the ZIP **into the existing project root** (`DefenderOS_v062_Phase6` in the original directory naming), retaining its relative `build/` paths. Replace matching source/build files only. Do not clear `artifacts/`, `.dotnet/`, `bin/`, `obj/`, the verified universal runtime, the signing identity, the VHDX, or the WSL distribution.

Run `BUILD-ISO-ONECLICK.cmd`. Since `BuildCacheFingerprint.ps1` does not fingerprint the ISO builder as a boot/kernel source input, this build-only change should retain the verified NativeAOT boot/kernel cache if unchanged.

If the ISO destination drive itself has insufficient space, run the automated-signing fast builder with an alternate destination, for example:

```bat
BUILD-ISO-FAST.cmd -OutputIso "D:\FUSION-OS\FUSION-OS-v062-installer.iso"
```

The builder will report required and available byte counts without deleting the existing runtime.

## Validation

- `bash -n build/New-DefenderBootableIso.sh` — passed.
- `python3 build/Test-FusionIsoStaging.py` — passed (including no-copy graft invocation, signed-manifest contents, collision rejection, splash tampering, and disk preflight).
- `python3 build/Test-FusionIsoZeroCopy.py` — seven passing checks for hashing, source preservation, missing/conflicting namespace safety, and symlink/signature handling.
- `python3 build/Test-IncrementalIsoSource.py` — nine passing checks.
- `bash build/Verify-Phase7.sh` — passed the Phase 7, native PE fixture, Phase 6, VM profile, and COW/IPC/source-contract suites.

**Limits:** The container lacks the production `xorriso`/`mtools` binaries and the Windows/WSL host, so the scripted ISO end-to-end test uses authoring-tool substitutes. This update has *not* produced or booted a genuine ISO; its native xorriso graft preflight will execute on the next Windows/WSL build. If the total ISO size exceeds the free capacity of the destination volume, an alternate output drive remains necessary. This is a packaging fix, not an expansion of Windows application compatibility or an installer filesystem-provider certification.
