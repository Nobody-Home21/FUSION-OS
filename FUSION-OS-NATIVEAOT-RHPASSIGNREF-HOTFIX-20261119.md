# FUSION OS v0.62 — freestanding NativeAOT `RhpAssignRef` linker repair

## Incident

The November 19, 2026, one-click ISO transcript reaches the `LinkNative` target and fails with:

```
DefenderKernel.obj : error LNK2001: unresolved external symbol RhpAssignRef
DefenderKernel.exe : fatal error LNK1120: 1 unresolved externals
```

The prerequisite checks, Roslyn compilation, and native-code generation completed. The kernel image did **not** link and a new ISO was **not** created by this run.

## Why this happened

The freestanding `Defender.Kernel` project has `<NoStdLib>true</NoStdLib>` and purposefully removes the hosted NativeAOT runtime and garbage collector at link. The previous storage-probing diagnostics introduced two mutable static `string` references: `PlatformManager.s_lastFailureReason` and `DefenderDriverService.s_storageFailureReason`. Assigning them at runtime can cause ILC/RyuJIT to emit its `RhpAssignRef` reference write barrier, which the freestanding link does not contain.

This patch fixes **the source design**, rather than providing a fake GC/write-barrier implementation. No GC heap, object allocator, remembered-set tracking, or artificial `RhpAssignRef` shim has been added. Such a shim would be unsafe if the OS later enables a collecting GC.

## Code changes

- `src/Defender.Kernel/DefenderKernel.cs`: replaces the mutable string field with a byte-sized `PlatformFailureCode`; preserves all existing panic messages as literals returned by `LastFailureReason`. Driver-specific error text is returned on demand from `DefenderDriverService.StorageFailureReason`.
- `src/Defender.Kernel/DeviceStorageManagement.cs`: replaces `s_storageFailureReason` with `StorageProbeFailureCode`, keeps exact PCI storage diagnostics and no-target-disk installer behavior.
- `build/Test-FusionCSharpTypes.ps1`: adds a read-only freestanding preflight that rejects static `string`/`object` reference **fields** before costly NativeAOT compilation. It intentionally allows `const` strings and expression-bodied message properties.
- `build/Test-FusionInstallerStorageBoot.py`: adapts existing storage/source behavior checks to the enum-based state without weakening installer no-target-disk safety.
- `build/Test-FusionNoGcWriteBarrier.py`: 12 dedicated regression checks for static fields, diagnostic fidelity, and correct boot-stage propagation.

No EFI bootloader, installer payload format, universal runtime, signing identity, or VM profile was modified. No build cache files are part of this update.

## Testing and limitations

Available local regression tests passed: dedicated freestanding NoGC tests (12), installer storage boot (11), installer flag handoff (13), previous NativeAOT error contracts (10), TLS guard (20), Phase 9 native compatibility (47), Windows PE fixture checks (22), Phase 7 installer (29), Phase 6 (41), VM profiles (11), Phase 5 (23), incremental ISO tests (9), and EFI string tests (9).

The tests are primarily source contracts and compiled PE fixtures. The current environment does **not** have the user's Windows .NET 7 NativeAOT toolchain, so this patch has **not** yet proven a successful Windows kernel link or UEFI boot. A successful link on the target machine is the acceptance gate.

## Install

1. Extract the hotfix overlay into the **existing FUSION OS source root** (`DefenderOS_v062_Phase6` remains the legacy folder name), preserving directory structure and replacing matching files.
2. Keep `.dotnet`, `artifacts`, `bin`, `obj`, universal-runtime files, and signing keys. Do not remove or reinstall them.
3. Optionally run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build\Test-FusionCSharpTypes.ps1` to validate the freestanding source.
4. Run `BUILD-ISO-ONECLICK.cmd` (or `BUILD-EVERYTHING.cmd` for the complete pipeline).

Only changed kernel inputs must be rebuilt; the unchanged native ABI shim and unrelated verified runtime components remain cache-eligible. The old ISO cannot contain this fix until the kernel links successfully and the new ISO is assembled.

If an additional `Rhp*` unresolved symbol appears on the next link, provide `artifacts\reports\DefenderKernel.NativeAOT.log` and the precise missing symbol. Do not resolve runtime helpers by inserting no-op functions or linking a hosted Windows GC into the freestanding kernel.
