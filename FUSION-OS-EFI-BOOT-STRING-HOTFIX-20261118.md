# FUSION OS v0.62 — EFI Boot NativeAOT String-Indexer Compiler Hotfix

## Observed result (user's November 18, 2026 log)

- `Defender.Kernel` **completed NativeAOT publish successfully**, with **0 warnings and 0 errors**; the DKI package was created.
- `Defender.Boot` then failed during the C# compilation stage with **CS0021**, `src/Defender.Boot/KernelLoader.cs(464,49)`, due to indexing a `string` using `[]`.
- The failure occurred before the EFI bootloader was successfully published. The log does not demonstrate ISO completion, UEFI boot or OS installation.

## Root cause

`src/Defender.Boot/DefenderBoot.cs` supplies a deliberately minimal `System.String` type because the EFI application uses `<NoStdLib>true</NoStdLib>` and `<IlcSystemModule>DefenderBoot</IlcSystemModule>`. The string has a `Length` member but does **not** declare the normal `this[int]` indexer. The `MODE=INSTALL` reader in `KernelLoader.cs` attempted `expected[j]`, which is not legal for this freestanding `System.String`.

## Corrective implementation

`src/Defender.Boot/KernelLoader.cs` now pins the ASCII literal as a `char*` using `fixed (char* expectedChars = expected)` and compares `(byte)expectedChars[j]` against the bounded bytes read from EFI `BOOT.CFG`. This follows the already-working pattern used by the EFI file-path and firmware catalog readers. No managed String indexer, allocator, hosted CRT, or library dependency is introduced.

The implementation retains all existing fail-closed restrictions: read limit of 1024 bytes, validation of read status and length, matching only a complete case-sensitive `MODE=INSTALL` record bounded by start/end of file or CR/LF, and a firmware file close on every successful open.

`build/Test-FusionCSharpTypes.ps1` now also rejects this specific freestanding string-indexing regression before expensive native publishing. It is an intentionally narrow source preflight, **not** a replacement for the C# compiler.

`build/Test-FusionBootStringIndex.py` adds nine host-only test cases covering the source contract, exact record matching, rejected malformed lines and the 1024-byte boundary.

## Apply without losing dependencies

Recommended: extract the guarded hotfix overlay into your **existing** `DefenderOS_v062_Phase6` project directory, preserving the folders in the ZIP. Replace matching files. Do not remove `.dotnet`, `artifacts/universal-runtime`, `ports/prebuilt`, downloaded packages, `bin`, `obj`, or existing signing keys. The legacy folder name can remain unchanged.

Then run from a Windows PowerShell terminal opened at the project root:

```powershell
.\build\Test-FusionCSharpTypes.ps1
```

To continue the complete build using the existing resume path:

```bat
BUILD-EVERYTHING.cmd
```

For the one-click ISO path:

```bat
BUILD-ISO-ONECLICK.cmd
```

The changed `Defender.Boot` source requires one bootloader recompilation. The previously completed kernel output is eligible for reuse if its source-based fingerprint and artifact integrity remain valid. The complete-build orchestrator may still regenerate short-lived ESP/publish staging directories; this does **not** require redownloading the validated 72,090-file universal runtime.

## Validation scope and limitations

- Verified the exact failing C# expression against the attached log and current source.
- Nine focused parser/source tests passed.
- Previously passing Phase 5–9 and ISO source-contract checks were rerun after the change.
- The test fixture binaries are shipped unchanged from the previously supplied archive.
- ZIP outputs are verified for file integrity and exact contained bytes.

**Not performed in this environment:** Windows C# compilation, NativeAOT EFI link, ISO generation, QEMU/UEFI boot, disk installation or actual Windows EXE guest execution. If the next NativeAOT compile reveals another independent issue, use the new error output to diagnose it; this patch is targeted at CS0021.
