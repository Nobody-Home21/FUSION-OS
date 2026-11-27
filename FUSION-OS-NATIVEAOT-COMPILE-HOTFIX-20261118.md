# FUSION OS v0.62 — NativeAOT CoreCompile correction (November 18, 2026)

## Scope

This patch addresses **all 12 distinct CoreCompile errors** visible in the supplied `build-everything-20261118-150719.log` and UTF-16 `DefenderKernel.NativeAOT.log`. It is based on the most recent FUSION OS v0.62 Phase 9 source with the preceding TLS-collision and browser-broker parser corrections. No generated binaries, cached dependencies, signing secrets, or runtime payloads are included.

## Changes

| Reported issue | Corrective change |
|---|---|
| `CS0212`, `BlockCowSnapshot.cs:71–72` | Pass pointers to stack-owned `BlockDeviceSnapshot` locals, then assign the resulting snapshots to `out` parameters; preserve device identity and capability checks. |
| `CS0165`, `DefenderWin32DynamicLibraryRuntime.cs:343` | Initialize `DefenderWin32Api` before conditional ordinal/name lookup; never generate a thunk for an unmapped API. |
| `CS0266`, `DefenderWin32FileApiRuntime.cs:402` | Emit an explicit ASCII byte for the normalized slash. |
| `CS0103` twice, `FileOperationsService.cs:76` | Use the existing `Kernel.CreateKernelWorker(...)` interface; the `PreemptiveScheduler` implementation is private to the kernel class. Keep the unmanaged worker callback and thread result contract unchanged. |
| `CS1503` twice, `DefenderKernel.cs:16509–16510` | Cast validated positive framebuffer geometry to the `ulong` accepted by `ConsoleWriteUnsigned`. |
| `CA2014`, `DefenderWin32Runtime.cs:627` | Allocate the 96-byte DLL-name scratch buffer once per import table, outside the descriptor loop. |
| `CA2014`, `FileJobJournal.cs:72` | Allocate the 40-byte journal path once, outside the enumeration and record loops. |
| `CA2014` twice, `FileOperationsService.cs:605–606` | Allocate source/target path buffers once per bounded recursive directory call, not for each child entry. |

`CA2014` was **fixed**, not disabled. No C# compiler or analyzer warnings are suppressed.

## Preserve existing work

The overlay contains project-relative files (`src/...`, `build/Test-FusionNativeAot12ErrorFix.py`, and this report). Extract it **over the existing project root**, preserving the directory structure and overwriting matching source files. Keep your existing `artifacts`, `.dotnet`, `bin`, `obj`, `ports/prebuilt`, WSL build distribution, universal runtime, and signing-key directories.

Run from the existing project root:

```powershell
# Optional read-only preflights; these do not restore dependencies or clean artifacts.
.\build\Test-FusionCSharpTypes.ps1
# Only if Python 3 is installed:
python .\build\Test-FusionNativeAot12ErrorFix.py
```

Then continue the established **one-click incremental build**:

```bat
BUILD-ISO-ONECLICK.cmd
```

Or use `BUILD-EVERYTHING.cmd` if you need the complete build workflow. The modified kernel **must compile once**; unchanged cached runtime sources and browser/downloader packages remain reusable. There is no need for `dotnet clean`, deleting `obj`, removing WSL, or redownloading the universal runtime.

## Validation performed here

- Confirmed **12 distinct compiler/analyzer error entries** in both supplied logs (`CS0212` ×2, `CS0165` ×1, `CS0266` ×1, `CS0103` ×2, `CS1503` ×2, `CA2014` ×4).
- `build/Test-FusionNativeAot12ErrorFix.py`: **10 tests passed**.
- Existing FUSION OS Win32 TLS type guard: **20 checks passed**.
- Phase 9 Windows-native/PE fixture checks: **47 passed**.
- Windows-native core/PE fixture checks: **22 passed**.
- Phase 7 installer contracts: **29 passed**.
- Phase 6 compatibility contracts: **41 passed**.
- Phase 5 source contracts and COW suite: **passed** (COW suite: 34).
- VirtualBox/VMware profiles: **11 passed**.
- Incremental ISO source checks: **9 passed**.
- Signed ISO staging tests and browser-broker syntax checks: **passed**.
- Kernel compatibility contract check: **15 passed** with required `--root`/`--output` arguments.

**Not verified in this environment:** actual Windows NativeAOT compilation, final PE linker output, complete ISO generation, UEFI boot, or live Windows EXE/DLL execution in FUSION OS. A new compilation can still expose additional issues not present in the supplied logs. Please supply the next NativeAOT log if that occurs.
