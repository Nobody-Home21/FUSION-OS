# FUSION OS v0.62 Phase 9 — NativeAOT TLS collision hotfix

## Failure repaired

The Windows NativeAOT kernel compilation stopped at `CoreCompile` with:

- `CS0101` — `DefenderWin32TlsStorage` already exists in the global namespace.
- `CS0579` — duplicate `StructLayout` attribute on the colliding type declaration.

This is a **source declaration collision**, not an SDK restore, object-file, NuGet, or browser dependency problem.

## What changed

`src/Defender.Kernel/DefenderWin32SynchronizationRuntime.cs` previously defined `DefenderWin32TlsStorage`, the same global type name used by `DefenderWin32TlsRuntime.cs`. Those are different storage allocations with different record structures. The Win32 API slot store is now **`DefenderWin32ApiTlsStorage`**; its instance reference was updated correspondingly.

The callback/PE-loader store in `DefenderWin32TlsRuntime.cs` was intentionally **not** renamed or merged. It retains its 520-byte record stride. The Win32 `TlsAlloc`/`TlsFree`/`TlsGetValue`/`TlsSetValue` allocation uses a separate 544-byte stride.

The Win32 TLS allocation limit now follows `UserProcessLimits.MaximumProcesses` (128) instead of a hard-coded 32, matching the kernel's declared process-table capacity. This **does not implement Windows multithreading**; the synchronization runtime still rejects unsupported secondary Windows threads.

The new read-only `build/Test-FusionCSharpTypes.ps1` rejects duplicate file-scope C# type declarations (while allowing intended `partial` types) in the freestanding kernel and boot projects. It is invoked before expensive build work by:

- `build/Test-FusionPowerShellSyntax.ps1` (used by both `.cmd` launchers);
- `build/Build-Everything.ps1`;
- `build/Build-IsoFast.ps1`;
- `build/Build-FirstBoot.ps1`.

This is a **targeted early source guard**, not a substitute for Roslyn/NativeAOT compilation.

## Apply without losing build investment

1. Keep the existing FUSION OS project directory, even if its folder is still named `DefenderOS_v062_Phase6`.
2. Extract the **Guarded Hotfix Overlay ZIP** into that directory, preserving relative paths and replacing matching source files. Back up any locally customized matching files first.
3. **Do not delete** `artifacts/`, `.cache/`, `.dotnet/`, `ports/prebuilt/`, `bin/`, or `obj/`. Do **not** run `dotnet clean` or pass `-Clean -RecreateVhdx`.
4. Optionally validate from PowerShell:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build\Test-FusionCSharpTypes.ps1
   ```

5. Double-click `BUILD-ISO-ONECLICK.cmd` to resume the cached, automatically signed ISO workflow. Alternatively use the existing non-destructive `BUILD-EVERYTHING.cmd` full build.

Because the kernel's C# source changed, **the kernel itself must be recompiled once**. Unchanged dependencies, prebuilt runtime providers, downloads, and other verified cached outputs remain reusable according to the existing build-stamp logic.

## Offline validation performed

- 20 targeted TLS structure, ownership, dispatch, and preflight source checks: **PASS**.
- Phase 9 native/PE source contracts: **47 PASS**.
- Windows-native core contracts/PE fixtures: **22 PASS**.
- Phase 7 native/installer contracts: **29 PASS**.
- Phase 6 compatibility: **41 PASS**.
- VMware/VirtualBox profile unit tests: **11 PASS**.
- Phase 5 source contracts: **23 PASS**.
- Incremental ISO source tests: **9 PASS**.
- Browser-broker syntax hotfix checks: **5 PASS**.
- Signed ISO/splash staging checks with test substitutes: **PASS**.

### Not yet verified

A Windows-hosted PowerShell AST invocation, Windows .NET 7 NativeAOT compilation, full ISO assembly, UEFI boot, and actual in-guest PE execution **were not available in this Linux validation environment**. The patch directly resolves the two displayed duplicate-type compiler errors, but only a fresh host build can establish whether any further compiler/linker errors remain.
