# Fusion OS v0.62 — Windows-native PE32+ execution core

## Scope and certification

This patch strengthens the **first-party, x64 PE32+ kernel loader and Win32/NT DLL compatibility path**. It is **not** a Windows NT implementation and does not imply that commercial Windows programs, 32-bit executables, .NET desktop applications, installers, or arbitrary C++ binaries are supported. It does **not** rely on host Wine for the modified PE32+ path.

**Validation performed:** the existing Phase 5/6 source suites and an additional 22-contract offline suite that compiles and examines two real PE32+ images, `WINCORE.EXE` and `WINCORE.DLL`. **Not performed:** Windows NativeAOT kernel compilation, booting the patched ISO, or running these fixtures in the Fusion OS guest. Those are explicit remaining release gates.

## Changes implemented

### Loader and module resolution

* Distinct virtual built-in HMODULEs for KERNEL32, KERNELBASE, NTDLL, CRT, USER32, GDI32, graphics, and selected other DLLs. `GetModuleHandle`, `LoadLibrary`, and `GetProcAddress` preserve the requested module's identity; unknown exports no longer resolve to an unrelated system DLL.
* Separate API-set dispatch to KERNELBASE versus the Universal CRT rather than routing all contracts through the same provider.
* Strict bounded import and PE export reads. External PE exports resolve by the module's actual export directory, with recursion limits on forwarders.
* PE32+ delay-import descriptors are read and IAT entries are resolved **eagerly**. Windows-style lazy delay-load helper, unload and failure-hook behavior is not emulated.
* DLL static dependency attachment is ordered before the EXE's TLS callbacks and entry point. Runtime-loaded DLLs receive an attach thunk. Duplicate DLL TLS dispatch at process startup was removed. DllMain failure rollback and complete DLL_PROCESS_DETACH teardown are **not yet supported**.

### Win64 ABI and process bootstrap

* First-party syscall thunks preserve nonvolatile Win64 RDI/RSI (and RBX in the special LoadLibrary thunk); fifth/sixth stack arguments are read at the correct offsets after saving registers.
* The ring-3 initial stack provides 16-byte call alignment (`RSP mod 16 == 8` at entry) and a safe `ExitProcess(0)` return trampoline if the PE entry point returns. The boot/guest validation gate still applies.
* A skeletal Win64 **TEB** is mapped with stack bounds, client IDs, `GS:[0x30]` self, `GS:[0x60]` PEB, and `GS:[0x68]` last error. The kernel-owned transition sets the user GS base only for Windows-personality processes. It does not enable SWAPGS.
* A skeletal **PEB** and `RTL_USER_PROCESS_PARAMETERS` expose image base, loader pointer, process parameters, process heap, command line, environment, and initial module-linked-list entry. The dynamic DLL registry is **not yet integrated into the PEB loader lists**, and this is not a complete NTDLL/CRT process environment.

### Core DLL and heap services

* Added `GetModuleFileNameA/W`, `GetSystemInfo`, `GetNativeSystemInfo`, `GetFileType`, `GetEnvironmentVariableA/W`, `GetTempPathA/W`, `GetSystemDirectoryA/W`, `GetWindowsDirectoryA/W`, `GetCurrentDirectoryA/W`, `GetLogicalDrives`, `GetComputerNameA/W`, `GetProcessId`, and `RtlGetCurrentPeb`.
* The Win64 `STARTUPINFOA/W` initialization size is corrected to 104 bytes.
* `HeapAlloc`, `HeapFree`, `HeapReAlloc`, `RtlAllocateHeap`, `RtlFreeHeap`, `malloc`, `calloc`, `realloc`, and `free` use bounded, per-process allocation headers and validate pointers, reject double frees, preserve data on reallocation, and reuse freed blocks. The allocator has a fixed reservation and is **not** yet the full Windows LFH/segment heap.
* System path handling currently exposes an ASCII-only, C:-drive compatibility namespace. Full Unicode path normalization, NT object handles, ACP conversion, and actual Windows filesystem/registry semantics are still incomplete.

## Apply without losing compiled/downloaded dependencies

Use the **HOTFIX overlay ZIP** on top of your already-patched Fusion OS v0.62 Phase 6 directory. Back up source-controlled files first. The overlay carries source, tests, documentation and native test fixtures only; it does **not** contain a clean operation or replace your cached toolchains, downloads, `bin`, `obj`, or `artifacts` directories. It is layered on top of the previously supplied incremental ISO patch.

Existing commands remain:

```bat
BUILD-EVERYTHING.cmd -NoRunQemu
```

For ISO-only incremental assembly, use the existing documented `BUILD-ISO-FAST.cmd` with your permitted signing credentials (see `INCREMENTAL-ISO-BUILD.md`). **An updated kernel source fingerprint requires one kernel recompile; unchanged downloaded dependencies should not be re-fetched.** A new signed installer is only valid after successfully compiling it and testing the guest.

## Host test suite

With Python, `clang-cl`, `lld-link`, and `llvm-objdump` on the PATH:

```bash
python3 build/Test-WindowsNativeCore.py
sh build/Verify-Phase6.sh
```

The additional suite compiles a CRT-free Windows program and a dynamic DLL. The executable exercises module-scoped exports, environment/system metadata, PEB fields, heap allocation/reallocation, and DLL attach plus exports. The DLL's `DllMain(DLL_PROCESS_ATTACH)` changes a state flag that its export verifies. The host test inspects PE32+ import/export/relocation metadata; **it does not execute the Windows binary**.

## Guest execution acceptance gate (disposable VirtualBox/VMware VM)

1. First complete a Windows-host NativeAOT publish and resolve **all** C# compile/link errors. Verify ISO boot signature and its kernel/package identity. Do not claim the source tests are compile proof.
2. Copy `tests/native-compat/WINCORE.EXE` and `tests/native-compat/WINCORE.DLL` into the **same directory** on a disposable FAT32 test volume mounted in DefenderOS. Preserve the `WINCORE.DLL` spelling because filesystem case folding is not yet guaranteed.
3. Launch via Fusion OS's `win` shell command, following the same path form as in `DEFENDEROS_V062_PHASE6_IMPLEMENTATION.md`. The DLL must be discoverable alongside the EXE.
4. **Pass criteria:** the test exits with status 0, and no kernel page fault, bad IAT resolution, missing DLL export, or ABI corruption is recorded. A nonzero exit code identifies a specific check in `windows_native_core_smoke.c`; use debugger/serial logs to investigate.
5. Run the existing `win_smoke.exe` file test to catch regressions in open/read/write/seek/share-mode behavior. Capture boot logs, first exception RIP/CR2, loader import diagnostics and exit statuses. Repeat in VirtualBox and VMware.
6. Only then classify the tested **subset** as guest-validated. Never describe general Windows application compatibility as complete based on these fixtures alone.

## Unimplemented, high-priority work

* Full Windows NT loader semantics: complete API-set schemas, activation contexts/SxS manifests, PE security load config and TLS data/index handling, delay-load failure and unload hooks, DLL detach and DllMain return semantics, fully populated PEB loader lists.
* Real ntdll/KERNELBASE syscall semantics and broad kernel32/advapi/ole/comctl/user32/gdi32 export coverage, import-by-ordinal where versions define it, robust exceptions and SEH/unwind.
* Per-thread TEB/GS for Win32 CreateThread/ExitThread, synchronization primitives, waitable handles, events, timers, APC, threadpool, fibers and correct thread-local last errors.
* Accurate CRT/UCRT/VCRUNTIME startup, C++ exceptions, local static initialization, heap/locale/Unicode APIs, console/stdio, DLL runtime initialization and termination.
* Win32 NT object manager, overlapped file/network I/O, registry hive semantics, named pipes, sockets, COM/WinRT, window message dispatch, display drivers, DirectX and graphical toolkit integration.
* WOW64/PE32 x86, ARM64, .NET CLR, Windows service SCM parity, anti-cheat/driver/kernel-mode binaries are out of scope for this implementation.

**Release status:** source modified; host source contracts and PE object generation PASS; Windows NativeAOT compilation, actual Fusion OS guest runtime and arbitrary third-party app operation **UNVERIFIED**.
