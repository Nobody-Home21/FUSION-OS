# FUSION OS v0.62 — Phase 9: Windows Native Core and Longhorn Glass

This update extends the Phase 8 source while retaining the existing interactive FUSION OS desktop, boot splash, one-click ISO tool, ABI identifiers, signing configuration and reusable build caches.

## Native Windows execution fixes

- **Compiler contract:** the Win32 resolver/dispatcher referenced twelve missing `DefenderWin32Api` members. Their IDs (214–225) are appended without renumbering existing IDs 1–213. Added API IDs 226–233 also remain within the 256-thunk budget.
- **Win32 file I/O:** implemented `GetFileSizeEx` (validated eight-byte result and offset restoration), signed-64-bit `SetFilePointerEx`, `GetFileAttributesExA/W` (validated 36-byte structure and access checks), and `FILE_ATTRIBUTE_NORMAL` fallback.
- **Durability:** `FlushFileBuffers` now checks a real Win32 handle, VFS sync and the underlying device's hardware flush; returns `ERROR_NOT_SUPPORTED` when durable flush is unavailable instead of claiming success.
- **Heap/COM:** implemented `HeapSize`, `RtlSizeHeap`, `RtlReAllocateHeap` and `CoTaskMemRealloc`; corrected `CoTaskMemFree` to actually free live allocations. Invalid/freed pointers are rejected by the bounded allocator.
- **Win32 identity:** `GetComputerNameA/W` returns a valid computer name `FUSIONOS`, distinct from the user-facing product brand **FUSION OS**.

The existing PE32+ loader, IAT and DLL resolution, TLS start-up and first-party syscall path remain in place. This is a substantive runtime improvement, **not certification of arbitrary Windows applications**.

### Explicit limitations

The file namespace currently supports restricted ASCII DOS C: paths and synchronous regular-file I/O, not full UTF-16, NT object names, overlapped I/O, file locking, or delete sharing. FAT metadata exposes only 32-bit size and no real timestamps, so `GetFileAttributesEx` leaves FILETIME fields zero rather than inventing values. Real multithreaded scheduling/TEB parity, contended synchronization, CRT/UCRT startup, COM services and SEH/VEH remain substantial incomplete milestones. Actual Windows NativeAOT compilation, ISO creation and FUSION OS VM boot **were not possible in this authoring environment**.

## Original FUSION Longhorn-inspired shell

The **live renderer** now supports three related selectable themes: FUSION LONGHORN JADE (green/teal glass), FUSION LONGHORN AURORA (ocean-blue/cyan glass), and FUSION LONGHORN GRAPHITE (slate/silver/indigo glass). Their styles span the desktop backdrop, window chrome, menus, title bars, taskbar, tray, accent/border palette, original FUSION-globe Start button and beveled atlas-derived icon tiles. The sidebar retains real clickable Explorer, Control Panel and System Information shortcuts and reports actual network link state. None of these are static UI mockups or copied Microsoft assets.

The **FUSION GLASS (CYAN)** mouse pointer becomes the default for *fresh* profiles. All previous cursor schemes remain selectable, and the existing configuration persistence mechanism is retained. The Phase 8 FUSION OS boot image remains the canonical branded asset.

## Verification

Run `bash build/Verify-FusionOS.sh` from the project directory. This executes the established Phase 5/6/7 tests, the incremental ISO signing and staging regressions, and new `build/Test-Phase9FusionNative.py`. The new test makes 47 source/ABI checks and compiles an actual x64 PE32+ `WINFILE.EXE` with `clang-cl`/`lld-link`, then verifies its imports with `llvm-objdump` (KERNEL32, NTDLL, OLE32; new file, heap and task-memory functions). The compiled fixture is at `tests/native-compat/WINFILE.EXE`.

Passing these tests **does not mean `WINFILE.EXE` ran inside FUSION OS**. The ISO staging tests use controlled xorriso/mtools substitutes and do not create bootable media. Guest execution must still be qualified.

## Installation and next acceptance gate

Extract the overlay over the existing Phase 8 source, **retaining `artifacts`, `bin`, `obj`, `.cache`, downloaded dependencies and signing identities**. On a Windows build host, double-click `BUILD-ISO-ONECLICK.cmd`; the modified kernel needs one NativeAOT compilation, but unchanged dependencies remain reusable. Boot in a fresh VirtualBox/VMware UEFI VM; verify the FUSION splash, installer entry path, interactive shell, three theme selections, and cursor persistence. Run the included `WINFILE.EXE` in that guest and collect its exit code and diagnostic log (exit 0 expected). The certified ext4 disk installer writer remains a separate, unmet release gate. The one-click builder does not package the private signing key.

Compatibility-critical internal `Defender.*`, `EFI/DEFENDER` and ABI/file identifiers remain unchanged to preserve upgrade safety; user-facing branding is **FUSION OS**.
