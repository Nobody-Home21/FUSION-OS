# Fusion OS v0.62 Phase 7 — Native Windows, one-click ISO and Jade installer

## Deliverables and verification boundary

This source patch extends the existing Fusion OS PE32+ / Win64 execution path, adds a fully unattended **host-side build command**, introduces a boot-media-to-kernel install-session handoff, improves the graphical installation flow, and adds an **original Longhorn-era/Jade-inspired visual theme**. It preserves all existing runtime composition, VMware/VirtualBox, and incremental-build components.

**Not certified:** This delivery has not been compiled with the Windows NativeAOT toolchain or booted in a Fusion OS VM. The included EXE/DLL test fixtures have been compiled on the development host, but **have not run in a Fusion OS guest**. Actual disk installation is still blocked until the certified ext4 provider ABI v3 is implemented, cryptographically attested, and tested for interruption/rollback. Do not treat a welcome screen, button, source manifest, or self-signed certificate as evidence of a fully functional installation.

## 1. Build a signed ISO with one click

On an existing Windows Fusion OS v0.62 Phase 6 build host, apply the overlay to the source directory without deleting `artifacts`, the WSL distribution, downloaded dependencies, `bin`, `obj`, or other existing build outputs.

**Double-click:** `BUILD-ISO-ONECLICK.cmd`

This invokes `build/Invoke-OneClickIso.ps1` -> `build/Build-IsoFast.ps1` -> `build/New-DefenderBootableIso.sh` without interactive input. It performs a content-addressed reuse check on already built NativeAOT EFI/kernel outputs and reuses the staged universal runtime. It does not force `-Clean`, reset a VHDX, or redownload intact dependencies. It writes a transcript to `artifacts/logs/oneclick-iso-YYYYMMDD-HHMMSS.log` and publishes `artifacts/DefenderOS-v062-installer.iso` and its `.sha256` companion only after successful assembly.

Prerequisites: the configured WSL distribution `DefenderOS-Build`, the Windows .NET/NativeAOT compiler toolchain, and a *previously staged and validated* `artifacts/universal-runtime/image` payload for a full ISO. The required WSL ISO utilities and OpenSSL are provisioned if absent (requires working package repositories). With no runtime payload, the full installer build **fails with a clear error** rather than substituting a minimal kernel diagnostic ISO without notice. An optional explicit `-KernelOnlyIso` switch remains available on the advanced fast command for diagnostics.

### Local automatic signing identity

At first use, `build/Ensure-DefenderIsoSigner.ps1` generates a **per-user RSA-3072 self-signed X.509 certificate and a matching private key**, reuses them across builds, checks expiry and public/private key agreement, and applies Windows NTFS ACLs for the current user and SYSTEM only. Both files are stored outside the source tree in `%LOCALAPPDATA%\DefenderOS\Signing\` as `defenderos-iso-local.pem` and `defenderos-iso-local.key`.

The builder signs the installer payload manifest using detached SHA-256 CMS, verifies the resulting CMS signature before publishing, and includes **only the public certificate** as `INSTALL/SECURITY/ISO-SIGNER.CER`. The signing key is not copied into the ISO or source distribution. The advanced `BUILD-ISO-FAST.cmd -PayloadSigningCert ... -PayloadSigningKey ...` override continues to work.

**Trust limitation:** Locally generated self-signed identity authenticates the manifest *only relative to the expected certificate*. Distributing a public certificate inside the payload does **not** give it an external trust anchor, enroll a UEFI Secure Boot key, or satisfy a production code-signing/verified-boot policy. The certified install engine must pin a trusted certificate or CA out-of-band and verify every payload hash before writing a disk.

## 2. Boot into the graphical installer

When the ISO is booted via the UEFI EFI boot image, the EFI loader reads the bounded `\EFI\DEFENDER\BOOT.CFG`, matches an exact `MODE=INSTALL` line and forwards an `InstallerSession` bit in `BootInfo.KernelFlags`. The graphical desktop receives this bit, skips its normal existing-account login, opens the installer automatically, refuses to close it, and prevents launching other desktop applications. Ordinary installed OS boots have no installer bit and continue using the existing session/login experience.

The *existing graphical installer* includes pages for welcome, keyboard layout, time/date/time zone, account credentials, target disk, filesystem selection and a final review. It displays the detected partition/EFI/recovery layout and requires explicit destructive confirmation. The media probe checks `ISO9660/INSTALL/PAYLOAD.MANIFEST` and `.p7s` on the mounted read-only optical filesystem; it does not pretend the contents are verified merely because the files exist. The welcome page displays a clear blocked-provider warning when no certified installer writer is registered.

### Remaining installation blockers

- Full destructive installation depends on `CertifiedExt4InstallerRuntime.RegisterProvider()` and an **independent** signed/attested ext4 + FAT writer provider with validated flush, journaling, rollback, verification, and UEFI boot-entry installation.
- Production install needs validated CMS certificate trust, complete payload hashing, and robust ISO optical-media availability in VirtualBox/VMware during boot, not merely source file presence.
- A finished implementation requires actual VM disk imaging/install/reboot tests, including disk failure, power loss, corrupt payloads, rollback, and A/B boot selection.
- The current installer does not furnish full network provisioning, domain enrollment, drivers-on-demand, or Windows-application migration. These should not be advertised as working wizard features.

Do not disable the installer certification or disk safety gates to make the UI display `COMPLETED`.

## 3. Windows native execution improvements

The retained Phase 6 first-party runtime already provided x64 PE32+ image validation, imports and delay imports, relocated runtime DLL image loading, bounded forwarder resolution, built-in DLL-specific HMODULE and export mapping, PEB/TEB bootstrap, initial Win64 entry stack/GS setup, heap allocation/free/reallocation, process/environment APIs, and restricted DLL entry initialization.

Phase 7 adds the following **new, distinct runtime code**:

- `DefenderWin32SynchronizationRuntime.cs`: bounded per-process Win32 TLS storage with 64 reusable slot indices, zero-initialized reads, `TlsGetValue` last-error semantics, failed-index/error handling, process-exit cleanup and rejection of secondary Windows-thread access pending per-thread TEB/TLS implementation.
- Win64 `RTL_CRITICAL_SECTION` user-memory layout initialization, ownership and recursion tracking, `TryEnterCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`, `DeleteCriticalSection`, and the corresponding NTDLL `Rtl*CriticalSection` entry points. It checks user pointer mappings before reads/writes and refuses to claim a lock was acquired when a second thread holds it. **Contended blocking waits are not implemented.**
- Wiring of 10 new API dispatcher IDs (204–213) into `KERNEL32`/`KERNELBASE` and `NTDLL` provider-specific export lookup.
- A compiled, SDK-free x64 EXE fixture with imports for TLS allocation, storing/getting/clearing values, critical section recursive entry/exit, spin-count initialization, and NTDLL runtime initialization/deletion; generated PE DLL fixture preserves the existing DLL attach tests.

**Still unimplemented:** general Windows multi-thread execution/TEB allocation, real contended waits, full SEH/unwind/VEH, complete UCRT/vcruntime initialization, the Windows object/handle manager, COM activation, native USER32/GDI32 desktop parity and full DirectX. Kernel- or driver-mode .sys components are not automatically supported. These gaps remain blocking for general arbitrary Windows app compatibility.

## 4. Longhorn-era Jade presentation

The default theme is `LonghornJade`. The source includes its own teal/jade gradients, title/window/taskbar colors, original icon masks and recolored tiles, a desktop backdrop and a layered right-side panel. The graphical installer uses the same theme and auto-opens as a dedicated session when the EFI configuration indicates install media. These are **original assets** influenced by the Longhorn era; they are **not a pixel-identical reproduction of proprietary Windows Longhorn artwork, icons, shell, or animations**.

## 5. Reproducible offline sanity checks

On a Linux or WSL host with Python 3, clang-cl, lld-link, llvm-objdump and OpenSSL:

```sh
bash build/Verify-Phase7.sh
```

Tests include a temporary, throwaway OpenSSL certificate/CMS roundtrip and a negative tamper check (these test keys are discarded), syntax checking of the ISO script, the compiled PE32+ EXE/DLL fixtures, and the existing Phase 5/6 source and VM-profile contracts. They never issue actual disk writes.

**Mandatory next validation on the real build host:** execute one-click ISO build, confirm cache hit/miss behavior, inspect the generated `*.iso` and SHA-256, boot in both VirtualBox and VMware with UEFI, confirm the wizard is entered automatically and the install-source probe works, and then execute the Win64 `WINCORE.EXE` fixture with `WINCORE.DLL` from accessible mounted media. Separate certificate/chain- and ext4-provider certification are required before a successful installation can be declared.
