# FUSION OS v0.62 — UEFI installer boot halt after `ExitBootServices`

## Reproduced source-level fault

The installer ISO writes `EFI/DEFENDER/BOOT.CFG` containing `MODE=INSTALL`.
`src/Defender.Boot/KernelLoader.cs` applies the *handoff-only* bit
`KernelFlagInstallerSession` (`1 << 5`) to `BootInfo.KernelFlags` before entering
the kernel. The kernel separately defines the same bit and uses it later to
enter the installer wizard. However, the previous `ValidateBootInfo` mask in
`src/Defender.Kernel/DefenderKernel.cs` omitted it. Thus the kernel rejected
normal installer boot metadata and reached `EmergencyHalt()` before initializing
the framebuffer console. UEFI's final text consequently remained on screen.

This is a confirmed deterministic source defect for installer-mode boot, not
conclusive evidence that no other boot defects exist.

## Fix

- Added a `KnownBootInfoFlags` allowlist **including installer bit 5**, while
  keeping flags that belong only to the signed kernel-package header forbidden
  there. `ValidateBootInfo` still rejects unknown flags and still requires
  `KernelFlagPreRelocatedImage`.
- Before a silent fail-stop, a structurally valid `BootInfo` now produces an
  early graphics error message (when the framebuffer is valid), plus `BI!` on
  QEMU debug port `0xE9`. Kernel successful entry/validation emits `K1` to the
  same port. These markers do not require UEFI services after handoff.
- Extended `build/Test-FusionCSharpTypes.ps1` to reject EFI/kernel installer-bit
  drift before NativeAOT compilation or the one-click ISO cache gate.
- Added `build/Test-FusionInstallerHandoff.py` with source/flag-contract checks.

No boot signatures, BootInfo layout fields, saved disks, downloads, signing
identities, VHDX, or universal runtime contents are changed.

## Apply to your existing tree

1. Extract `FusionOS_v062_UEFI_Installer_Handoff_HOTFIX_Overlay.zip` into the
   **root** of your existing project (currently named `DefenderOS_v062_Phase6`).
   Allow source-file replacement while keeping all `artifacts`, `.dotnet`, `bin`,
   `obj`, `ports/prebuilt`, `.cache` and WSL runtime data intact.
2. Optional source check: `python build/Test-FusionInstallerHandoff.py`.
3. Run `BUILD-ISO-ONECLICK.cmd`. Because `DefenderKernel.cs` changed, the
   content-addressed build stamp should invalidate **only the kernel/boot
   binary component**. No runtime redownload, destructive clean, or VHDX
   recreation is required. If you are using an old ISO, **rebuild it**: the
   ISO contains a stale compiled kernel until republished.
4. Attach the newly created ISO to a UEFI VM and boot it. If it still does not
   advance, collect QEMU `artifacts/reports/qemu-debugcon.log` plus
   `artifacts/reports/qemu-diagnostics.log` (when booted through the provided
   QEMU diagnostics workflow) or the new VM screenshot.

### Diagnostic interpretation

| Signal | Interpretation |
|---|---|
| `K1` | Kernel entry ran and accepted BootInfo; investigate later boot stages |
| `BI!` | Kernel was reached, but BootInfo validation still failed |
| Neither | Could be before kernel entry, such as final memory-map/ExitBootServices/handoff, or QEMU debugcon not configured |
| On-screen "FUSION OS - EARLY BOOT FAILURE" | BootInfo rejected before normal graphical logging initialized |

## Validation scope

The independent source-level installer-bit regression and prior Phase 5–9
contracts pass in the provided Linux test environment. The Windows .NET 7
NativeAOT toolchain, large-runtime ISO publish, UEFI VM boot, full installer,
and ext4 installer provider are **not** available for live acceptance tests
in this environment. No general Windows-application execution claims follow
from this fix.
