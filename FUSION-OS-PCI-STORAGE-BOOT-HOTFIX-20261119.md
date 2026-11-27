# FUSION OS v0.62 — Installer PCI/storage boot panic repair

## Symptom

Kernel panic during `ACPI, INTERRUPT ROUTING, PCI, AND DEVICE INITIALIZATION`, operation `PROBING STORAGE CONTROLLER` (screen diagnostic `D26-SGS`). The panic was emitted after the UEFI handoff and after basic kernel memory/graphics initialization.

## Source-level root cause

`PlatformManager.Initialize` called `DefenderDriverService.Initialize`, which refused to return success unless `BlockDeviceManager.PrimaryReady` became true. This was applied **even for the installer ISO**. A VM with only an optical drive, a VM without a writable target disk, or a VM presenting a disk on an unsupported controller was stopped before showing setup.

The screenshot alone **does not prove whether a disk is absent, unsupported, or failed to initialize**. The original panic hid that distinction. ACPI/PCI enumeration had advanced far enough for a storage-driver startup attempt, but the actual transport failure requires VM evidence.

## Changes

- **Boot-mode-aware policy:** A verified EFI BootInfo `KernelFlagInstallerSession` (bit 5) is now passed into platform/device initialization. If the storage driver cannot register a primary disk, *installer mode only* continues to the read-only setup wizard.
- **Installed-system fail-closed:** Non-installer boot still rejects a missing boot-capable storage device. ACPI, PCI enumeration, MMIO mapping, device registration and service allocation failures remain fatal.
- **No invented disk:** When storage is absent, the block-device registry remains empty and `StorageStack` operates in a clearly marked ephemeral mode. Setup's disk validator returns `NoTargetDisk` and **cannot** write or erase a fictitious target.
- **Avoid duplicate failed-driver starts:** Installer degraded mode starts non-storage drivers without re-probing the failed storage controller.
- **Accurate diagnostics:** Report real PCI storage controller vendor, device, class/subclass, programming interface and driver state to the kernel console/debug stream. The panic reason identifies a missing controller, unsupported controller, or driver startup failure rather than incorrectly blaming all ACPI/PCI initialization.
- **UI explanation:** The target-disk page tells the operator to attach a writable VirtIO, SATA/AHCI, or NVMe disk and reboot.
- **Build preflight and source regression tests:** The existing read-only PowerShell preflight protects the installer-vs-installed mode contract, and `build/Test-FusionInstallerStorageBoot.py` has 11 contract checks.

## VM configuration required for practical testing

These are supported controller categories in the current source, not verified guarantees for every hardware model:

| Hypervisor | Recommended controller for a separate writable target disk | Avoid until driver support exists |
|---|---|---|
| VirtualBox | SATA / Intel AHCI, disk connected to a controller port | IDE-only or unrelated SCSI configuration |
| VMware | SATA/AHCI, or supported NVMe | PVSCSI and LSI Logic SAS/SCSI without a native FUSION OS driver |
| QEMU | VirtIO block (`virtio-blk-pci`) or AHCI/NVMe | Assuming a virtual DVD alone is the installer target |

Use a **separate writable virtual hard disk** (16 GiB or larger recommended), with the ISO mounted as an optical boot medium and UEFI enabled. Do not perform host-side disk formatting just to reach the installer.

On QEMU, use the debug console to capture the `[STORAGE-PCI]` lines and any `[VIRTIO]` failure codes. If the new build still stops, the complete panic description and those lines identify the next driver or platform defect.

## Build/apply

Unpack the small overlay onto the existing **FUSION OS Phase 10** source directory, replacing matching files while preserving the existing `artifacts`, `.dotnet`, `bin`, `obj`, runtime image, VHDX and signing keys. Run `BUILD-ISO-ONECLICK.cmd` again; the changed kernel source requires one new NativeAOT kernel publish, while unchanged payloads remain eligible for incremental reuse. Boot from the **new ISO**, not the older image.

## Verified versus not verified

- **Passed:** 11 targeted installer-storage source contracts; Phase 7 installer (29), Windows native PE (22), Phase 6 compatibility (41), VM profile checks (11), Phase 5 (23); Phase 9 native (47); installer handoff (13); NativeAOT historical fixes (10); incremental ISO (9); ISO zero-copy (7).
- **Not run:** Windows NativeAOT compile/link, actual VirtualBox/VMware/QEMU installer boot, attached-disk detection, and disk installation. This environment has no Windows C# NativeAOT toolchain or running UEFI VM.
- **Still incomplete:** A certified writable filesystem provider, complete optical ISO filesystem access after UEFI handoff, and certified SquashFS installer extraction. Reaching the wizard is **not** proof that the complete OS install works.

No storage safety check, signature check, or real disk-formatting gate is removed by this patch.
