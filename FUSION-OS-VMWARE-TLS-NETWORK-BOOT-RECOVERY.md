# FUSION OS v0.62 - VMware network / TLS desktop startup recovery

## Observed failure

Two separate screen photographs show boot panics at the desktop startup stage:

- `VERIFYING TLS 1.2/1.3 PROVIDER` -> `ALWAYS-ON TLS PROVIDER OR TRUSTED ROOT STORE INITIALIZATION FAILED`.
- `PREPARING FUSION DESKTOP` -> `ALWAYS-ON NETWORKING REQUIRES A BOUND ETHERNET ADAPTER`.

The VMware hardware configuration is set to **VMXNET3** (connected at power-on). The current kernel enumerates 15AD:07B0 through the Linux/VMware compatibility probe, but does **not** implement VMXNET3 packet transmit/receive. Native network backends available in this source are Intel E1000/E1000E and VirtIO-Net. PCI discovery is not equivalent to a working NIC driver.

The TLS provider is currently loaded from `SYSTEM/CODECS/TLSFETCH.ELF` and the root store from `CONFIG/CERTS/ROOTS.PEM` on `StorageStack`'s mounted installed-system FAT32 volume. Installer ISO EFI boot assets are not automatically mounted as that installed root. The bootloader's EFI splash handoff working correctly does not imply that the separate kernel file paths exist.

## Changes

1. The optional always-on network/TLS initialization gates cannot panic before the graphical shell starts. Missing/unsupported NIC, unavailable scheduler, provider file, trust bundle or entropy are accurately logged. The installer still reports missing disk or certified install provider at the appropriate step; the installed boot still requires its verified boot/root-disk invariants.
2. HTTPS **continues to fail closed** until the existing image SHA-256 pin, static PIE/ELF checks, verified Mozilla root bundle, cryptographic entropy, and isolated native service execution checks all succeed. There is no mock TLS provider, fabricated link, certificate bypass or implicit HTTP downgrade.
3. The boot diagnostics print the specific TLS availability stage and the root-store validation status without introducing mutable managed-reference fields into the freestanding NativeAOT kernel.
4. The Network control-panel app distinguishes a detected VMXNET3 PCI adapter with no native RX/TX implementation from a supported bound NIC. It advises switching the VM's adapter to E1000.
5. `build/Repair-FusionVmwareNic.ps1` optionally changes **one** VMX adapter type from `vmxnet3` to `e1000`, provided the VM is powered off and no `*.lck` files are present. A separately timestamped original `.vmx` backup is mandatory; other adapter/MAC/disk settings are preserved. The tool refuses ambiguous or unsupported configurations, supports `-InspectOnly`, and writes the updated file atomically.
6. The remaining `defender>` shell prompt strings were updated to `fusion>`.

## Apply and boot

Extract the patch archive into the existing FUSION OS source project, overwriting matching source files but **not** deleting `artifacts`, `.dotnet`, `obj`, `bin`, signed identities or universal-runtime caches.

Rebuild with:

```bat
BUILD-ISO-ONECLICK.cmd
```

Use the newly generated ISO (the older ISO still has the boot-panic logic). The kernel is expected to recompile because its source changed.

For actual VMware Ethernet operation, first **shut down (not suspend) the VM** and close VMware. From the project root in Windows PowerShell 5.1:

```powershell
.\build\Repair-FusionVmwareNic.ps1 -VmxPath 'C:\VMs\Fusion OS\Fusion OS.vmx' -InspectOnly
.\build\Repair-FusionVmwareNic.ps1 -VmxPath 'C:\VMs\Fusion OS\Fusion OS.vmx'
```

Replace the sample path with your real VM's `.vmx` location. If PowerShell blocks scripts, use `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...` **only for this trusted, inspected project script**.

Alternatively, while the VM is completely powered off, back up its `.vmx` and change only `ethernet0.virtualDev = "vmxnet3"` to `ethernet0.virtualDev = "e1000"`. Leave `ethernet0.present = "TRUE"` and `ethernet0.connectionType` as already configured.

The existing FUSION OS VMware VM generator already specifies `ethernet0.virtualDev = "e1000"` for new machines.

## Acceptance and remaining limitations

- The next boot should reach the desktop/installer with either a bound NIC or an **explicit offline state**, rather than either of these two boot panics. Actual graphical boot is not verified in the development container.
- A real Ethernet link, DHCP/static address, and packet transfer must still be validated after using E1000. A VMware VMXNET3 native driver is **not** delivered in this patch.
- HTTPS and secure updates remain unavailable unless their verified provider and trusted roots can be loaded from the installed FAT32 volume. A separate immutable, boot-media-sourced TLS handoff is not yet implemented, and installing from a compact ISO still requires the certified filesystem/runtime extraction provider.
- The Windows NativeAOT/UEFI toolchain and a VMware Workstation guest are unavailable in this development environment; tests are contract/source tests, not proof of successful native compile, TLS handshake, VM network traffic, or OS installation.

## Tests

```text
python build/Test-FusionNetworkTlsBoot.py
python build/Test-FusionInstallerStorageBoot.py
python build/Test-FusionNoGcWriteBarrier.py
python build/Test-Phase9FusionNative.py
bash build/Verify-Phase7.sh
```

After the next real boot, use the FUSION OS network panel and its console diagnostic command `vmcompat` for device identification and report any new failure details.
