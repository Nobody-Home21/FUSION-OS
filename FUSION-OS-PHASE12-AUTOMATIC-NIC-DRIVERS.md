# FUSION OS v0.62 — Phase 12: PCI-driven native Ethernet binding

## Purpose

Eliminate manual hypervisor adapter switching as an operating-system requirement. The FUSION OS kernel enumerates physical/virtual PCI Ethernet functions at boot, matches exact vendor/device IDs, attempts the corresponding native driver, selects a single successful interface, and connects that interface to the **existing** MAC/ARP/IPv4/DHCP/DNS/UDP/TCP networking implementation. NIC identification alone is never considered a working network connection.

## Implemented source

- `src/Defender.Kernel/VirtioNetRuntime.cs`: `NetworkDeviceRuntime` hardware inventory, exact-ID matching, link-aware boot selection, fallback when carrier is unavailable, selected-interface packet dispatch, diagnostic counters and PCI inventory. Existing VirtIO-net, E1000/E1000E, and VMware VMXNET3 implementations remain available without toggles.
- `src/Defender.Kernel/DefenderKernel.cs`: device-manager PCI-function start/stop APIs; generic PCI driver startup excludes network class 0x02 so unselected NICs are not activated by default.
- `src/Defender.Kernel/DeviceStorageManagement.cs`: exact-ID driver registrations, dedicated start/probe/stop functions, and `Standby` state for compatible but deliberately inactive NICs. Actual failed probes remain reported as failed.
- `src/Defender.Kernel/RealtekNicRuntime.cs`: new bounded RTL8139 port-I/O RX/TX DMA implementation and an initial RTL8169 PCI gigabit MMIO descriptor-based implementation. A matching PCI ID is necessary, not sufficient: device reset, register access, MAC validity, DMA allocation and ring startup must complete before a driver reports ready.
- `src/Defender.Kernel/AmdPcnetRuntime.cs`: AMD PCnet-PCI II / PCnet-FAST III polling driver using SWSTYLE=2, 32-bit DMA, 16-byte receive/transmit descriptors and the shared Ethernet stack.
- `src/Defender.Kernel/NetworkStack.cs` and shell status: report the chosen NIC and vendor/device inventory. Failed or unsupported devices are not misrepresented as functioning.
- `build/Create-DefenderVM.py`: new VMware profiles default to VMware-native VMXNET3; E1000/E1000E remain optional. Existing VM configuration is not changed.
- `build/Run-Qemu-Installer.ps1`: independent `-NetworkAdapter` choices for VirtIO-net, VMXNET3, E1000, E1000e, RTL8139 and PCnet; `Auto` supplies one NIC for a chosen VM profile, **not** a guest-driver toggle.

## Hardware support matrix (exact PCI matching)

| Device family | PCI ID | Driver implementation | Verified in a real guest? |
|---|---|---|---|
| VMware VMXNET3 | `15AD:07B0` | Existing Phase 11 native DMA/interrupt path; now auto-selected | **No** |
| Intel E1000 / E1000E (supported variants) | `8086:100E`, `100F`, `10D3`, `10EA`, `153A` | Existing driver; now auto-selected | **No** |
| VirtIO-net | `1AF4:1000`, `1041` | Existing modern/transitional driver; now auto-selected | **No** |
| Realtek RTL8139 | `10EC:8139` | **New** port-I/O, bounded RX ring and four-slot TX DMA | **No** |
| Realtek RTL8169 (basic PCI variant) | `10EC:8169` | **New** basic descriptor-based RX/TX DMA | **No** |
| AMD PCnet-PCI II / PCnet-FAST III | `1022:2000`, `2001` | **New** SWSTYLE=2 descriptor-based RX/TX DMA | **No** |
| Realtek RTL8168/8111, RTL8125/8126 | other IDs | Detected, not bound: requires revision-specific PHY/firmware handling | Not implemented |
| Intel IGB/I225/I226/IXGBE/ICE not listed above | other IDs | Detected, not bound | Not implemented |
| Broadcom BCM57xx/BCM57xxx, NVIDIA/Mellanox ConnectX | other IDs | Detected, not bound | Not implemented |
| Qualcomm/Atheros, Wi-Fi NICs, USB Ethernet adapters | variable | Driver family not included | Not implemented |

The driver catalog is intentionally **not** a promise of universal NIC compatibility. The new RTL8139/RTL8169/PCnet code has not yet been tested with actual device emulation, and could require register/layout or PHY corrections from live traces. Unsupported revisions are not handed to superficially similar drivers.

## Binding and safety

1. Enumerate Ethernet-class PCI functions (`class=02h, subclass=00h`).
2. Match exact vendor/device IDs. Unsupported PCI devices are logged but not initialized.
3. Ask the device manager to start one matching driver. Incomplete reset, inaccessible MMIO/I/O, untrusted DMA mapping, invalid MAC, or failed ring initialization causes a truthful failure and cleanup.
4. If a driver reports known, active link, select it. Otherwise, stop it and try other supported devices; if none have known carrier, retry the first usable device as a single fall-back interface.
5. Dispatch Ethernet TX/RX only to the selected NIC, preserving the shared networking stack and existing TLS security gates.
6. Expose active/inactive/unsupported PCI NICs in `ifconfig` and the Network UI. Compatible but deliberately unused devices show standby instead of failure.

Ring capacities are bounded, DMA pointers are checked (including 32-bit addressability where hardware requires it), receiver counts are validated, and over-capacity frames are discarded rather than passing a truncated Ethernet frame to the network stack. The new polling drivers use bounded timeouts and disable unhandled interrupts rather than claiming MSI support they do not implement.

## Deliberately outstanding

- **Live device validation**: real C# NativeAOT compilation/link, VMware/VirtualBox/QEMU boot, link, ARP, DHCP, DNS, TCP and HTTPS remain unverified. Static contract and C structure tests are not substitutes.
- **Live NIC hot failover** is not implemented. A cable, driver or hardware removal after boot cannot be switched to another adapter without rebuilding DHCP/ARP/TCP session state. The current selector is **boot-time automatic**, which is what removes manual E1000/VMXNET3 swapping.
- **Multiple simultaneous network interfaces**, VLAN tagging, advanced offloads, RSS/multiqueue, NIC bonding, power management, MSI for the three added drivers, and firmware management are outside this patch.
- The installer and compressed-runtime filesystem provider limitations from prior phases remain. This update is not a claim of a complete end-to-end installation.

## Local non-destructive validation

```text
python3 build/Test-FusionNicAutoBind.py
python3 build/Test-FusionVmxnet3DirectTls.py
python3 build/Test-FusionNetworkTlsBoot.py
python3 build/Test-VMwareVirtualBoxProfiles.py
python3 build/Test-Phase9FusionNative.py
```

`Test-FusionNicAutoBind.py` compiles a C ABI fixture and inspects source integration; it does not run DMA or networking in a guest. In VMware, keep the existing NIC type as-is, use `BUILD-ISO-ONECLICK.cmd` to rebuild the modified kernel, and boot the newly generated ISO. Confirm that PCI inventory, `ifconfig`, MAC, link, DHCP lease, DNS resolution, TCP traffic and a TLS-verified HTTPS request all succeed before treating a driver as working.
