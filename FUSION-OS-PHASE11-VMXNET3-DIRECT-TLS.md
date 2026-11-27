# FUSION OS v0.62 — Phase 11: native VMXNET3 networking and direct EFI TLS

## Scope and security contract

Phase 11 introduces a first-party VMXNET3 revision-1/UPT-1 driver integrated with FUSION OS's existing ARP, DHCP, IPv4, ICMP, UDP, DNS and TCP stack, and a pre-`ExitBootServices` installer-media TLS source. The source includes real device rings and payload handling; it is **not** a simulated NIC or a bypass of TLS verification.

**Validation boundary:** The deliverable has been inspected and exercised with source, ABI and regression checks, but **not** compiled under Windows NativeAOT or boot-tested on actual VMware VMXNET3 hardware in the authoring environment. Treat it as a pre-production native implementation requiring guest acceptance testing. It does not implement the entire optional VMXNET3 multi-queue/RSS/TSO/offload feature matrix.

## VMXNET3 implementation

- VMware PCI `15AD:07B0` binds a real device driver in the PCI driver manager.
- BAR0 (pass-through) and BAR1 (device MMIO) must map and satisfy minimum sizes; memory and bus mastering are explicitly enabled.
- Rejects unimplemented device revisions and UPT versions; negotiates VMXNET3 revision 1 and UPT 1.
- Negotiates one TX and one RX queue with 64-element, 16-byte descriptor and completion rings; allocates coherent DMA buffers for TX and RX ring 0/1. MTU 1500 and checksum/offload-free packet flow.
- Obtains the device MAC address and detects link status; programs unicast, broadcast, and multicast receive filters; publishes actual DMA queue producer indices.
- Transfers actual Ethernet frames through the pre-existing `NetworkDeviceRuntime` send/receive/periodic polling entrypoints, allowing the OS network stack to handle DHCP, ARP, UDP, DNS, and TCP over the adapter.
- Handles TX and RX completion generations, bounded ring indexes, invalid fragments, RX error counters, and release/repost of receive buffers.
- Device error events fail-stop the affected device; recoverable link transitions are tracked with bounded periodic link polling.
- Optional PCI MSI route, with a polling fallback if MSI is not available. The interrupt handler performs minimal acknowledgment; packet parsing is deferred.
- Preserves the previous Intel E1000 and VirtIO-Net implementations as fallbacks. A driver failing initialization does not make the desktop panic or advertise a fake connected NIC.

**Not implemented or not verified:** VMXNET3 feature versions newer than rev1, multiqueue, RSS, jumbo frames, hardware packet offload, link- and traffic-heavy stress testing, suspend/resume, multi-CPU device concurrency, and live DMA/interrupt verification. A real VMware VM is needed for these acceptance gates.

Hardware interface facts independently checked against the publicly documented upstream VMXNET3 device ABI, e.g. `https://github.com/torvalds/linux/blob/master/drivers/net/vmxnet3/vmxnet3_defs.h` and `https://github.com/ipxe/ipxe/blob/master/src/drivers/net/vmxnet3.h`. FUSION OS code is a new implementation; no Linux or iPXE source was embedded or linked.

## Direct sealed TLS from the installer ISO

1. `Build-IsoFast.ps1` calls `Assert-DefenderTlsPayloadIntegrity` **before compilation**. The actual `tls_fetchd.elf` and `roots.pem` must match their SHA-256 sidecars and TLS runtime manifest; missing material fails clearly instead of producing apparently TLS-ready installation media.
2. The ISO script adds two files to the ISO9660 root and the FAT32 El Torito EFI boot image at exactly `SYSTEM/CODECS/TLSFETCH.ELF` and `CONFIG/CERTS/ROOTS.PEM`.
3. Both files are read back byte-for-byte from the FAT32 image and again from ISO9660. The signed installer manifest includes `INSTALL/SECURITY/EFI-TLS-PAYLOAD.MANIFEST` recording their exact pinned digests.
4. EFI loads these files into bounded `EfiLoaderData` allocations while boot services and the EFI FAT filesystem are available. BootInfo ABI v13 passes two addresses and lengths to the kernel; incomplete pairs are discarded. These loader-data pages survive UEFI ExitBootServices.
5. The kernel takes the boot-source buffers only when the complete pair is in bounds. The TLS provider is checked against compiled `TlsProviderPinsGenerated` and validated as the expected static-PIE ELF. The trusted PEM bundle is checked against `TrustedRootStoreGenerated` SHA-256, PEM structure, and exact certificate count.
6. If the EFI source is absent, the preexisting installed-volume source remains available. If the EFI source is present but invalid, the runtime does **not** silently substitute an unpinned provider.
7. HTTPS still requires a verified native provider and trust roots, cryptographic entropy, isolated service execution, real TLS 1.2/1.3 negotiation, certificate and hostname validation. No insecure plaintext or certificate-validation fallback was added.

### Required TLS payload files

The host build must contain the real, pre-pinned files at:

```text
ports/prebuilt/tls-runtime/tls_fetchd.elf
ports/prebuilt/tls-runtime/tls_fetchd.elf.sha256
ports/prebuilt/tls-runtime/roots.pem
ports/prebuilt/tls-runtime/roots.pem.sha256
ports/prebuilt/tls-runtime/tls-runtime.json
ports/prebuilt/tls-runtime/roots.manifest.json
```

**The source-only ZIP supplied for this development turn contains `tls_fetchd.elf`, signed metadata and hash sidecars but not the actual `roots.pem` bundle.** Preserve the verified copy from your existing Windows build environment. Do not replace it with an arbitrary CA bundle: the generated kernel pin and source hashes must agree. The existing build scripts already know how to stage validated runtime files when the original bundle is present.

## Build and VMware acceptance procedure

1. Apply the overlay to your existing Phase 10 source directory, leaving `artifacts/`, `.dotnet/`, `bin/`, `obj/`, signing keys and runtime downloads unchanged.
2. Check the six TLS files above, including `roots.pem`. Launch `BUILD-ISO-ONECLICK.cmd`. Both EFI and kernel must recompile because BootInfo ABI changes to v13; the universal runtime should still be eligible for cache reuse.
3. Shut down the VMware guest completely. To opt back into the VMXNET3 adapter for testing:

```powershell
.\build\Enable-FusionVmwareVmxnet3.ps1 -VmxPath 'C:\VMs\Fusion OS\Fusion OS.vmx' -InspectOnly
.\build\Enable-FusionVmwareVmxnet3.ps1 -VmxPath 'C:\VMs\Fusion OS\Fusion OS.vmx'
```

The script refuses to edit a locked VM, requires a known Intel E1000/E1000E source, changes only one NIC's `virtualDev` key, and creates a timestamped backup before atomic replacement. Restore E1000 with the existing `Repair-FusionVmwareNic.ps1` if VMXNET3 testing reveals a compatibility issue.

4. Boot the **new ISO** and inspect `[VMXNET3]` diagnostics. Validate PCI binding and MAC, link up, DHCP lease, ARP neighbor resolution, DNS queries, outbound TCP, HTTPS with a valid trusted site, and rejection of a bad/mismatched certificate. Check receiving and transmitting frames; include diagnostics if failures occur.
5. Repeat with NIC disconnected, DHCP missing, MSI absent, stale/replugged link, corrupted provider/roots in a *test ISO*, and the recovery path. Verify missing network does not crash the installer/desktop and bad TLS never becomes `ready`.

## Build/test evidence

- `gcc -std=c11 -Wall -Wextra -Werror -pedantic build/Test-FusionVmxnet3ABI.c` checks 16-byte descriptor layouts, 64-byte TX/RX queue configs, and 72-byte misc config offsets.
- `python3 build/Test-FusionVmxnet3DirectTls.py` checks loader/kernel BootInfo mirror, provider pins, ABI routing, signed ISO staging/readback, safety predicates and PCI binding.
- Existing selected Phase 5–10 and ISO regression scripts pass, with the old VMXNET3-probe-only contract updated to the new native-driver expectation.

**Not tested:** Live VMware networking, NativeAOT linking of this Phase 11 change, actual EFI boot, complete TLS handshake from the guest, or FAT32 El Torito readback using real xorriso/mtools (only source-contract and prior mock/staging checks). These must pass before declaring production readiness.
