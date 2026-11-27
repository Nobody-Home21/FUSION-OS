# FUSION OS

**An experimental, independently developed x86-64 operating system written primarily in C# with NativeAOT, native boot components, native networking, graphical desktop, and multiple application-compatibility subsystems.**

> [!IMPORTANT]
> **Development / pre-production source — not a certified, fully installable, general-purpose OS release.** This repository is a Phase 12 source snapshot of **FUSION OS v0.62**. Source-level tests pass for selected subsystems, but a successful Windows NativeAOT build, actual boot, complete disk installation, working hardware networking, and arbitrary third-party application execution **have not been established by this snapshot**. Do not rely on it for production workloads or valuable data.

## Overview

FUSION OS is an ambitious freestanding OS project targeting UEFI x86-64 systems. Its source tree contains a bootloader, NativeAOT-oriented C# kernel, graphical desktop/shell, storage and networking stacks, installation infrastructure, security and system-management services, and compatibility-oriented components for several application ecosystems.

**Project identity:** FUSION OS is the user-facing name. Historical internal identifiers such as `Defender.*`, `DefenderKernel.dki`, and `EFI/DEFENDER` are intentionally preserved for compatibility and should not be mass-renamed.

## Current capabilities in source

| Area | Implemented source / integration | Qualification boundary |
|---|---|---|
| Boot and kernel | UEFI loader, NativeAOT-oriented x86-64 kernel, boot-info handoff, boot splash, PCI/device infrastructure | End-to-end boot not independently established here |
| Desktop | Graphical shell, taskbar, Explorer, settings/system surfaces, Fusion Longhorn Jade/Aurora/Graphite themes | UI/driver behavior still requires guest acceptance tests |
| File management | Explorer navigation, icon/list/details views, bounded file operations, rename/new-folder actions, Recycle Bin integration | Bounded directory enumeration and other filesystem limitations remain |
| Networking | Shared Ethernet, ARP, IPv4, ICMP, DHCP, DNS, UDP and TCP code; device-specific NIC drivers | Live guest DHCP/TCP/HTTPS not validated in this release |
| Native NIC support | PCI-ID-based boot-time selection of VirtIO-net, Intel E1000/E1000E, VMware VMXNET3, Realtek RTL8139/RTL8169, AMD PCnet variants | Exact PCI-ID subsets only; no universal NIC support or hot failover |
| Secure network transport | Pinned TLS provider/trust roots, EFI-to-kernel provider handoff, failure-closed verification paths | Real guest TLS handshake not verified; required CA bundle is absent from this archive |
| Installer/media | Windows/WSL build controller, EFI/ISO staging, signed payload manifests, one-click ISO workflows, optional SquashFS/Zstd compact-media candidate | Native certified disk writer/extraction integration incomplete; compact ISO must not be deployed as a production installer |
| Application compatibility | Source subsystems for Windows PE/Win32, Linux ELF, Android runtime packaging, and macOS/Darwin-related compatibility | **Not** a claim that arbitrary Windows/Linux/Android/macOS applications run successfully |
| Build integrations | Docker-free Windows/WSL build path, hashed dependency staging, QEMU/VMware/VirtualBox-related tooling | Full build needs the declared Windows toolchain, dependencies, and host-side validation |

The table describes code present in the archive, not independently demonstrated end-user compatibility.

## What's new in Phase 12

Phase 12 adds **PCI-driven automatic Ethernet-driver binding at boot**. The kernel scans Ethernet-class PCI functions, matches supported exact vendor/device IDs, starts one candidate at a time, prefers a driver with known carrier/link, and routes the selected interface through the existing networking stack. Unsupported devices are reported rather than incorrectly declared operational.

Supported *driver implementations in source* include:

| Adapter family | Supported PCI vendor/device IDs |
|---|---|
| VMware VMXNET3 | `15AD:07B0` |
| Intel E1000 / E1000E variants | `8086:100E`, `8086:100F`, `8086:10D3`, `8086:10EA`, `8086:153A` |
| VirtIO-net | `1AF4:1000`, `1AF4:1041` |
| Realtek RTL8139 | `10EC:8139` |
| Realtek RTL8169 (basic variant) | `10EC:8169` |
| AMD PCnet-PCI II / PCnet-FAST III | `1022:2000`, `1022:2001` |

**Not supported by this implementation:** most other Realtek, Intel, Broadcom, Mellanox, Wi-Fi, and USB Ethernet controllers; live multi-NIC operation, automatic post-boot NIC failover, VLANs, bonding, advanced offloads, and RSS/multiqueue. No Phase 12 NIC is marked as live-guest verified in the included milestone document.

See [`FUSION-OS-PHASE12-AUTOMATIC-NIC-DRIVERS.md`](FUSION-OS-PHASE12-AUTOMATIC-NIC-DRIVERS.md).

## Repository layout

```text
src/Defender.Boot/       UEFI boot components
src/Defender.Bios/       Firmware/boot support
src/Defender.Kernel/     Kernel, desktop, drivers, native runtime components
build/                   Windows/WSL builds, ISO creation, test utilities
ports/                   Ported and prebuilt runtime integrations
sdk/                     SDK-related source
assets/                  Branding and boot assets
templates/               Project templates
tests/                   Test fixtures and regression support
CONFIG/                  Build/runtime configuration samples
third_party/             Third-party integration content
FusionOS.sln             Solution alias
DefenderOS.sln           Compatibility solution
BUILD-EVERYTHING.cmd     Complete build entry point
BUILD-ISO-ONECLICK.cmd   Incremental ISO entry point
```

## Building from source

### Host requirements

The documented primary build environment is **64-bit Windows 10/11**, running elevated, with virtualization enabled and:

- Visual Studio 2022 Build Tools (C++ desktop workload, MSVC toolchain and Windows SDK).
- WSL 2 and the project's dedicated Ubuntu 26.04 x86-64 build distribution (the controller can provision it).
- The project's isolated .NET SDK/toolchain. `global.json` pins SDK `7.0.410` with roll-forward disabled; confirm its availability and suitability before attempting a new build.
- QEMU and EDK2/OVMF firmware for automatic VM launch (optional if using `-NoRunQemu`).
- At least **30 GB free** for the WSL environment and runtime/build assets, as stated in the build guide. Larger builds may need more.
- Internet access for the first dependency acquisition unless a complete verified offline cache exists.

**This ZIP is a source snapshot, not a complete self-contained distribution.** In particular, `ports/prebuilt/tls-runtime/roots.pem` is absent although the Phase 11 integration requires it and its integrity sidecar is present. Reuse only the correctly pinned bundle from your authorized existing build environment. Do not generate an unrelated bundle or disable TLS pin checks to force a build.

### Full build (PowerShell as Administrator)

Extract to a short path such as `C:\FusionOS`, then run:

```powershell
Set-Location 'C:\FusionOS'
Set-ExecutionPolicy -Scope Process Bypass -Force
.\build\Build-Everything.ps1 -Clean -RecreateVhdx -NoRunQemu
```

To build and attempt to start QEMU, omit `-NoRunQemu`. The first run may enable WSL and require a Windows restart; rerun the command afterward. `-RecreateVhdx` is **destructive to an existing FUSION OS first-boot disk image**—back it up first.

For dependency preparation only:

```powershell
.\build\Build-Everything.ps1 -DownloadDependenciesOnly
```

After a successful full build, incremental ISO packaging is available through:

```text
BUILD-ISO-ONECLICK.cmd
```

The normal installer ISO defaults to `artifacts/FUSION-OS-v062-installer.iso` and requires a previously staged universal-runtime payload. An ISO artifact existing on disk is **not** evidence of a completed or safe installation path.

For complete instructions, dependency verification, offline builds, troubleshooting, and logging, consult [`BUILD-EVERYTHING.md`](BUILD-EVERYTHING.md), [`INCREMENTAL-ISO-BUILD.md`](INCREMENTAL-ISO-BUILD.md), and [`NO-DOCKER-BUILD.md`](NO-DOCKER-BUILD.md).

### Experimental compact ISO

`BUILD-ISO-COMPACT.cmd` targets a SquashFS/Zstandard image, but the included Phase 10 notes identify missing guest extraction and certified disk-writing providers. **Do not treat the compact ISO as a production installer.** See [`FUSION-OS-PHASE10-COMPACT-ISO.md`](FUSION-OS-PHASE10-COMPACT-ISO.md).

## Tests and validation

Selected host-side tests can run from the repository root on a suitable machine with Python 3 and a C compiler:

```bash
python3 build/Test-FusionNicAutoBind.py
python3 build/Test-FusionVmxnet3DirectTls.py
python3 build/Test-FusionNetworkTlsBoot.py
```

**Verified against this uploaded Phase 12 snapshot:** all three commands passed in a Linux inspection environment (14, 12, and 11 tests respectively; 37 tests total). These are primarily source/ABI/contract checks and **do not perform** a NativeAOT kernel build or guest hardware test.

Other test launchers provided by the project include:

```bash
bash build/Verify-FusionOS.sh
bash build/Verify-FusionCompact.sh
```

These broader suites were not executed as part of this README preparation; check their prerequisites before use.

## Known limitations and release blockers

1. **No certified end-to-end installation.** The included project notes identify missing or incomplete guest-native certified filesystem writing and compressed runtime extraction.
2. **Guest validation is outstanding.** A successful NativeAOT compile/link, UEFI boot, storage I/O, installer run, desktop operation, NIC packet traffic and verified HTTPS require real VM/hardware testing.
3. **Networking is constrained.** Phase 12's NIC selection is boot-time only; live failover, multiple simultaneous NICs and advanced features are outside scope.
4. **Compatibility is partial.** Executable format loaders, APIs and packaged runtimes do not prove arbitrary Windows, Linux, Android or macOS application support.
5. **This snapshot lacks a required pinned CA bundle.** `roots.pem` is missing, so do not expect a clean independent TLS-integrated build without authorized build artifacts.
6. **Filesystem and shell gaps remain.** The internal audit reports bounded directory enumeration and other incomplete production-grade desktop/filesystem behaviors.
7. **Security/operational certification is open.** Secure Boot, hardware coverage, resilience, isolation, updates and performance have not been established through deployment qualification.

For underlying evidence, read [`DEFENDEROS_V062_DEEP_AUDIT_AND_MODERNIZATION.md`](DEFENDEROS_V062_DEEP_AUDIT_AND_MODERNIZATION.md) and the latest Phase 10–12 milestone notes.

## Security notes

This project uses various hash checks, pinned artifacts, and signed *installer payload manifests*. A signed manifest with a locally generated certificate is **not** equivalent to independently trusted code signing or UEFI Secure Boot. Do not bypass hash verification, private-key handling, TLS certificate validation or installer destructive-operation safeguards. Test only on disposable virtual disks and segregated networks until the necessary acceptance gates pass.

## Contributing and repository policy

Open issues with reproducible steps, hardware/VM configuration, test output, and relevant logs. Changes to boot ABI, PCI driver matching, DMA memory handling, filesystem mutation, package parsing, TLS trust or install-disk writes should include regression tests and explicit failure-path validation.

**Licensing:** No top-level license file was found in the supplied source archive. **Do not assume this repository is open-source licensed or that redistribution/derivative use is permitted.** The repository owner should select and add an appropriate license only after checking rights to all bundled third-party components.

## Documentation

- [Full build process](BUILD-EVERYTHING.md)
- [Phase 12: automatic NIC binding](FUSION-OS-PHASE12-AUTOMATIC-NIC-DRIVERS.md)
- [Phase 11: VMXNET3 and EFI TLS](FUSION-OS-PHASE11-VMXNET3-DIRECT-TLS.md)
- [Phase 10: compact ISO status](FUSION-OS-PHASE10-COMPACT-ISO.md)
- [Phase 9: native Windows core and desktop themes](FUSION-OS-PHASE9-WINDOWS-NATIVE-GLASS.md)
- [Deep source audit](DEFENDEROS_V062_DEEP_AUDIT_AND_MODERNIZATION.md)

---

**Release designation:** v0.62 / Phase 12 source snapshot · **Status:** experimental / not production certified.
