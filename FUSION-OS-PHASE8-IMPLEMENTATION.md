# FUSION OS v0.62 — Phase 8 branding and ISO splash integration

## Scope and deliverables

Phase 8 integrates the supplied FUSION OS ecosystem emblem and **OPERATING SYSTEMS** slogan into the real UEFI-to-kernel boot splash, propagates FUSION OS into visible operating-system and installation interfaces, and connects the splash to the unattended incremental ISO builder. This is a source update and offline staging validation; the Windows NativeAOT compiler and a booted VM are not available in the verification environment.

## One-click incremental ISO build

Double-click `BUILD-ISO-ONECLICK.cmd` inside your **existing, already populated** project directory. It calls `build/Invoke-OneClickIso.ps1` and then `build/Build-IsoFast.ps1` without interaction. Output defaults to:

- `artifacts/FUSION-OS-v062-installer.iso`
- `artifacts/FUSION-OS-v062-installer.iso.sha256`
- `artifacts/logs/oneclick-iso-YYYYMMDD-HHMMSS.log`

Automatic payload signing uses a local RSA-3072 self-signed certificate stored in `%LOCALAPPDATA%\FusionOS\Signing`. If a complete signing identity from the former product name exists, it is reused during migration instead of silently generating an incompatible key pair. Signing this manifest **is not UEFI Secure Boot signing** and does not establish an external trust anchor.

The ISO builder needs the existing universal-runtime payload at `artifacts/universal-runtime/image` for the full installer. The builder refuses to pretend a complete installer can be made without that payload. It preserves already downloaded dependencies, `bin/obj`, and valid NativeAOT outputs. Because this patch changes the bootloader and kernel sources, the first build after applying it may recompile those components once. Later splash-only updates do not invalidate the compiled NativeAOT source fingerprint.

## Splash integration chain

1. `assets/boot/FusionSplash.png` is the source preview, and `FusionSplash.dfs` is the boot-ready `DFSIMG01` (RGB565 1024x768) payload.
2. The `.dfs.sha256` is validated by both PowerShell (`Verify-FusionSplash.ps1`) and the Linux ISO builder (`New-DefenderBootableIso.sh`). Invalid checksums, format, dimensions and truncated data fail closed.
3. `Build-FirstBoot.ps1` stages the canonical splash into `artifacts/esp/EFI/DEFENDER/FusionSplash.dfs`. On a boot/kernel cache hit, `Build-IsoFast.ps1` refreshes this one resource atomically, without requiring NativeAOT compilation.
4. The ISO builder places the same bytes into `EFI/DEFENDER/FusionSplash.dfs`, `INSTALL/EFI/DEFENDER/FusionSplash.dfs`, and `INSTALL/FusionSplash.dfs`.
5. `mcopy` stores the splash inside the EFI FAT32 image. The builder **reads it back from that FAT image** and rejects mismatches before publishing the ISO.
6. The content-addressed `INSTALL/PAYLOAD.MANIFEST` includes the splash files, and the detached CMS signature is created and verified before ISO completion.
7. The UEFI loader prefers `\EFI\DEFENDER\FusionSplash.dfs`, and falls back to `\EFI\DEFENDER\DefenderSplash.dfs` only when the new path is absent on previously installed media. An invalid new file is not silently replaced with an old one.

## Visible rebrand

FUSION OS labels now cover the boot banner, runtime splash fallback, sign-in and setup windows, desktop shell and launcher, built-in apps, About/System Information, installer wizard, support/crash screens, device/partition/driver display strings, basic SDK tutorial labels, and host-side build commands. New project templates use `com.fusionos` package IDs. `FusionOS.sln` is an IDE-friendly solution alias; older project identifiers and solution names are retained for toolchain compatibility.

**Compatibility identifiers are not consumer branding.** Existing binaries, startup paths and persisted data use immutable or versioned identifiers such as `DefenderKernel.dki`, `EFI/DEFENDER`, `Defender.*` C# class/assembly names, `DEFENDER-...` config headers, and `defenderos-...` serialized schema IDs. These remain stable to preserve boot and recovery compatibility, existing package signatures, source compatibility and on-disk upgrades. Removing or renaming them requires a separately certified migration with dual-read support. They are not displayed as the new product's name.

## Installer limits

The ISO launch path and graphical installer screens remain present. A complete, certified ext4 filesystem-writing provider is **still required** to install to physical disks. This patch does not bypass installation safety checks, turn a preparatory wizard into a working disk installer, or establish that Windows applications execute successfully inside the guest. Source-level passing tests do not certify VM boot, UEFI media behavior, NativeAOT compilation or on-disk installs.

## Tests and expected outcomes

Run from the extracted project:

```sh
bash build/Verify-FusionOS.sh
```

This runs preexisting Phase 5/6/7 source and binary-fixture checks plus a new ISO-staging/branding regression. The latter runs the real shell staging/signing logic while substituting controlled `xorriso`/`mtools` test doubles. It verifies exact splash payload hashes, EFI-copy/readback invocation, detached CMS signing, stale-payload override, failure on tampered or malformed images, and preservation of an existing ISO on preflight failure. This is deliberately **not** a simulated claim of successful OS boot or an actual bootable ISO.

To validate end-to-end on your Windows build machine, run `BUILD-ISO-ONECLICK.cmd` and then boot the resulting ISO in a fresh UEFI VirtualBox or VMware VM. Confirm that the FUSION OS splash appears automatically before the installer wizard and that `Esc/F2` diagnostic overlay and `F8` recovery behavior still operate.

## Apply without losing caches

Extract `FusionOS_Phase8_Branding_OneClickISO_Overlay.zip` **over your existing Phase 7 source folder**, keeping existing `artifacts`, `bin`, `obj`, `.dotnet`, `.cache` and WSL distributions untouched. New canonical `FusionSplash.*` files supersede the legacy source artwork; the legacy image can remain harmlessly until you choose to archive it. Alternatively use the complete updated source archive for a new working copy, and reuse the caches from your established installation.
