# Fusion OS Optional A/V and Firmware Production Implementation

## Result

The complete Fusion OS build now treats the optional media decoder and firmware
selection as first-class, reproducible build stages.

- The A/V stage downloads or consumes an explicitly supplied FFmpeg source
  archive, verifies the source lock, builds a restricted static-PIE decoder
  service, generates a kernel SHA-256 trust pin, validates the payload, and
  stages it into the installed image.
- The firmware stage always produces a validated profile catalog. The default
  `qemu` profile explicitly attests that no external firmware or host CPU
  microcode is required. Physical profiles require reviewed source hashes,
  redistribution evidence, device selectors, and an offline signing key for
  early microcode.

The two stages run before Defender.Kernel and Defender.Boot are compiled, so the
provider and firmware trust pins become part of the trusted binaries.

## Default complete build

```powershell
Set-Location C:\DefenderOS

.\build\Build-Everything.ps1 `
    -Configuration Release `
    -NoRunQemu
```

The default operation:

1. Uses `CONFIG\av-runtime.lock.json`.
2. Caches and verifies the pinned FFmpeg source archive.
3. Builds `ports\prebuilt\av-runtime\av_codecd.elf`.
4. Generates `src\Defender.Kernel\MediaProviderPins.Generated.cs`.
5. Builds the `qemu` firmware profile.
6. Generates an explicit zero-payload `FIRMWARE-CATALOG.json`.
7. Generates disabled boot and runtime firmware trust pins.
8. Compiles the boot loader and kernel after all generated trust sources exist.
9. Stages and attests the resulting payloads in the VHDX.

## A/V runtime contract

### Source lock

`CONFIG\av-runtime.lock.json` binds:

- FFmpeg version
- exact HTTPS source URL
- source archive filename
- SHA-256
- expected top-level source directory

The corresponding source can be supplied manually:

```powershell
.\build\Build-Everything.ps1 `
    -FFmpegSourceArchive 'D:\ApprovedSources\ffmpeg-8.1.2.tar.xz' `
    -NoRunQemu
```

Or cached without building the full OS:

```powershell
.\build\Build-Everything.ps1 -DownloadDependenciesOnly
```

Offline builds use the verified source cache:

```powershell
.\build\Build-Everything.ps1 -Offline -NoRunQemu
```

### Restricted decoder service

The FFmpeg build is decoder-only and demuxer-only. It disables:

- networking
- device access
- encoders
- muxers
- hardware acceleration
- command-line programs
- automatic external dependency discovery

The enabled media contract is:

- Containers: WAV, Ogg, WebM/Matroska, MOV/MP4
- Audio: PCM U8/S16, Vorbis, AAC
- Video: VP8, VP9, H.264
- Outputs: signed 16-bit interleaved PCM and BGRA8888 frames

The provider is built as x86-64 static PIE, checked for unsupported dynamic
requirements and writable-executable segments, assigned the Fusion OS ELF ABI
marker, hashed, and pinned into the kernel.

### A/V artifacts

```text
ports\prebuilt\av-runtime\av_codecd.elf
ports\prebuilt\av-runtime\av_codecd.elf.sha256
ports\prebuilt\av-runtime\av-runtime.json
ports\prebuilt\av-runtime\FFMPEG-LICENSE.txt
ports\prebuilt\av-runtime\THIRD-PARTY-NOTICES.txt
src\Defender.Kernel\MediaProviderPins.Generated.cs
```

The installed system receives the provider, manifest, checksum, license, and
notice. Installed-image attestation rehashes every staged file.

## Firmware profiles

### QEMU profile

The default profile is:

```text
CONFIG\firmware-profiles\qemu.json
```

QEMU does not receive unrelated physical-machine firmware. Instead, the build
produces a validated catalog asserting:

- platform: `qemu-x86_64`
- external firmware required: false
- runtime firmware files: zero
- early microcode entries: zero

This removes the ambiguous missing-firmware warning while preserving fail-closed
behavior.

### Physical hardware profile

Copy and complete:

```text
CONFIG\firmware-profiles\physical.example.json
```

Every runtime firmware item requires:

- source-relative path
- flat installed filename
- firmware class
- exact SHA-256
- redistribution license evidence
- provenance
- PCI vendor/device selector and minimum revision where applicable

Every early microcode item requires:

- CPU vendor
- CPU signature
- platform mask
- revision
- source-relative path
- EFI destination
- exact SHA-256
- redistribution license evidence
- provenance

Build a physical profile with:

```powershell
.\build\Build-Everything.ps1 `
    -FirmwareProfilePath 'C:\SecureBuildInputs\my-machine.json' `
    -FirmwareSourceDirectory 'C:\SecureBuildInputs\firmware-source' `
    -FirmwareSignerCertificate 'C:\SecureBuildInputs\firmware-signer.crt' `
    -FirmwareSignerKey 'C:\SecureBuildInputs\firmware-signer.key' `
    -NoRunQemu
```

The certificate and key must be supplied together. The private key is consumed
as an input and is never copied into the source tree, artifacts, VHDX, or ISO.

### Firmware trust model

Runtime firmware is not authorized by its mutable `.SHA` sidecar. The profile
builder generates:

```text
src\Defender.Kernel\FirmwarePayloadPins.Generated.cs
```

This source compiles the following into the kernel:

- approved installed filename
- firmware class
- device selectors
- minimum revision
- expected SHA-256

The runtime must satisfy the compiled allowlist before the payload is loaded.

Early CPU microcode uses:

```text
EFI\DEFENDER\FIRMWARE\CATALOG.BIN
EFI\DEFENDER\FIRMWARE\CATALOG.P7S
EFI\DEFENDER\FIRMWARE\ROOT.CER
src\Defender.Boot\FirmwareTrustPins.Generated.cs
```

The catalog is CMS-signed. The DER root certificate SHA-256 is compiled into the
boot loader, and the catalog plus every selected microcode file is hashed and
verified before application.

### Firmware artifacts

```text
ports\prebuilt\firmware\FIRMWARE-CATALOG.json
ports\prebuilt\firmware\<runtime-file>
ports\prebuilt\firmware\<runtime-file>.SHA
ports\prebuilt\firmware\EFI\DEFENDER\FIRMWARE\CATALOG.BIN
ports\prebuilt\firmware\EFI\DEFENDER\FIRMWARE\CATALOG.P7S
ports\prebuilt\firmware\EFI\DEFENDER\FIRMWARE\ROOT.CER
ports\prebuilt\firmware\EFI\DEFENDER\FIRMWARE\<microcode-files>
src\Defender.Boot\FirmwareTrustPins.Generated.cs
src\Defender.Kernel\FirmwarePayloadPins.Generated.cs
```

Only the artifacts selected by the active profile are created.

## Resume workflows

Build or reuse only the A/V provider:

```powershell
.\build\Build-OptionalAvRuntime.ps1 `
    -WslDistribution DefenderOS-Build `
    -Jobs 4
```

Build or reuse only the firmware profile:

```powershell
.\build\Build-FirmwareProfile.ps1 `
    -Profile qemu
```

Resume first-boot/kernel/VHDX generation after both payload stages succeed:

```powershell
.\build\Build-FirstBoot.ps1 `
    -Configuration Release `
    -BuildVhdx `
    -UniversalRuntimeDirectory 'C:\DefenderOS\artifacts\universal-runtime\image' `
    -DefenderBasicDirectory 'C:\DefenderOS\artifacts\defender-basic\image' `
    -AvRuntimeDirectory 'C:\DefenderOS\ports\prebuilt\av-runtime' `
    -FirmwareDirectory 'C:\DefenderOS\ports\prebuilt\firmware'
```

Do not use `-RecreateVhdx` when preserving the existing disk is required.

## Validation gates

Production builds validate the source lock, generated manifests, provider ABI,
provider and firmware hashes, generated kernel/boot pins, signing artifacts,
device selectors, VHDX staging, and installed-image attestation inline. Test-only
qualification programs are not included in the deliverable package.

## Operational boundaries

- Firmware redistribution rights remain the responsibility of the release
  owner. Placeholder or missing license/provenance evidence is rejected.
- A physical profile cannot silently fall back to QEMU behavior.
- Early microcode cannot be enabled without both a signer certificate and its
  private key.
- A/V source, build configuration, licensing evidence, provider bytes, and
  kernel pin are all part of the validation contract.
- Installed-image and ISO staging revalidate source paths and file hashes.
