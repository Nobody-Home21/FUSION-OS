# Fusion OS no-container-engine build — file-by-file manifest

## Root entry points and documentation

### `BUILD-EVERYTHING.cmd`
- Requires Administrator elevation.
- Verifies that `wsl.exe` is available.
- Runs the complete clean build through `build\Build-Everything.ps1`.
- Contains no container-engine checks or commands.

### `DOWNLOAD-DEPENDENCIES.cmd`
- Requires Administrator elevation because first-run WSL enablement and distribution import may require it.
- Runs the dependency-only WSL preparation path.
- Reuses verified caches on subsequent invocations.

### `DOWNLOAD-RUNTIME-DEPENDENCIES.cmd`
- Retained as a compatibility alias for `DOWNLOAD-DEPENDENCIES.cmd`.

### `BUILD-EVERYTHING.md`
- Documents the one-command Windows + WSL 2 workflow.
- Documents online, offline, clean, incremental, dependency-only, custom-root, and recovery modes.
- Removes all instructions requiring a container engine.

### `AUTOMATIC-DEPENDENCY-FIX.md`
- Replaces the obsolete mandatory `C:\RuntimeRoots\Android` and `C:\RuntimeRoots\Darling` requirement.
- Documents automatic WSL-native acquisition and materialization.

### `NO-DOCKER-BUILD.md`
- Defines the enforced no-container-engine build policy.
- Records the native WSL package and direct OCI HTTPS architecture.

## Windows orchestration

### `build\Build-Everything.ps1`
- Replaces the container image build/run workflow with a dedicated Ubuntu 26.04 WSL 2 build transaction.
- Creates or validates the WSL environment before runtime compilation.
- Acquires Android and Darling automatically when expert roots are not supplied.
- Builds runtime engines in the WSL-local ext4 filesystem and copies only validated outputs back to Windows.
- Continues through BrowserBroker, NativeAOT, VHDX construction, attestation, and optional QEMU boot.
- Adds dependency-only, offline, forced dependency refresh, forced WSL rebuild, and WSL bootstrap-control modes.
- Writes build records that explicitly assert `container_engine: false`.

### `build\Get-CompatibilityDependencies.ps1`
- Imports Canonical's Ubuntu 26.04 WSL image only after validating its SHA-256 against Canonical's published checksum list.
- Installs or validates the WSL toolchain.
- Downloads and validates the pinned Darling release only when a local Darling root is not supplied.
- Invokes the native WSL dependency materializer and validates the resulting immutable lock.
- Supports custom Android and Darling roots without unnecessary third-party downloads.

### `build\WSLBuildCommon.ps1`
- Provides bounded native-process execution, WSL command execution, path conversion, downloads, and distribution management.
- Enables WSL without installing an arbitrary default distribution.
- Imports only the dedicated `DefenderOS-Build` distribution.
- Verifies Ubuntu version, architecture, and WSL generation.
- Cleans a partially registered distribution after a failed import.

## Native WSL toolchain and runtime build

### `build\Bootstrap-WSLBuildEnvironment.sh`
- Installs the compiler, linker, build utilities, protocol services, Wine, Mono, .NET, CUPS, and related libraries directly with Ubuntu `apt`.
- Prevents package installation from starting network-facing daemons.
- Validates all required executables and service binaries.
- Emits a package-version and executable-SHA-256 toolchain lock.

### `build\Acquire-CompatibilityDependencies-WSL.sh`
- Materializes Android and Darling under `/opt/defender/runtime-roots`.
- Uses the direct OCI client and `umoci` for Android rather than a container engine.
- Safely handles WSL-native and Windows DrvFS runtime-root overrides.
- Generates provenance for local Darling overrides.
- Emits a dependency lock binding source identity, runtime roots, source records, and critical-file attestations.

### `build\Build-RuntimeEngines-WSL.sh`
- Copies source into `/opt/defender/build/source` so compilation runs on WSL's ext4 filesystem.
- Builds all protocol services and compatibility runtimes through the existing runtime controllers.
- Preserves certified externally supplied provider payloads.
- Copies generated runtime outputs back to Windows without attempting unsupported DrvFS ownership changes.
- Emits `artifacts\reports\wsl-runtime-build.json`.

## Direct Android OCI acquisition

### `build\Acquire-OciArtifact.py`
- Implements authenticated OCI Distribution HTTPS requests without a container engine.
- Resolves unqualified, tagged, and digest-pinned references.
- Selects exactly `linux/amd64` from a multi-platform index.
- Verifies the selected manifest, configuration, every compressed layer, media type, declared length, and SHA-256 digest.
- Writes a standards-compliant local OCI layout for `umoci`.
- Revalidates the complete cached closure in offline mode.
- Uses atomic writes, bounded retries, path controls, and size/count limits.

### `build\Extract-AndroidApex.py`
- Safely extracts APEX and CAPEX payloads.
- Rejects path traversal, malformed archives, unsupported filesystem objects, and unsafe links.
- Normalizes the Android runtime for staging.

### `build\Prepare-AndroidRuntimeRoot.sh`
- Normalizes ART, Bionic, Binder userspace, and required command entry points.
- Validates x86-64 executable identity.
- Writes Android source provenance.

## Darling runtime

### `build\Install-DarlingRuntime.py`
- Safely validates and extracts the pinned Darling Debian-package release.
- Accepts only `amd64` and architecture-independent packages.
- Does not execute package-maintainer scripts.
- Detects payload collisions and special filesystem objects.
- Writes source and package provenance.

## Runtime policy

### `ports\universal-runtime\vendor.lock.json`
- Declares the direct OCI and Darling release acquisition policies.
- Requires a no-container-engine build.
- Keeps runtime executable and path allowlists synchronized with staged payloads.

## Removed obsolete files

### `.dockerignore`
- Removed because there is no container build context.

### `build\runtime-engine-toolchain.Containerfile`
- Removed because Linux packages and build tools are installed directly in the dedicated WSL distribution.

## Universal runtime Windows documentation-mode correction

- `build/RuntimeComposition.py`: signature-aware documentation classification,
  permission sanitization, mode provenance, and non-duplicated diagnostics.
- `build/Test-WindowsPortablePathNamespace.py`: exact 1,617-file corpus-scale
  regression plus script, PE, and Mach-O rejection tests.
- Source policy gates and vendor lock now require documentation mode
  normalization for release builds.

## Runtime transfer self-test JSON correction

### `build/Test-UniversalRuntimeTransfer.py`
- Emits one strict JSON document on stdout.
- Sends human-readable test diagnostics to stderr.

### `build/Preflight-UniversalRuntimeComposition.sh`
- Requires every captured self-test report during atomic report publication.

### `build/Build-Everything.ps1`
- Requires all preflight self-test reports in the final runtime-analysis set.

### `build/Test-CompleteRuntimeComposition.ps1`
- Enforces the same complete report set for standalone qualification.

### Source-contract qualification
- Rejects removal of the transfer JSON schema or reintroduction of diagnostic
  text on stdout.

## Optional A/V and firmware production implementation

### Added

- `CONFIG\av-runtime.lock.json`: exact FFmpeg source/version/SHA-256 lock.
- `CONFIG\firmware-profiles\qemu.json`: attested zero-payload VM profile.
- `CONFIG\firmware-profiles\physical.example.json`: reviewed physical-profile template.
- `build\Build-OptionalAvRuntime.ps1`: Windows/WSL media-provider orchestration.
- `build\Build-FirmwareProfile.ps1`: profile-driven runtime/early-firmware orchestration.
- `build\AvRuntimeIntegrity.ps1`: media provenance, ABI, allowlist, license, and kernel-pin verification.
- `build\FirmwarePayloadIntegrity.ps1`: profile, payload, CMS artifact, boot-pin, and kernel-pin verification.
- `ports\scripts\Build-AvRuntimeFromLock.sh`: source acquisition/cache/extraction wrapper.
- `tools\build_firmware_profile.py`: transactional firmware catalog, CMS, and generated-pin builder.
- `src\Defender.Boot\FirmwareTrustPins.Generated.cs`: generated early-microcode root pin.
- `src\Defender.Kernel\FirmwarePayloadPins.Generated.cs`: generated runtime-firmware allowlist.
- `ports\prebuilt\firmware\FIRMWARE-CATALOG.json`: default validated QEMU catalog.
- `OPTIONAL-AV-FIRMWARE-IMPLEMENTATION.md`: operations and security guide.

### Modified

- Master, browser, first-boot, VHDX, installed-system, ISO, and attestation paths now stage and verify both payload classes.
- The WSL bootstrap installs the required source-extraction and signing tools.
- The FFmpeg builder emits a restricted static-PIE provider, license/notice evidence, and a kernel SHA-256 pin.
- The early microcode loader consumes only the generated root pin.
- The runtime firmware loader consumes only kernel-compiled filename/class/device/revision/SHA-256 authorization records.
