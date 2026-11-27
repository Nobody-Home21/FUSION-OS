# FUSION OS v0.62 — Phase 10 compressed installer payload

## Goal and actual implementation status

This milestone adds a **real SquashFS v4/Zstandard build pipeline**, a signed
compressed payload catalog, source-to-image integrity enforcement, a no-duplicate-copy
xorriso integration, ISO byte readback, a host-side atomic extract-and-verify
utility, and a strict guest installation-provider ABI for both compressed and
uncompressed runtime trees.

**The compact ISO is an integration candidate, not yet an installer-certified
replacement for the normal ISO.** FUSION OS's native read-only SquashFS code
currently validates a superblock and exposes an inventory, **not** a live file
tree or Zstd decoder. The certified ext4/FAT installer/writer and the new
whole-runtime extraction provider are also not implemented and registered in
this release. The kernel refuses to mark such installation complete without
both trusted providers. Do not deploy a compact ISO as a production installer.

## Build commands

On Windows, from the existing project folder, run either:

- `BUILD-ISO-ONECLICK.cmd` — existing uncompressed, signed installer ISO path;
  **default kept for compatibility**; keeps existing build caches and signer
- `BUILD-ISO-COMPACT.cmd` — *explicitly selected* one-click SquashFS/Zstandard
  candidate. Prints a warning that the certified native extractor is missing.
- `BUILD-ISO-FAST.cmd -RuntimePayloadFormat SquashFs` — advanced compact variant.
- `BUILD-ISO-FAST.cmd -RuntimePayloadFormat Directory` — original directory variant.

The compressed candidate defaults to
`artifacts/FUSION-OS-v062-COMPACT-extractor-required.iso`. It does not overwrite
`artifacts/FUSION-OS-v062-installer.iso`.

Compact image and catalog are cached in `artifacts/compact-runtime/`:

- `COMPAT-RUNTIME.SQFS` — SquashFS v4, Zstandard level 15, 256 KiB blocks,
  deterministic filesystem creation timestamp
- `COMPAT-RUNTIME.CATALOG.json` — source manifest SHA-256, file inventory
  SHA-256, source filesystem-metadata SHA-256, compressed image SHA-256/size, original file count/size, format,
  compression settings, and installed-tree root

The ISO stores these as `INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS` and
`INSTALL/PACKAGES/COMPAT-RUNTIME.CATALOG.json`, alongside
`INSTALL/RUNTIME-PAYLOAD.MODE`. The **same complete-image SHA-256** enters
`INSTALL/PAYLOAD.MANIFEST`, which is signed as a detached CMS `.p7s` using
the existing locally managed signing identity. This is NOT Secure Boot and does
not turn an embedded self-signed certificate into an external trust anchor.

## Integrity and safety behavior

1. The existing Windows preflight verifies the entire 72,090-file runtime
   against its source manifest before producing install media. The compact
   builder independently checks source records, contents, SHA-256 hashes,
   extra files and forbidden symlinks.
2. `mksquashfs` uses its built-in identical-file deduplication and compresses
   data and filesystem metadata. It preserves the source tree, executable
   permission bits, directories, and normal inode properties; **no executable
   or system file is dropped** merely to save size.
3. A compressed cache hit requires matching input manifest/inventory, matching
   source permissions/ownership/timestamp fingerprint and an independently
   checked SquashFS file SHA-256. Invalid caches are rebuilt.
4. `unsquashfs -stat`, a compressed internal manifest read and a sample file
   round-trip are validated before publishing the new archive and catalog.
5. ISO staging **grafts the archive directly** from the existing cache. It
   never creates another multi-GB copy under WSL `/tmp`.
6. The installer overlay, archive SHA-256 and catalog are all included in the
   signed manifest. The final ISO is checked through direct ISO9660/Joliet
   sector reads for a bit-for-bit match, without a second multi-GB copy.
7. Existing ISO output is only replaced after full generation and readback.
   Changing only compression metadata does not force the NativeAOT kernel or
   verified universal runtime to redownload/rebuild.
8. The offline host `extract` command writes only into a new sibling staging
   directory, checks every extracted file against the runtime's manifest, and
   renames it into the destination only after full verification.

**No speculative pruning:** removing objects such as `.o` or `.so` by extension
would delete actual Android eBPF modules or shared libraries. The source
manifest and runtime capabilities therefore remain intact. True build-only
exclusions require a separately reviewed component lock + regenerated vendor
manifest; no such unverified exclusions were enabled.

## Host-side extraction and validation

From inside the existing WSL build distribution:

```bash
python3 build/FusionCompactPayload.py verify \
  --image artifacts/compact-runtime/COMPAT-RUNTIME.SQFS \
  --catalog artifacts/compact-runtime/COMPAT-RUNTIME.CATALOG.json \
  --source artifacts/universal-runtime/image

python3 build/FusionCompactPayload.py extract \
  --image artifacts/compact-runtime/COMPAT-RUNTIME.SQFS \
  --catalog artifacts/compact-runtime/COMPAT-RUNTIME.CATALOG.json \
  --destination artifacts/compact-runtime/verified-expanded
```

The destination must not exist. `extract` is an **offline verification tool**,
not the native disk-install wizard and not a device formatter. Use adequate
space for the expanded payload and run on trusted input only.

## Native installer provider interface

`FusionRuntimePayloadProviderRegistration` and the matching C
`fusion_runtime_payload_provider_v1` are separate from ext4 provider v3, so
its binary ABI remains unchanged. Callback formats:

- `0` — uncompressed `INSTALL` tree
- `1` — `INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS` with signed catalog

A future certified provider must implement and register all three callbacks:

- `VerifySignedSource` — **before destructive disk operations**; validate
  pinned-trust CMS signature, manifest entries, compressed bytes + catalog,
  full source file inventory and expanded capacity; return expanded byte count
- `InstallTree` — after ext4/FAT formatting and journaling, copy/extract **every
  runtime file** to the correct system directory with safe paths, ownership,
  modes and explicit error propagation
- `VerifyInstalledTree` — re-hash every installed file and the complete tree;
  refuse completion on mismatch, fail the transaction and roll back

Provider registration is bound to the already attested parent provider image
SHA-256. A source-only adapter checks callback presence but DOES NOT supply an
unimplemented ext4 writer or SquashFS/Zstd decoder. No success stubs exist.

On the FUSION OS installer summary screen, a compact image is labeled
`COMPACT RUNTIME: CERTIFIED EXTRACTOR REQUIRED` when the provider is absent.
The installer must not erase a target disk in that condition.

## Limits and acceptance gates

- The new compressed ISO has **not** been built from the user's 8.5 GB runtime
  here; the achieved compression ratio is therefore unknown. Its compact size
  is printed after an actual host build. Compression does not guarantee a
  particular final ISO size.
- Real `mksquashfs`, `unsquashfs`, `xorriso` and Windows PowerShell/NativeAOT
  execution are unavailable in this test container. The Python tests use
  controlled substitutes for those binaries and separately exercise ISO9660
  sector-read logic. A real WSL compact build is still required.
- The current guest source-file ABI uses 32-bit lengths. A compressed image
  4 GiB or larger is rejected rather than creating unreadable media; a
  verified segmented archive reader would be needed for larger images.
- End-to-end VM boot, a certified guest extraction provider, full native ext4
  installation and post-install runtime execution remain **open gates**.

## Tests

```bash
bash build/Verify-FusionCompact.sh
```

This runs the new compact builder and ISO tests, the existing staging and
NativeAOT source contracts, plus a compiled native C ABI test. Test doubles do
not substitute for an actual boot and disk installation.
