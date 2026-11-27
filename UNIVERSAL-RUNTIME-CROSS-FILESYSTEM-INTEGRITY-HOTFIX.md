# Fusion OS universal runtime cross-filesystem integrity correction

## Reported failure

The WSL runtime build completed composition and produced a signed runtime manifest, but the subsequent Windows-side validation reported a different length for:

`SYSTEM/RUNTIME/LINUX/product/media/audio/notifications/Arcturus.ogg`

## Root cause

The runtime image was generated on the dedicated WSL ext4 filesystem and then exported into the Windows source tree with a generic `rsync -a` operation. The manifest was authoritative, but the export boundary did not independently verify every destination file before the Windows build consumed it. A truncated, stale, or otherwise mismatched destination file was therefore discovered only later by `UniversalRuntimeIntegrity.ps1`.

The correction does not exempt `.ogg` files or weaken integrity checks. It replaces the export mechanism for the complete runtime image.

## Corrected integrity model

`build/Transfer-UniversalRuntimeImage.py` now performs a manifest-driven transaction:

1. Verify the complete source image against `runtime-manifest.json` and its SHA-256 sidecar.
2. Reject symlinks, non-regular files, unsafe paths, unmanifested files, and case-insensitive path collisions.
3. Stream each manifested file into a temporary destination file while calculating its length and SHA-256.
4. Verify that the source did not change while being read.
5. Atomically replace the temporary file and verify the destination file again.
6. Build the complete destination in a sibling transaction directory.
7. Reverify the source immediately before commit.
8. Verify the complete temporary destination.
9. Replace the previous Windows-side runtime directory transactionally.
10. Verify the committed destination and write `artifacts/reports/universal-runtime-transfer.json`.

The exporter retries an individual file up to three times when a destination write is incomplete. It never commits a partially copied image.

## Build integration

- `Stage-UniversalRuntimeRoot.py` verifies the completed manifest snapshot before committing the WSL image.
- `Build-RuntimeEngines-WSL.sh` excludes the runtime `image` directory from the generic rsync and exports it through the manifest-driven transfer tool.
- `Build-Everything.ps1` requires the transfer report and verifies that its manifest identity matches the Windows-side image.
- `UniversalRuntimeIntegrity.ps1` aggregates all file defects and reports expected and actual sizes and hashes instead of stopping at the first mismatch.

## Security boundary

The correction remains fail-closed. It does not regenerate a manifest around damaged files, ignore length mismatches, or copy an unmanifested file. The original manifest remains the source of truth across the ext4-to-DrvFs/NTFS boundary.
