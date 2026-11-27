# Fusion OS Universal Runtime Portable Case Namespace — Permanent v2 Fix

## Failure class

The Android runtime root is composed on a case-sensitive ext4 filesystem but is later exported through Windows/NTFS and consumed by Fusion OS' case-insensitive storage layer. Android 16 media payloads contain multiple distinct Ogg resources whose names differ only by case, including:

- `Arcturus.ogg` / `arcturus.ogg`
- `Vega.ogg` / `vega.ogg`
- `ANDROMEDA.ogg` / `Andromeda.ogg`
- `CANISMAJOR.ogg` / `CanisMajor.ogg`
- `Hydra.ogg` / `hydra.ogg`
- `PERSEUS.ogg` / `Perseus.ogg`
- `URSAMINOR.ogg` / `UrsaMinor.ogg`

The payloads have different lengths and hashes. Treating them as byte-identical aliases is incorrect, while exporting both names directly is impossible on the portable destination namespace.

## Permanent model

Runtime composition now performs a complete portable-namespace projection before staging:

1. Every planned path is normalized with Unicode NFC and component-wise case folding.
2. Every collision group is classified before any file is removed or copied.
3. Byte-identical non-ELF aliases are deduplicated normally.
4. Differing payloads are accepted only when every candidate is an Android-root, non-ELF, valid Ogg resource under an approved Android audio tree.
5. A deterministic human-readable spelling remains at the original visible path. Mixed/title/camel case is preferred over all-uppercase, then lowercase spellings.
6. Every non-selected payload is copied into a content-addressed vault under `/usr/share/defender/portable-case-vault`.
7. Exact original spelling, selected path, vault path, length, SHA-256, and media type are recorded in `SYSTEM/RUNTIME/portable-case-map.json`, the runtime manifest, and analysis reports.
8. Executable, library, configuration, non-Android, non-Ogg, malformed Ogg, and unknown collisions remain fail-closed and are reported together.

The transfer layer still rejects any unresolved case-insensitive duplicate. The vault is therefore a preservation mechanism, not a bypass of export integrity.

## Security properties

- No collision is selected by source enumeration order.
- No differing payload is discarded.
- Vault names are content-addressed and case-insensitively unique.
- The complete mutation plan is calculated before commit.
- The original source path and hash remain attributable.
- The final Windows-exportable runtime contains no case-insensitive duplicate paths.
- Configuration and executable collisions remain fatal.
