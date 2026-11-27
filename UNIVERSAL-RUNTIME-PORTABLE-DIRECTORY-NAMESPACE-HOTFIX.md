# Universal Runtime Portable Directory Namespace — Permanent Fix

## Failure corrected

The final staged runtime contained two ext4 directories whose names differed
only by case:

```text
SYSTEM/RUNTIME/LINUX/usr/share/fonts/CMap
SYSTEM/RUNTIME/LINUX/usr/share/fonts/cmap
```

Linux/ext4 can represent both names. Windows/NTFS cannot reliably export both
into one case-insensitive namespace. The previous portable-path pass normalized
case-colliding files but did not normalize directory components, so the final
manifest verifier correctly stopped the build.

## Permanent composition model

`RuntimePlanner.normalize_portable_paths()` now performs two transactional
phases before staging:

1. **Directory-component normalization**
   - Builds a Unicode-NFC, component-wise case-folded directory trie.
   - Detects every directory spelling collision in one aggregate pass.
   - Permits automatic merging only inside approved static-resource trees.
   - Requires every affected payload to be non-ELF and non-executable.
   - Selects one deterministic, human-readable spelling such as `CMap`.
   - Rewrites every descendant destination to the selected directory spelling.

2. **File collision normalization**
   - Runs after directory rewriting.
   - Deduplicates byte-identical files.
   - Preserves differing approved static-resource variants in the existing
     content-addressed portable-case vault.
   - Rejects executable, ELF, configuration, and unapproved collisions.

This order handles both the directory collision and any child-file collision
created when the two directory trees are merged.

## Defense in depth

The stager now validates the complete staged tree twice before manifest commit.
It rejects:

- case-insensitive duplicate files;
- case-insensitive duplicate directories;
- file/directory namespace conflicts;
- Unicode-normalization aliases.

The Windows exporter retains its independent duplicate-path rejection.

## Provenance

Directory normalization is recorded in:

```text
artifacts/runtime-analysis/portable-directory-normalizations.json
SYSTEM/RUNTIME/portable-case-map.json
SYSTEM/RUNTIME/runtime-manifest.json
```

Each record contains the case-folded portable key, selected component spelling,
alternate spellings, source paths, affected-file count, and resolution model.

## Security boundary

Automatic directory merging is restricted to static-resource trees such as
fonts, icons, themes, locale data, documentation, manual pages, and approved
Android audio trees. Directory collisions containing ELF files, executable
files, or paths outside those trees fail closed.
