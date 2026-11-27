# Fusion OS cumulative runtime-composition change manifest

## Production correction

The Darling pipeline now performs complete package-coherence normalization in
one pass. It distinguishes live-prefix bindings, valid prefix-internal aliases,
known optional aliases with absent providers, and unsafe or unknown links.

## Source changes

- `build/DarlingRuntimeSymlinkPolicy.py` — shared exact policy for live bindings,
  all 32 optional aliases, exact first-hop and canonical terminal-target
  validation, prefix-absolute resolution, prefix-boundary checks, provider type
  requirements, and fail-closed target validation.
- `build/Install-DarlingRuntime.py` — two-phase immutable-graph audit followed by
  validated pruning, source-record upgrade, normalization provenance, loop
  detection, and provider-type checks.
- `build/Acquire-CompatibilityDependencies-WSL.sh` — persists and attests the
  normalization record for new, cached, and override roots.
- `build/RuntimeComposition.py` — uses Darling namespace resolution in preflight,
  dependency indexing, file resolution, and tree staging; inventories omitted
  aliases without changing the existing Android report schema.
- `build/Stage-UniversalRuntimeRoot.py` — enforces the new optional-link release
  control.
- `ports/universal-runtime/vendor.lock.json` — requires Darling optional-link
  inventory in addition to live-binding inventory.

## Regression and contract changes

- `build/Test-DarlingRuntimeSymlinkPolicy.py` — exact 32-link set, the production
  `more.1 -> less.1 -> less/less.nro` chain, transactional non-mutation on
  failure, CLI normalization, cached provenance upgrade, prefix-absolute
  providers, altered targets, wrong object types, loops, root links, and
  aggregate unknown defects.
- `build/Test-RuntimeComposition.py` — all 32 aliases, including the multi-hop
  manual-page alias, omitted with provenance; prefix-absolute provider
  materialization, symlink-free staging, and retained Android/eBPF regressions.
- `build/Test-CompatibilityExpansionSource.py` — source markers, acquisition
  provenance, policy control, and runtime-composition regression evidence.
- `build/Test-DefinitiveRuntimeCompositionSource.py` — adds
  `darwin_optional_alias_policy` to definitive evidence.

## Evidence

- `DARLING-RUNTIME-SYMLINK-POLICY-VALIDATION.txt`
- `DARLING-MULTI-HOP-ALIAS-HOTFIX.md`
- `RUNTIME-COMPOSITION-CUMULATIVE-PATCH-MANIFEST.json`

## Terminal canonicalization v4

- `build/DarlingRuntimeSymlinkPolicy.py` now provides a component-aware terminal
  resolver, canonical expected-provider comparison, and exact policy-graph
  recovery for partially pruned optional aliases.
- `build/Install-DarlingRuntime.py` resolves actual and expected providers to the
  same canonical terminal before classifying or pruning an alias.
- `build/RuntimeComposition.py` uses the same resolver for dependency lookup,
  aggregate preflight, and tree staging.
- `build/Test-DarlingRuntimeSymlinkPolicy.py` reproduces the exact production
  nine-link set: eight Kerberos framework aliases plus a cached `more.1` whose
  `less.1` intermediate has already been removed.
- `build/Test-RuntimeComposition.py` verifies canonical framework
  materialization, cached-root repair, provenance, and symlink-free staging.
- Source contracts now require terminal canonicalization and cached-root repair
  evidence.

## v5 — Darling i386 host-ELF compatibility

- Admits ELF32 `EM_386` only inside recognized Darling installation prefixes and explicit Linux multilib directories.
- Classifies `mldr32` and its compatible dependencies as `host-i386`; they are not treated as non-host assets.
- Keeps x86-64 and i386 interpreter/`DT_NEEDED` resolution architecture-matched.
- Adds `/lib/ld-linux.so.2` to shared Linux ABI ownership and resolves 32-bit glibc from the canonical Linux root.
- Adds aggregate ELF architecture preflight so all unsupported files are reported together.
- Adds Darling extraction-time ELF architecture inventory and fail-closed validation.
- Records x86-64 and i386 counts in the staged runtime manifest.
- Preserves the Fusion OS boot-splash implementation from the source base.

## v6 — isolated Wine smoke execution

- Replaces the bare-chroot runtime smoke harness with a private mount and PID
  namespace that supplies private procfs, minimal device bindings, and isolated
  shared memory.
- Sanitizes the runtime environment and uses disposable HOME, XDG runtime, and
  Wine-prefix state so host variables and smoke artifacts cannot influence or
  contaminate the staged image.
- Validates Wine loader completeness (`wineserver`, Unix `ntdll.so`, and PE
  `ntdll.dll`) before execution.
- Requires `wine --version` to exit successfully and emit a version signature.
- Adds detailed exit-code/stdout/stderr/failure-class evidence to
  `runtime-smoke-tests.json` schema v2.
- Runs a compiled static namespace probe before the expensive WSL runtime build.
- Adds explicit `util-linux`, `unshare`, `mount`, `umount`, `chroot`, and
  `readlink` prerequisites.
- Creates `/tmp` and `/var/tmp` with mode `01777` in the staged Linux runtime.
- Adds the `isolated_runtime_smoke_namespace_required` schema-6 release control
  and `isolated_runtime_smoke_namespace_policy` definitive source gate.

## Cumulative v5 — cross-filesystem runtime export integrity

- Replaced generic rsync export of `artifacts/universal-runtime/image` with a manifest-driven transactional copier.
- Added full source verification, stable-read checks, per-file destination verification, retry handling, transactional directory replacement, and post-commit verification.
- Added Windows case-insensitive path collision enforcement before export.
- Added `universal-runtime-transfer.json` and made the master build attest its manifest identity.
- Added aggregate Windows-side runtime integrity diagnostics with expected and actual lengths and SHA-256 values.
- Added the exact `Arcturus.ogg` stale-length regression and non-mutation/rollback coverage.

## Portable case namespace normalization

- Added a pre-staging Windows/NTFS namespace projection for all planned runtime files.
- Added deterministic `Arcturus.ogg` versus `arcturus.ogg` canonicalization for approved Android media data.
- Added byte-identical non-ELF case-alias deduplication.
- Added aggregate fail-closed reporting for unsafe case collisions.
- Added normalization provenance to analysis reports and the immutable runtime manifest.
- Retained transfer-time duplicate rejection as defense in depth.

## 2026-07-30 — Portable case namespace v2 / lossless Android audio collision vault

- Expanded Android audio-tree recognition to include partition-alias paths such as `/system/product/media/audio`.
- Replaced single-pair case canonicalization with aggregate handling for the complete seven-pair Android 16 Ogg corpus.
- Added deterministic mixed/title/camel-case winner selection.
- Added content-addressed preservation for every differing non-selected Ogg payload.
- Added `SYSTEM/RUNTIME/portable-case-map.json` and `portable-case-variants.json` provenance.
- Added `portable_case_variant_vault_required` to schema-6 release policy.
- Retained fail-closed behavior for executables, libraries, configurations, malformed media, and unknown collision trees.

## 2026-07-30 — Portable directory namespace v3

- Added component-wise case-folded directory-trie analysis before file collision normalization.
- Permanently merges approved static-resource directory variants such as `CMap` and `cmap` under one deterministic visible spelling.
- Rewrites every descendant file destination before staging, preventing duplicate directory entries in the immutable manifest.
- Preserves differing child-file payloads in the content-addressed portable-case vault.
- Adds aggregate fail-closed diagnostics for executable, ELF, configuration, and unapproved directory collisions.
- Adds staged-tree validation for duplicate files, duplicate directories, Unicode aliases, and file/directory conflicts.
- Adds `portable_directory_namespace_required` to the schema-6 release policy.
- Adds `portable_directory_namespace_policy` to definitive source-contract output.

## Windows path namespace correction

- Added a shared Win32/NTFS component policy.
- Normalized `App::Cpan.3pm` to `App~3A~3ACpan.3pm` before staging.
- Covered forbidden characters, reserved DOS device names, trailing dots and
  spaces, controls, escape-marker ambiguity, and component length.
- Added immutable Windows-path provenance to analysis and runtime manifests.
- Kept executable, ELF, library, and configuration paths fail-closed.
- Added an exact manifest and transactional-transfer regression.

## Windows documentation-mode normalization

- Corrected the 1,617-file Darling Perl manpage failure that produced 3,234
  Win32 path defects.
- Documentation is identified by approved tree plus non-executable content
  signature, not mode bits alone.
- Reversibly normalized documentation loses accidental execute bits.
- Original and normalized modes are recorded in provenance.
- Shebang, PE, Mach-O, ELF, and operational paths remain fail-closed.
- Duplicate unchanged-path diagnostics were removed.

## 2026-07-31 — Runtime transfer self-test JSON output contract

- Corrected `Test-UniversalRuntimeTransfer.py` so stdout contains exactly one
  JSON report instead of human-readable progress lines.
- Moved transfer regression diagnostics to stderr.
- Added schema `defenderos-universal-runtime-transfer-regression-v1` with five
  explicit boolean checks.
- Made every preflight self-test report mandatory during atomic publication and
  final Windows-side composition qualification.
- Added source gates that reject stdout contamination from returning.
