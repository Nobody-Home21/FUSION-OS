# Fusion OS cumulative Darling symlink and package-coherence correction

## Failure classes

The selected Darling release contains three different symlink classes that
must not be handled by one generic "target must exist in the extraction root"
rule:

1. **Prefix-internal aliases** — absolute targets such as `/System/Library/...`
   are absolute inside the installed Darling prefix, not the outer WSL root.
2. **Live-prefix bindings** — exact links such as `Volumes/SystemRoot -> /` and
   `dev -> /Volumes/SystemRoot/dev` exist only after Darling creates a live
   prefix and must be inventoried rather than copied.
3. **Optional package aliases** — the release bundle may contain command,
   compatibility-library, plug-in, spool, or manual-page aliases whose provider
   package is absent. The reported release contains 32 such exact aliases.

The prior implementation understood only the first live-prefix failures. It
then treated every remaining optional alias as package corruption, producing a
new build failure for each discovered path.

## Definitive behavior

1. Absolute links below a recognized Darling installation base resolve inside
   that same installation prefix. An already installation-rooted target is not
   double-prefixed.
2. Relative links may not escape their Darling installation prefix.
3. Exact live-prefix bindings are deferred and written to
   `SYSTEM/RUNTIME/darling-runtime-bindings.json`; no final-image symlink is
   emitted.
4. Prefix-internal links with present providers are materialized as regular
   files or directories.
5. The 32 observed optional aliases are admitted only when the source path,
   literal first hop, and fully resolved canonical target match the policy
   exactly and the provider is actually absent. Multi-hop aliases are resolved
   against an immutable graph. They are pruned only after the complete audit
   succeeds and are recorded in:
   - `usr/share/defender/darling-runtime-normalization.json`
   - `usr/share/defender/darling-runtime-source.json`
   - `symlink-report.json`
   - `runtime-manifest.json`
6. If an optional provider exists, it is retained and materialized. Its object
   type must match the policy: regular file for commands/libraries/man pages,
   directory for the `cron -> var/at` spool alias.
7. Unknown dangling links, altered targets, prefix escapes, loops, wrong object
   types, arbitrary root links, and non-Darwin use remain fatal and aggregated.
8. Cached roots, local overrides, newly extracted roots, and the composition
   planner all use the same policy.
9. Failed audits are non-mutating. Optional links are validated as a complete
   set before any unlink operation begins.

## Reported 32-link groups

- 2 bzip2 aliases
- 3 CUPS administration aliases
- 8 Ruby 2.6 framework command aliases
- 2 compression front-end aliases
- 1 at/cron spool alias
- 8 Kerberos compatibility dylib aliases
- 2 SASL plug-in aliases
- 6 manual-page aliases

## Release controls

The schema-6 vendor policy now requires both:

- `darling_runtime_binding_inventory_required`
- `darling_optional_link_inventory_required`

The final universal image remains symlink-free.
