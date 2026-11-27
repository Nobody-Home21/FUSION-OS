# Darling terminal canonicalization and cached-root repair

## Reported production failure

The installed Darling root exposed two valid alias forms that the previous
validator still interpreted lexically:

- Eight compatibility libraries point at
  `/System/Library/Frameworks/Kerberos.framework/Kerberos`, which itself
  resolves through `Versions/Current/Kerberos` to the selected versioned
  framework executable.
- `more.1 -> less.1` remained in a cached root after an earlier normalizer had
  already removed the optional `less.1 -> less/less.nro` intermediate alias.

The validator compared the first unresolved framework path with the fully
resolved path and treated the partially normalized manual-page chain as an
unknown missing target.

## Definitive correction

- A single component-aware Darling resolver now follows both final symlinks and
  symlinked directory components without using host `Path.resolve()` semantics.
- Canonical comparison resolves the actual target and the exact policy provider
  through the same immutable graph.
- Known optional aliases can recover an already-pruned intermediate hop only
  through the exact policy graph. This repairs cached roots without accepting
  arbitrary missing links.
- The normalizer remains transactional: it validates the complete graph and the
  complete mutation set before unlinking anything.
- Acquisition, dependency lookup, preflight, tree staging, and optional-alias
  provenance use the same terminal resolver.

## Security boundary

The correction does not weaken link validation. Admission still requires an
exact source path and exact literal first hop. Resolution must remain inside a
recognized Darling installation prefix, live-prefix bindings cannot satisfy a
package dependency, loops and non-directory components are rejected, provider
object type is enforced, and the final universal image remains symlink-free.
