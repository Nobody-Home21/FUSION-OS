# Darling multi-hop optional alias correction

## Reported failure

The installed Darling package contains this legitimate manual-page chain:

```text
/usr/libexec/darling/usr/share/man/man1/more.1 -> less.1
/usr/libexec/darling/usr/share/man/man1/less.1 -> less/less.nro
```

The final provider is absent in the selected release bundle, so both links are
optional package aliases. The previous normalizer pruned `less.1` while it was
still auditing the graph. When it later inspected `more.1`, the intermediate
link had already disappeared and the canonical target could no longer be
proven.

## Definitive correction

- The installed Darling symlink audit is now two-phase and mutation-safe.
- Phase 1 resolves and validates the complete immutable symlink graph.
- Phase 2 validates the entire planned mutation set, then prunes approved
  optional aliases only after zero defects.
- Optional-link policy now distinguishes the exact literal first hop from the
  fully resolved canonical target.
- `more.1 -> less.1 -> less/less.nro` and the direct
  `more.1 -> less/less.nro` package variant are both accepted only when the
  terminal target is exactly the approved provider path.
- Altered first hops, altered terminal targets, loops, unknown links, and
  prefix escapes remain fatal.
- Failed audits leave the source tree unchanged.
- Runtime composition uses the same Darling namespace resolver and no longer
  calls host `Path.resolve()` on Darling prefix-absolute links.

## Security boundary

This is not a general multi-hop-link bypass. Admission still requires:

1. an exact approved source path;
2. an exact approved literal first-hop target;
3. an exact approved terminal target;
4. resolution entirely inside a recognized Darling installation prefix; and
5. the expected terminal object type when the provider exists.
