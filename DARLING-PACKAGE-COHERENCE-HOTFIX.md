# Darling release package-coherence fix

## Failure classes corrected

The selected Darling bundle exposes package-internal absolute aliases,
live-prefix bindings, optional aliases with absent providers, and multi-hop
optional aliases. These must be resolved inside the installed Darling prefix,
not against the outer WSL filesystem.

The production package also contains the chain:

```text
more.1 -> less.1 -> less/less.nro
```

The previous audit mutated the graph while traversing it: it pruned `less.1`
before resolving `more.1`, which produced a false target mismatch.

## Correction

- Complete exact-path policy for all 32 reported optional aliases.
- Correct Darling prefix-absolute path semantics.
- Exact first-hop plus canonical terminal-target validation.
- Two-phase, mutation-safe audit and pruning.
- Failed audits leave the runtime root unchanged.
- Provider object-type checks for present providers.
- Durable omission and normalization provenance.
- Cached-source provenance upgrades.
- Acquisition, normalization, composition, and final-image regressions.
- Runtime composition uses the Darling namespace resolver consistently and
  does not reinterpret Darling links through host `Path.resolve()`.

Unknown package damage is not ignored. Only exact aliases in the policy may be
omitted, and only while their exact canonical providers are absent.
