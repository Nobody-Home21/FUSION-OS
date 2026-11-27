# Darling Server Layout Hotfix

## Failure corrected

The Darling release archive extracted successfully, but the bootstrap required a
single hard-coded package path:

```text
/usr/libexec/darling/darlingserver
```

Current Darling builds install the host `darlingserver` target into a `bin`
destination. Debian release packaging may therefore place it at a path such as
`/usr/bin/darlingserver` rather than Fusion OS' canonical service path.

## Corrected behavior

`build/Install-DarlingRuntime.py` now:

1. Extracts all `amd64` and `all` Darling Debian packages.
2. Inventories every package path named `darlingserver`.
3. Searches known host locations and then the extracted `/usr` and `/opt` trees.
4. Resolves package symlinks without allowing an escape from the runtime root.
5. Accepts only a 64-bit little-endian x86-64 ELF host executable.
6. Rejects conflicting, non-identical server binaries.
7. Materializes a verified copy at:

   ```text
   /usr/libexec/darling/darlingserver
   ```

8. Records the original package path, canonical path, and SHA-256 in
   `darling-runtime-source.json`.

The same normalization is applied to downloaded releases, cached roots, and
custom `-DarwinRuntimeRoot` overrides.

## Recovery

Apply the patch and rerun:

```powershell
Set-Location 'C:\DefenderOS'
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```

The completed Android OCI layer and verified Darling ZIP remain cached. A normal
rerun reuses them and rematerializes only the incomplete Darling root.
