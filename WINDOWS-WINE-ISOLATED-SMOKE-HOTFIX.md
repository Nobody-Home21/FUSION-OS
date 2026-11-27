# Fusion OS Windows/Wine isolated smoke-test correction

## Reported failure

The universal runtime graph and loader checks completed successfully, but the
mandatory `windows-wine` staged-root smoke test failed while executing:

```text
/usr/lib/x86_64-linux-gnu/wine/wine --version
```

The former smoke harness used a bare `chroot`. A chroot changes path lookup but
does not create the runtime kernel interfaces that a compatibility loader can
use during startup. In particular, the staged root had no private procfs,
minimal device projection, shared-memory mount, deterministic runtime
variables, or disposable Wine state.

## Corrected execution model

Every executable smoke test now runs through
`build/Run-IsolatedRuntimeCommand.sh` inside a private mount and PID namespace.
The runner:

- makes mount propagation private;
- mounts a new procfs for the smoke-test PID namespace;
- projects only `/dev/null`, `/dev/zero`, `/dev/random`, and `/dev/urandom`;
- mounts an isolated 16 MiB `/dev/shm` tmpfs;
- uses disposable HOME, XDG runtime, and Wine-prefix directories;
- executes the staged binary through `chroot` only after the namespace is ready;
- removes all temporary state and mount placeholders before returning;
- refuses to operate on `/` as the staged runtime root.

The host library environment is not inherited. `LD_PRELOAD`,
`LD_LIBRARY_PATH`, display-server variables, Python paths, and unrelated Wine
variables cannot affect the result.

## Wine-specific validation

Before Wine is executed, the smoke controller verifies:

- the Wine loader exists and is executable;
- `wineserver` exists and is executable;
- a Unix-side `ntdll.so` provider exists in the staged Wine tree;
- a PE-side `ntdll.dll` provider exists in the staged Wine tree.

The command must return exit code zero and emit a Wine version string. The smoke
prefix is created under `/tmp/defender-wine-smoke-prefix` and is deleted after
the test, so smoke execution cannot contaminate the committed runtime image.

## Early preflight

A static namespace probe is compiled and executed before the expensive runtime
build. It verifies that the WSL host can provide:

- `/proc/self/exe` inside the private PID namespace;
- writable `/dev/null`;
- readable `/dev/urandom`;
- isolated writable HOME state;
- isolated `/dev/shm`.

This probe runs from both `Build-Everything.ps1` and
`Preflight-UniversalRuntimeComposition.sh`.

## Failure diagnostics

`runtime-smoke-tests.json` now uses schema
`defenderos-runtime-smoke-tests-v2`. A mandatory failure reports the exact exit
code, stdout, stderr, failure class, missing companion files, and report path.
The outer build log no longer reduces a Wine failure to only
`windows-wine (failed)`.

## Release control

The schema-6 vendor policy now requires:

```json
"isolated_runtime_smoke_namespace_required": true
```

The definitive source gate reports:

```json
"isolated_runtime_smoke_namespace_policy": true
```
