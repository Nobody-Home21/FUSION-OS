# Fusion OS WSL Script Transport Fix

## Failure corrected

The previous WSL wrapper placed a complete multiline Bash program in the final argument to:

```text
wsl.exe ... --exec /bin/bash -lc <multiline-command>
```

Windows PowerShell 5.1 reconstructs native-program arguments into one Windows command line. The embedded quotes around `$(uname -m)` were not retained as one opaque Bash argument. Bash received only part of the source and reported:

```text
-m): -c: line 4: unexpected EOF while looking for matching `)'
```

The stack frame at the old `WSLBuildCommon.ps1` line 45 was the generic native-process wrapper. It was not an Android, Darling, Ubuntu, or package-manager defect.

## Implemented repair

`build\WSLBuildCommon.ps1` now uses a staged-script transport:

1. Validate the WSL distribution name and reject NUL or oversized source.
2. Normalize the Bash source to UTF-8 without a BOM and LF line endings.
3. Copy it through redirected stdin to a random path such as:

   ```text
   /tmp/defenderos-wsl-<128-bit-random-id>.sh
   ```

4. Create the WSL-side file with root-only mode `0600`.
5. Execute it with fixed, separately encoded `wsl.exe` arguments:

   ```text
   /usr/bin/env -u BASH_ENV -u ENV -u CDPATH \
     /bin/bash --noprofile --norc -- <staged-script>
   ```

6. Close stdin during script execution so `apt`, compilers, package tools, or nested shells cannot consume later script lines.
7. Delete the staged script from a `finally` cleanup path.

The native process layer also now:

- Uses `System.Diagnostics.Process` instead of PowerShell's native stderr adapter.
- Uses `ProcessStartInfo.ArgumentList` where available.
- Implements Windows CRT-compatible argument escaping for Windows PowerShell 5.1.
- Drains stdout and stderr concurrently to prevent redirected-pipe deadlocks.
- Keeps stdout and stderr separate for reliable parsing and diagnostics.
- Detects UTF-8, UTF-16LE, and UTF-16BE output from different `wsl.exe` modes.
- Reports the native exit code with labeled stdout and stderr.
- Emits a heartbeat during long WSL operations.

The normal Ubuntu identity preflight deliberately tests command substitution, arrays, parentheses, embedded quotes, and whitespace. A separate operator test is also included.

## Quick validation

Run from `C:\DefenderOS`:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
Set-Location 'C:\DefenderOS'
.\build\Test-WSLScriptTransport.ps1
```

Expected result:

```text
Fusion OS WSL script transport passed.
Distribution : DefenderOS-Build
Architecture : x86_64
Transport    : Private UTF-8/LF WSL script file; stdin closed during execution
```

The same validation runs automatically during dependency preparation and a complete build.

## Resume the build

This transport defect does not require deleting the existing WSL distribution or verified dependency cache.

Validate dependency preparation:

```powershell
.\build\Build-Everything.ps1 -DownloadDependenciesOnly
```

Then run the complete clean build:

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```
