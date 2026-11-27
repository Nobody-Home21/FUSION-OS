# FUSION OS — Browser Broker PowerShell Parse Hotfix

## Symptom

`Build-BrowserBroker.ps1:144`: `Missing expression after ','` during `BUILD-EVERYTHING.cmd` or `BUILD-ISO-ONECLICK.cmd`.

## Root cause and correction

The restore arguments array ended with `'--disable-parallel',` followed immediately by `)`. The comma implies another array expression; PowerShell rejects this before the .NET step executes. The fixed version ends the array with `'--disable-parallel'` (no comma).

## Install without losing caches

1. Exit any running build. Back up `build/Build-BrowserBroker.ps1`.
2. Extract the overlay at the **project root** (the directory containing `BUILD-EVERYTHING.cmd`), keeping its subdirectory structure.
3. Do **not** delete `artifacts/`, `ports/prebuilt/`, `.dotnet/`, `.cache/`, or `bin/obj`.
4. Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build\Test-FusionPowerShellSyntax.ps1` in PowerShell or Command Prompt to inspect the build scripts without executing them. The build launchers do this automatically.
5. For the fastest ISO-only resume, run `BUILD-ISO-ONECLICK.cmd`. For a complete resumable build, run `BUILD-EVERYTHING.cmd`.

The fix does not force package redownloads. The browser broker source stamp includes `Build-BrowserBroker.ps1`, so a valid stamp may be invalidated *once* by this script change; if so, the broker is republished using existing NuGet and Chrome caches. NativeAOT and other components remain eligible for reuse when their own stamps are valid.

**Validation caveat:** On this non-Windows host, offline contract tests were executed. Windows PowerShell AST parsing, .NET publish, ISO creation, and VM boot require the Windows build host.
