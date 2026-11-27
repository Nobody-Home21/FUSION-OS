# Fusion OS 0.61 WSL Transport Regression Hotfix

The 0.61 overlay patch originally omitted `build\WSLBuildCommon.ps1`. When that
patch was applied to a source tree older than the staged-script v3 correction,
the legacy Windows PowerShell 5.1 wrapper remained active and passed multiline
Bash source through the native Windows command line. Constructs such as
`$(uname -m)` were split, producing:

```text
-m): -c: line 4: unexpected EOF while looking for matching `)'
```

This hotfix includes the complete staged-file transport and adds a mandatory
version gate to `Build-Everything.ps1`. Future builds stop before invoking WSL
when the shared transport file is stale.

After overlaying the hotfix on `C:\DefenderOS`, run:

```powershell
Set-Location C:\DefenderOS
.\build\Test-WSLScriptTransport.ps1
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```
