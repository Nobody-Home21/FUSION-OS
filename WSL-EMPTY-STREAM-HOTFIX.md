# Fusion OS 0.61 WSL Empty-Stream Hotfix

## Failure corrected

A successful native or WSL process may produce no standard output and no standard error. The transport converted the captured `MemoryStream` objects to zero-length byte arrays and passed those arrays to a mandatory PowerShell array parameter. Windows PowerShell rejected the empty collection before the decoder's explicit zero-length check could run.

The typical failure was:

```text
Cannot bind argument to parameter 'Bytes' because it is an empty array.
```

## Corrections

- Transport contract advanced to `staged-script-utf8-lf-v4`.
- `ConvertFrom-DefenderProcessBytes` now explicitly accepts null and empty byte collections.
- Empty streams return an empty string before encoding detection.
- Capture buffers are materialized and disposed before decoding.
- The build controller rejects earlier transport revisions.
- The transport regression test now covers both a silent native process and a silent WSL process.

## Verification

```powershell
Set-Location C:\DefenderOS
.\build\Test-WSLScriptTransport.ps1
```

Then resume:

```powershell
.\build\Build-Everything.ps1 -Clean -RecreateVhdx
```
