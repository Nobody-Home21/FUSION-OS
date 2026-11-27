# Fusion OS 0.61 WSL Process-Result Hotfix

## Failure corrected

`Ensure-DefenderWslDistribution` could receive an unvalidated PowerShell pipeline value and then fail under StrictMode with `The property ExitCode cannot be found on this object`.

Transport contract v5 now requires every native and WSL capture to return exactly one object of type `DefenderOS.ProcessCaptureResult`, with `ExitCode`, `Output`, `StandardOutput`, and `StandardError`. Any stray pipeline output is rejected immediately with the stage name, object count, and object types.

The transport retains the v4 empty-stream handling and private UTF-8/LF staged Bash file.
