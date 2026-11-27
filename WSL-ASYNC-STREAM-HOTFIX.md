# Fusion OS 0.61 WSL Async-Stream Hotfix

## Root cause

`Invoke-DefenderProcessCapture` starts two asynchronous stream-copy tasks to drain stdout and stderr. On Windows PowerShell 5.1, invoking `GetAwaiter().GetResult()` without assigning its result emits a `System.Threading.Tasks.VoidTaskResult` object to the success pipeline. Two stream tasks therefore produced two unintended pipeline objects before the intended `DefenderOS.ProcessCaptureResult`.

## Correction

Both task-completion calls are assigned to `$null`. The transport contract is advanced to version 6 and the regression suite directly invokes the raw process-capture function to verify that exactly one typed result is emitted.

## Verification

Run:

```powershell
.\build\Test-WSLScriptTransport.ps1
```

Expected transport mode:

```text
staged-script-utf8-lf-v6-async-suppressed-single-result
```
