@echo off
setlocal
cd /d "%~dp0"
echo [FUSION OS] One-click ISO: build cache is preserved; signing is automatic.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\Test-FusionPowerShellSyntax.ps1"
if errorlevel 1 (
  echo [FUSION OS] Build aborted: PowerShell syntax preflight failed; cached artifacts are untouched.
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\Invoke-OneClickIso.ps1"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo [FUSION OS] Build failed. See artifacts\logs\oneclick-iso-*.log
exit /b %RC%
