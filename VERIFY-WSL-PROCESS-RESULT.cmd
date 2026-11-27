@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\Test-WSLScriptTransport.ps1"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo DefenderOS WSL v6 async-stream verification FAILED with exit code %RC%.
  pause
  exit /b %RC%
)
echo.
echo DefenderOS WSL v6 async-stream verification PASSED.
pause
exit /b 0
