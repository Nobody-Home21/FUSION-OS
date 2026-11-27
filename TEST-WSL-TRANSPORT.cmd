@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\Test-WSLScriptTransport.ps1"
set "exitCode=%ERRORLEVEL%"
if not "%exitCode%"=="0" (
  echo.
  echo WSL transport validation failed with exit code %exitCode%.
  pause
)
exit /b %exitCode%
