@echo off
setlocal
cd /d "%~dp0"
where wsl.exe >nul 2>&1
if errorlevel 1 (
  echo Windows Subsystem for Linux is unavailable. Install or enable WSL 2 first.
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File ".\build\Build-IsoFast.ps1" %*
exit /b %ERRORLEVEL%
