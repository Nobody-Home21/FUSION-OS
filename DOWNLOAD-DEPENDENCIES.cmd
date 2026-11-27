@echo off
setlocal
cd /d "%~dp0"
fltmc >nul 2>&1
if errorlevel 1 (
  echo Dependency preparation must run from an elevated command prompt.
  echo Right-click DOWNLOAD-DEPENDENCIES.cmd and select "Run as administrator".
  pause
  exit /b 1
)
where wsl.exe >nul 2>&1
if errorlevel 1 (
  echo Windows Subsystem for Linux is unavailable on this Windows installation.
  echo Enable WSL 2, restart Windows if requested, and run this command again.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File ".\build\Build-Everything.ps1" -DownloadDependenciesOnly %*
set "EXITCODE=%ERRORLEVEL%"
if not "%EXITCODE%"=="0" pause
exit /b %EXITCODE%
