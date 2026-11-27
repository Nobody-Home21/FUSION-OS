@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\build\Repair-DefenderWslBuildEnvironment.ps1"
if errorlevel 1 (
  echo.
  echo DefenderOS WSL repair failed.
  pause
  exit /b 1
)
echo.
echo DefenderOS WSL repair completed.
pause
