@echo off
setlocal
cd /d "%~dp0"
set "STUDIO=%~dp0artifacts\defender-basic\host\studio\Defender.Basic.Studio.exe"
if not exist "%STUDIO%" (
  echo Defender Basic Studio has not been built yet.
  echo Run: powershell.exe -ExecutionPolicy Bypass -File build\Build-DefenderBasic.ps1 -Clean
  exit /b 1
)
start "Fusion Basic Studio" "%STUDIO%" %*
endlocal
