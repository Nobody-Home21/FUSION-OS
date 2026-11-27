@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\Invoke-OneClickIso.ps1" -Compact
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo FUSION OS compact build failed. Review artifacts\logs\oneclick-iso-*.log
exit /b %result%
