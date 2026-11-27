@echo off
setlocal
cd /d "%~dp0"
call ".\DOWNLOAD-DEPENDENCIES.cmd" %*
exit /b %ERRORLEVEL%
