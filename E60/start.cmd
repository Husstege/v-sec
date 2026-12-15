@echo off
setlocal
cd /d "%~dp0"
if defined VSEC_PY goto ready
set "CP=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%CP%" set "VSEC_PY=%CP%"
if defined VSEC_PY goto ready
py -3.12 -B bootstrap.py %*
exit /b %errorlevel%
:ready
"%VSEC_PY%" -B bootstrap.py %*
exit /b %errorlevel%
