@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "E34PY=python"
if defined VIRTUAL_ENV set "E34PY=%VIRTUAL_ENV%\Scripts\python.exe"
if not defined VIRTUAL_ENV if exist "%~dp0..\work\e34-deps\fido2" (
  set "PYTHONPATH=%~dp0..\work\e34-deps"
  set "E34PY=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
)
"%E34PY%" -B -m experiments.approval_binding.hardware %*
set "E34RC=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %E34RC%
