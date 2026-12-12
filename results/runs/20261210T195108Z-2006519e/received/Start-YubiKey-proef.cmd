@echo off
setlocal
cd /d "%~dp0e34-device-dec10" || exit /b 1
set "PYTHONPATH=%~dp0e34-deps"
echo Windows vraagt eerst om registratie op de externe beveiligingssleutel.
echo Lees daarna de taak hier. Typ JA als die klopt en druk op Enter.
"%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" -B -m experiments.approval_binding.hardware %*
set "rc=%errorlevel%"
if "%~1"=="" pause
exit /b %rc%
