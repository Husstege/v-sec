@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PY=python"
if defined VIRTUAL_ENV set "PY=%VIRTUAL_ENV%\Scripts\python.exe"
echo Deel B van docs\DATALENSE_CONTEXT_PROTOCOL.md: DataLense-context alleen te openen met sleutel A of B.
echo Gebruik een LEGE test-USB-stick. Windows vraagt zeven keer om een sleutel; de laatste PIN-prompt annuleer je bewust.
"%PY%" -B -m experiments.datalense_context.hardware %*
set "RC=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %RC%
