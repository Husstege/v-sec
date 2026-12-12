@echo off
setlocal
cd /d "%~dp0" || exit /b 1
rem Python: PY if set, else an active venv, else the Python launcher (py -3), else python on the path.
if not defined PY if defined VIRTUAL_ENV set "PY=%VIRTUAL_ENV%\Scripts\python.exe"
if not defined PY (py -3 --version >nul 2>&1 && set "PY=py -3")
if not defined PY (python --version >nul 2>&1 && set "PY=python")
if not defined PY (
  echo Geen Python gevonden. Zet PY op het pad van python.exe, bijvoorbeeld:
  echo   set "PY=C:\Pad\Naar\python.exe"
  pause
  exit /b 9009
)
echo Rolgeheimen onder een eigen sleutel, hardware-arm (docs\ROLE_KEYS_PROTOCOL.md).
echo Nodig: sleutel A en sleutel B, een schone checkout, .NET 8 en python met fido2 2.2.1 en cryptography.
echo Windows vraagt ruim twintig keer om een sleutel; het script zegt telkens welke sleutel erin moet.
echo Bij R5, R8 en de herstart zonder sleutels annuleer je de vraag naar een sleutel BEWUST.
echo Na het uittrekken van de sleutels (R11) wacht de proef 60 seconden.
echo Python: %PY%
%PY% -B -m experiments.product_key.role_keys %*
set "RC=%ERRORLEVEL%"
echo Exitcode %RC%
pause
exit /b %RC%
