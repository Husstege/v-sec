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
  echo en start dit bestand opnieuw. Alleen de standaardbibliotheek en .NET 8 zijn nodig.
  pause
  exit /b 9009
)
echo Deel A op de gepatchte versie: de zes waarnemingen en de score (docs\PRODUCT_KEY_PATCH_PROTOCOL.md, Afronding).
echo Begin met stick J: aangesloten; het script zegt wanneer de stick en de sleutels eruit moeten.
echo Python: %PY%
%PY% -B -m experiments.product_key.part_a finish %*
set "RC=%ERRORLEVEL%"
echo Exitcode %RC%
pause
exit /b %RC%
