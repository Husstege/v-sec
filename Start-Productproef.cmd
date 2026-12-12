@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PY=python"
if defined VIRTUAL_ENV set "PY=%VIRTUAL_ENV%\Scripts\python.exe"
echo Productpatch, proef T1 tot en met T9 (docs\PRODUCT_KEY_PATCH_PROTOCOL.md).
echo Gebruik een NIEUWE, LEGE teststick en sleutel A en B. Windows vraagt ongeveer zeventien keer om een sleutel;
echo het script zegt telkens welke sleutel erin moet. Bij T5 annuleer je de PIN-vraag bewust.
"%PY%" -B -m experiments.product_key.acceptance %*
set "RC=%ERRORLEVEL%"
pause
exit /b %RC%
