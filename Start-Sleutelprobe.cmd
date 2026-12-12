@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PY=python"
if defined VIRTUAL_ENV set "PY=%VIRTUAL_ENV%\Scripts\python.exe"
echo Sleutelproef voor de productpatch: krijgt de C#-route een prf-uitvoer van deze sleutel?
echo Er wordt niets op een stick geschreven. Drie sleutelvragen.
"%PY%" -B -m experiments.product_key.probe_key %*
set "RC=%ERRORLEVEL%"
pause
exit /b %RC%
