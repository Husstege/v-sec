@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
echo V-SEC by Emil Husstege - E55 Finance and Sales / simulation
if defined E55_PY goto exact
where py.exe >nul 2>nul
if errorlevel 1 goto python
py -3.12 -I -S -B launch.py simulation "%~1"
goto finish
:python
python -I -S -B launch.py simulation "%~1"
goto finish
:exact
"%E55_PY%" -I -S -B launch.py simulation "%~1"
:finish
set "CODE=%ERRORLEVEL%"
echo Exit code %CODE%
if not "%CODE%"=="0" echo Test stopped. Keep any result files. See README.md for help.
if not defined E55_NO_PAUSE pause
exit /b %CODE%

