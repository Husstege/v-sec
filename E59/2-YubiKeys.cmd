@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
echo V-SEC by Emil Husstege - E59 - hardware
if defined E59_PY goto exact
where py.exe >nul 2>nul
if errorlevel 1 goto python
py -3.12 -I -S -B -u start.py hardware "%~1" "%~2" "%~3"
goto finish
:python
python -I -S -B -u start.py hardware "%~1" "%~2" "%~3"
goto finish
:exact
"%E59_PY%" -I -S -B -u start.py hardware "%~1" "%~2" "%~3"
:finish
set "CODE=%ERRORLEVEL%"
echo Exit code %CODE%. No upload.
if not defined E59_NO_PAUSE pause
exit /b %CODE%
