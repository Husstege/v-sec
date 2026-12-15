@echo off
call "%~dp0..\start.cmd" hardware
if errorlevel 1 echo E60 stopped. Review the error above.
pause
