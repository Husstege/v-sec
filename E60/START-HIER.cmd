@echo off
cd /d "%~dp0"
echo V-SEC E60 - lokale demonstratie met uitsluitend fictieve gegevens
call start.cmd quick
if errorlevel 1 echo De proef is gestopt. Zie de foutmelding en README.md.
pause
