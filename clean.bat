@echo off
REM APTGuard - remove firewall rules created by APTGuard and temporary artifacts.
cd /d "%~dp0"
python main.py --cleanup
pause
