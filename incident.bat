@echo off
REM APTGuard - incident one-shot: rapid collect + timed offline capture + HTML/JSON report + exit.
REM No external lookups are performed in this mode.
cd /d "%~dp0"
if not exist config.json copy config.example.json config.json >nul
if not exist iocs.json copy iocs.example.json iocs.json >nul
python main.py --incident --duration 120 --no-browser
echo.
echo Report written: aptguard_report.html / aptguard_report.json
pause
