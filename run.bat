@echo off
REM APTGuard - interactive mode (live capture + web UI on 127.0.0.1:5000)
REM Requires Administrator for live capture and host forensics; Npcap must be installed.
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python not found in PATH. Install Python 3.8+ ^(3.8 for Windows 7^).
  pause
  exit /b 1
)
if not exist config.json copy config.example.json config.json >nul
if not exist iocs.json copy iocs.example.json iocs.json >nul
python main.py %*
pause
