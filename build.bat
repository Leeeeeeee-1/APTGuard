@echo off
REM APTGuard - build a single-file Windows EXE with PyInstaller.
REM
REM The EXE is only built when every pre-build check passes (unit tests, real-browser UI
REM tests, bundled ECharts, ...). See scripts\prebuild_check.py.
REM
REM   build.bat            full gate, then build
REM   build.bat skipui     build WITHOUT the UI tests (use only when no browser is available;
REM                        the result is reported as "passed with skips")
cd /d "%~dp0"

python -m pip install --upgrade pyinstaller pywin32 -r requirements.txt -r requirements-dev.txt
if errorlevel 1 goto :failed

REM the offline EXE needs ECharts bundled; fetch the pinned, hash-checked copy if missing
if not exist aptguard\web\echarts.min.js (
  python scripts\fetch_echarts.py
  if errorlevel 1 goto :failed
)

set SKIPUI=
if /I "%~1"=="skipui" set SKIPUI=--skip-ui

python scripts\prebuild_check.py %SKIPUI%
if errorlevel 1 goto :failed

pyinstaller --clean --noconfirm APTGuard.spec
if errorlevel 1 goto :failed

REM run the EXE it just built: PyInstaller only finds imports it can see in the code, so a
REM missing module (PyYAML for Continue configs, the bundled ECharts...) shows up only here
python scripts\smoke_frozen.py dist\APTGuard.exe
if errorlevel 1 (
  echo.
  echo THE EXE WAS BUILT BUT FAILED ITS SMOKE TEST: do not distribute dist\APTGuard.exe.
  goto :failed
)

echo.
echo EXE written to: dist\APTGuard.exe
pause
exit /b 0

:failed
echo.
echo BUILD STOPPED: a step above failed. No EXE was produced.
pause
exit /b 1
