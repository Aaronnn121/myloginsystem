@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
    echo Python 3 is required. Install Python from https://www.python.org/downloads/ and try again.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Setting up the Python environment...
    py -3 -m venv .venv
    if errorlevel 1 goto setup_failed
)

".venv\Scripts\python.exe" -c "import flask, psycopg" >nul 2>nul
if errorlevel 1 (
    echo Installing the app requirements...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto setup_failed
)

echo Starting the student portal...
start "SMUB Student Portal server - close this window to stop" ".venv\Scripts\python.exe" "app.py"

for /L %%I in (1,1,30) do (
    powershell -NoProfile -Command "try { $response = Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://127.0.0.1:5000/; if ($response.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
    if not errorlevel 1 goto server_ready
    timeout /t 1 /nobreak >nul
)

echo The Python server did not start. Check its window for an error.
pause
exit /b 1

:server_ready
start "" "http://127.0.0.1:5000"
exit /b 0

:setup_failed
echo Python setup failed. Check the message above, then try again.
pause
exit /b 1
