@echo off
setlocal EnableExtensions
title GKMKB Demo
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"
set "PYTHONUTF8=1"
set "MONGO_URI="
set "TUNNEL=data\demo\dns_tunnel_plus_benign.pcap"
set "CONTROL=data\demo\single_signal_control.pcap"
set "HARD=data\demo\hard_benign_dns.pcap"

echo.
echo  ============================================================
echo    GKMKB  -  Operation Cactus  -  Final Review Demo
echo  ============================================================
echo.
echo  Getting ready...

rem ---- Python environment (first run needs internet) ----
if exist "%PY%" goto :have_venv
python -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>&1
if errorlevel 1 goto :no_tools
echo  [setup] creating .venv
python -m venv .venv
if errorlevel 1 goto :setup_failed
:have_venv
"%PY%" -c "import scapy, fastapi, uvicorn, pydantic, docker, pymongo, numpy" >nul 2>&1
if not errorlevel 1 goto :have_deps
echo  [setup] installing Python packages, takes a few minutes
"%PY%" -m pip install -r requirements.txt
if errorlevel 1 goto :setup_failed
:have_deps
echo  [ok] Python

rem ---- Console (React) packages ----
where npm >nul 2>&1
if errorlevel 1 goto :no_tools
if exist "dashboard\node_modules\.bin\vite.cmd" goto :have_node
echo  [setup] installing Console packages
call npm --prefix dashboard ci
if errorlevel 1 goto :setup_failed
:have_node
echo  [ok] Node

rem ---- Docker, only for the honeypot ----
set "HONEY=0"
docker info >nul 2>&1
if not errorlevel 1 goto :docker_up
if not exist "%ProgramFiles%\Docker\Docker\Docker Desktop.exe" goto :docker_done
echo  [setup] starting Docker Desktop, waiting up to 2 minutes
start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
set /a TRIES=0
:docker_wait
ping -n 6 127.0.0.1 >nul
docker info >nul 2>&1
if not errorlevel 1 goto :docker_up
set /a TRIES+=1
if %TRIES% LSS 24 goto :docker_wait
goto :docker_done
:docker_up
docker image inspect python:3.12-slim >nul 2>&1
if errorlevel 1 docker pull python:3.12-slim
docker image inspect python:3.12-slim >nul 2>&1
if not errorlevel 1 set "HONEY=1"
:docker_done
if "%HONEY%"=="1" echo  [ok] Docker, honeypot ON
if "%HONEY%"=="0" echo  [WARN] Docker not ready, honeypot will be SKIPPED

rem ---- Ports ----
set "API_PORT=8000"
netstat -ano | findstr /R /C:":8000 .*LISTENING" >nul
if not errorlevel 1 set "API_PORT=8010"
netstat -ano | findstr /R /C:":5173 .*LISTENING" >nul
if not errorlevel 1 echo  [WARN] port 5173 is busy. Close the old Console window first.

if /i "%~1"=="check" goto :check

echo.
echo  Ready. Press a key to move to each step.
pause >nul

cls
echo  STEP 1 of 6  -  Single signal only
echo  ------------------------------------------------------------
echo  SAY: Weak evidence from one side. Engine must stay quiet.
echo  EXPECT: alerts: 0
echo.
"%PY%" -m backend.gkmkb.cli replay %CONTROL%
echo.
pause

cls
echo  STEP 2 of 6  -  Hard benign DNS
echo  ------------------------------------------------------------
echo  SAY: Normal traffic that looks suspicious. FlowSight false alarm.
echo       CoverTrace disagrees, so Correlation Gate blocks the Alert.
echo  EXPECT: detections: 1 (flowsight), alerts: 0
echo.
"%PY%" -m backend.gkmkb.cli replay %HARD%
echo.
pause

cls
echo  STEP 3 of 6  -  DNS tunnel attack
echo  ------------------------------------------------------------
echo  SAY: Both detectors agree on one host, so one Alert.
echo       Alert starts an isolated Docker honeypot. Attacker commands
echo       are recorded, mapped to MITRE ATT^&CK, turned into Rules.
echo  EXPECT: 2 detections, alerts: 1, session, mitre tags, rules
echo  NOTE: attacker is our own script, traffic is lab-made.
echo.
if "%HONEY%"=="1" (
  "%PY%" -m backend.gkmkb.cli replay %TUNNEL% --engage
) else (
  "%PY%" -m backend.gkmkb.cli replay %TUNNEL%
)
echo.
pause

cls
echo  STEP 4 of 6  -  Analyst Console (live)
echo  ------------------------------------------------------------
echo  Starting backend and Console in two small windows...
set "DATA_DIR=data/demo"
set "REPLAY_EVENT_DELAY_MS=400"
set "HONEYPOT_ENGAGE=%HONEY%"
start "GKMKB-Backend" /min cmd /k "%PY% -m backend.gkmkb.cli serve"
start "GKMKB-Console" /d dashboard /min cmd /k "node node_modules/vite/bin/vite.js --port 5173 --strictPort"
set /a TRIES=0
:api_wait
ping -n 3 127.0.0.1 >nul
"%PY%" -c "import urllib.request as u; u.urlopen('http://127.0.0.1:%API_PORT%/api/health', timeout=2)" >nul 2>&1
if not errorlevel 1 goto :api_up
set /a TRIES+=1
if %TRIES% LSS 20 goto :api_wait
echo  [FAIL] backend did not start. Look at the GKMKB-Backend window.
goto :stop
:api_up
ping -n 5 127.0.0.1 >nul
start "" http://localhost:5173
echo.
echo  DO in the browser:
echo    1. Pick dns_tunnel_plus_benign.pcap, press Start replay
echo    2. Show 2 Detections, then 1 Alert on 10.0.2.20
echo    3. Alert turns "engaged". Press Open session: commands + MITRE
echo.
pause

cls
echo  STEP 5 of 6  -  Closed loop (analyst approves a Rule)
echo  ------------------------------------------------------------
echo  SAY: Honeypot intel feeds detection. Human approves first.
echo  DO in the browser:
echo    1. Open Rules view, Approve the rule ending "-suffix"
echo    2. Go back to Live, replay dns_tunnel_plus_benign.pcap again
echo    3. CoverTrace now shows a rule hit, score 1.00
echo  If Docker was skipped there is no Rule: skip this step.
echo.
echo  Extra: show Past Replays and the Compare view.
echo.
pause

cls
echo  STEP 6 of 6  -  Evaluation numbers
echo  ------------------------------------------------------------
echo  SAY: Crafted lab data, 4 hosts, 1 tunnel. Not a real-world rate.
echo       Gate removes the FlowSight false alarm.
echo.
"%PY%" -m eval --output-file "%TEMP%\gkmkb_results.csv"
echo.
echo  Demo complete.
echo  Press a key to close the backend and Console windows.
pause >nul

:stop
taskkill /T /F /FI "WINDOWTITLE eq GKMKB-Backend*" >nul 2>&1
taskkill /T /F /FI "WINDOWTITLE eq GKMKB-Console*" >nul 2>&1
exit /b 0

:check
echo.
if "%HONEY%"=="1" (
  "%PY%" scripts\demo.py
) else (
  "%PY%" scripts\demo.py --no-honeypot
)
pause
exit /b

:no_tools
echo.
echo  [FAIL] Python 3.12+ or Node.js is missing.
echo  Fix: open PowerShell in this folder and run:
echo     Set-ExecutionPolicy -Scope Process Bypass; .\scripts\setup.ps1
pause
exit /b 1

:setup_failed
echo.
echo  [FAIL] Setup failed. Check internet, then run Demo.bat again.
pause
exit /b 1
