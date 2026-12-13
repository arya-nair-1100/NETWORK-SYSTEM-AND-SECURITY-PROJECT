@echo off
REM Start script for Windows - runs each service in a separate window

echo Starting all services in separate command windows...
echo.

REM 1. Start Target App (port 5000)
start "Target App" cmd /k "cd /d %~dp0\target_app && pip install -r requirements.txt && python app.py"

REM Wait a bit for target to start
timeout /t 5 >nul

REM 2. Start Proxy Gateway (port 8080)
start "Proxy Gateway" cmd /k "cd /d %~dp0\proxy_gateway && pip install -r requirements.txt && set TARGET_URL=http://localhost:5000 && set POLICY_FILE=%~dp0\proxy_gateway\config\policies.json && set LOG_FILE=%~dp0\proxy_gateway\logs\security_events.json && python main.py"

REM Wait for proxy to start
timeout /t 5 >nul

REM 3. Start Auditor UI (port 8501)
start "Auditor UI" cmd /k "cd /d %~dp0\auditor_ui && pip install -r requirements.txt && set PROXY_URL=http://localhost:8080 && set TARGET_URL=http://localhost:5000 && python -m streamlit run dashboard.py --server.port=8501 --server.address=0.0.0.0 --server.headless=true"

echo.
echo All services starting in separate windows!
echo.
echo Target App:     http://localhost:5000
echo Proxy Gateway:  http://localhost:8080
echo Auditor UI:     http://localhost:8501
echo.
pause