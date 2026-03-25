@echo off
title GuardeX - All Services
color 0B
echo.
echo  ================================================
echo    GuardeX v2.0 — Starting All Services
echo  ================================================
echo.

echo [1/3] Starting ML + Domain Intelligence Servers...
echo       (Port 5001 = ML Server, Port 5002 = Domain Intel)
start "GuardeX ML+Intel" cmd /k "cd /d "%~dp0ml-model" && python install_and_run.py"
timeout /t 6 /nobreak >nul

echo [2/3] Starting Backend API (Node.js port 4000)...
start "GuardeX Backend" cmd /k "cd /d "%~dp0backend" && npm install && npm run dev"
timeout /t 4 /nobreak >nul

echo [3/3] Starting Frontend Dashboard (Next.js port 3000)...
start "GuardeX Frontend" cmd /k "cd /d "%~dp0frontend" && npm install && npm run dev"

echo.
echo  ================================================
echo   Services starting in separate windows.
echo   Wait ~30 seconds, then:
echo.
echo   Dashboard:  http://localhost:3000
echo   API:        http://localhost:4000/api/health
echo   ML Server:  http://localhost:5001/health
echo   Domain Intel: http://localhost:5002/health
echo.
echo   Chrome Extension:
echo   chrome://extensions -> Load unpacked
echo   -> Select: chrome-extension/ folder
echo  ================================================
echo.
pause
