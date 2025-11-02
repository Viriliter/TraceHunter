@echo off
REM ========================================
REM Ransomware Detector - Server Starter
REM ========================================
REM This script initiates both backend and frontend servers

echo ========================================
echo Ransomware Detector Server Starter
echo ========================================
echo.

REM Check if Redis is running
echo [0/3] Checking Redis Server...
netstat -an | findstr ":6379" >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo WARNING: Redis server is not running on port 6379!
    echo.
    echo Redis is required for the application to work properly.
    echo Please start Redis server before continuing.
    echo.
    echo Options to start Redis:
    echo   1. If installed locally: redis-server
    echo   2. If using Docker: docker run -d -p 6379:6379 redis
    echo   3. If using WSL: wsl redis-server
    echo.
    echo Press any key to continue anyway, or Ctrl+C to exit and start Redis...
    pause
) else (
    echo Redis server is running on port 6379 - OK
)
echo.

REM Get the directory where the project is located
set "PROJECT_DIR=%~dp0"
set "PROJECT_DIR=%PROJECT_DIR:~0,-1%"
for %%i in ("%PROJECT_DIR%\..") do set "PROJECT_DIR=%%~fi"

REM Check if virtual environment exists
if exist "%PROJECT_DIR%\.venv\Scripts\activate.bat" (
    echo Found virtual environment (.venv)
    set "PYTHON_CMD=%PROJECT_DIR%\.venv\Scripts\python.exe"
    set "VENV_ACTIVATE=%PROJECT_DIR%\.venv\Scripts\activate.bat"
) else (
    echo Warning: Virtual environment not found, using system Python
    set "PYTHON_CMD=python"
    set "VENV_ACTIVATE="
)

REM Set defaults if not found
if not defined BACKEND_HOST set BACKEND_HOST=0.0.0.0
if not defined BACKEND_PORT set BACKEND_PORT=4100
if not defined FRONTEND_HOST set FRONTEND_HOST=localhost
if not defined FRONTEND_PORT set FRONTEND_PORT=4200

echo [1/3] Starting Flask Backend Server...
echo Backend will use configuration from .env file
echo Expected: http://127.0.0.1:%BACKEND_PORT%
echo Python: %PYTHON_CMD%
echo.

REM Initiate backend server (Python will read .env automatically)
if defined VENV_ACTIVATE (
    start "Flask Backend" cmd /k "cd /d "%PROJECT_DIR%" && call "%VENV_ACTIVATE%" && python "%PROJECT_DIR%\run.py""
) else (
    start "Flask Backend" cmd /k "cd /d "%PROJECT_DIR%" && "%PYTHON_CMD%" "%PROJECT_DIR%\run.py""
)

REM Wait a few seconds to ensure the backend starts before the frontend
timeout /t 3 /nobreak >nul

echo [2/3] Starting Angular Frontend Server...
echo Frontend: http://%FRONTEND_HOST%:%FRONTEND_PORT%
echo.

REM Initiate frontend server
start "Angular Frontend" cmd /k "cd /d "%PROJECT_DIR%\frontend" && npm start -- --host=%FRONTEND_HOST% --port=%FRONTEND_PORT%"

echo.
echo [3/3] Servers Started Successfully!
echo ========================================
echo Backend:  http://127.0.0.1:%BACKEND_PORT%
echo Frontend: http://%FRONTEND_HOST%:%FRONTEND_PORT%
echo ========================================
echo.
echo Configuration is managed in .env file
echo Edit .env to change ports and hosts
echo.
echo Press any key to open the application in browser...
pause >nul

REM Open the frontend in the default web browser
start http://%FRONTEND_HOST%:%FRONTEND_PORT%

echo.
echo Both servers are running in separate windows.
echo Close those windows to stop the servers.
echo.
pause
