@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ==========================================================
REM RansomwareDetector - One-shot installer for Windows (with winget -> Chocolatey fallback)
REM ==========================================================

REM --- Jump to main script (skip helper functions) ---
goto :main

REM --- Helpers ------------------------------------------------
:compare_versions
    set "VER_FOUND=%~1"
    set "VER_REQ=%~2"
    powershell -NoProfile -Command "if ([version]'%VER_FOUND%' -ge [version]'%VER_REQ%') { exit 0 } else { exit 1 }"
    exit /b %errorlevel%

:ask_yes_no
    set "ASK_PROMPT=%~1"
    set "ASK_RESULT=0"
    choice /M "%ASK_PROMPT%"
    if errorlevel 2 ( set ASK_RESULT=0 ) else ( set ASK_RESULT=1 )
    goto :eof

:detect_python_version
    set PY_VER=
    for /f "tokens=2 delims= " %%v in ('python --version 2^>^&1') do set PY_VER=%%v
    goto :eof

:detect_node_version
    set NODE_VER=
    for /f "delims=v" %%v in ('node --version 2^>NUL') do set NODE_VER=%%v
    goto :eof

:ensure_choco
    where choco >NUL 2>&1
    if errorlevel 1 (
        call :ask_yes_no "Chocolatey not found. Install Chocolatey now (requires admin)?"
        if "!ASK_RESULT!"=="1" (
            if "!IS_ADMIN!"=="1" (
                powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-ExecutionPolicy Bypass -Scope Process -Force; Invoke-WebRequest https://community.chocolatey.org/install.ps1 -UseBasicParsing | Invoke-Expression"
            ) else (
                powershell -NoProfile -Command "Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command','Invoke-WebRequest https://community.chocolatey.org/install.ps1 -UseBasicParsing | Invoke-Expression' -Verb RunAs"
            )
        )
    )
    where choco >NUL 2>&1
    if not errorlevel 1 ( set CHOCO_AVAILABLE=1 ) else ( set CHOCO_AVAILABLE=0 )
    goto :eof

REM --- Main Script Start --------------------------------------------------
:main
cd /d "%~dp0.."
echo [INFO] Working directory: %cd%

REM Check admin privileges
set IS_ADMIN=0
net session >NUL 2>&1
if not errorlevel 1 set IS_ADMIN=1
if "!IS_ADMIN!"=="1" ( echo [INFO] Running with administrative privileges. ) else ( echo [INFO] Not running as Administrator. Some installs will request elevation. )

REM Check winget availability
set HAS_WINGET=0
where winget >NUL 2>&1
if not errorlevel 1 set HAS_WINGET=1
if "!HAS_WINGET!"=="0" (
    echo [WARN] winget not found. Will attempt Chocolatey fallback where possible.
)

REM Check/Prepare Chocolatey
set CHOCO_AVAILABLE=0
where choco >NUL 2>&1
if not errorlevel 1 set CHOCO_AVAILABLE=1
if "!HAS_WINGET!"=="0" (
    if "!CHOCO_AVAILABLE!"=="0" (
        call :ensure_choco
    )
) else (
    REM Still detect chocolatey for fallback use
    if "!CHOCO_AVAILABLE!"=="0" (
        call :ensure_choco
    )
)

REM ---------------- Python ----------------
where python >NUL 2>&1
if errorlevel 1 (
    echo [WARN] Python not found.
    if "!HAS_WINGET!"=="1" (
        call :ask_yes_no "Install Python 3.13 via winget?"
        if "!ASK_RESULT!"=="1" (
            if "!IS_ADMIN!"=="1" (
                winget install -e --id Python.Python.3.13
            ) else (
                powershell -NoProfile -Command "Start-Process winget -ArgumentList 'install','-e','--id','Python.Python.3.13' -Verb RunAs"
            )
            if errorlevel 1 (
                echo [WARN] winget Python install failed. Trying Chocolatey fallback...
                call :ensure_choco
                if "!CHOCO_AVAILABLE!"=="1" (
                    choco install -y python --version=3.13.0 || echo [ERROR] Chocolatey Python install failed.
                ) else (
                    echo [WARN] Chocolatey unavailable. Python install skipped.
                )
            )
        ) else (
            echo [INFO] User skipped winget Python install.
            if "!CHOCO_AVAILABLE!"=="1" (
                call :ask_yes_no "Install Python 3.13 via Chocolatey instead?"
                if "!ASK_RESULT!"=="1" (
                    choco install -y python --version=3.13.0 || echo [ERROR] Chocolatey Python install failed.
                ) else (
                    echo [INFO] Skipping Python installation entirely.
                )
            )
        )
    ) else (
        echo [INFO] Using Chocolatey fallback for Python.
        if "!CHOCO_AVAILABLE!"=="1" (
            call :ask_yes_no "Install Python 3.13 via Chocolatey?"
            if "!ASK_RESULT!"=="1" (
                choco install -y python --version=3.13.0 || echo [ERROR] Chocolatey Python install failed.
            ) else (
                echo [INFO] Skipping Python installation.
            )
        ) else (
            echo [ERROR] Neither winget nor Chocolatey available for Python installation.
        )
    )
) else (
    call :detect_python_version
    if defined PY_VER (
        echo [INFO] Detected Python !PY_VER!
        call :compare_versions !PY_VER! 3.11.0
        if errorlevel 1 (
            echo [WARN] Python ^< 3.11 detected. Recommended upgrade to 3.13.
            call :ask_yes_no "Upgrade Python via winget (Y) or fallback later?"
            if "!ASK_RESULT!"=="1" (
                if "!HAS_WINGET!"=="1" (
                    if "!IS_ADMIN!"=="1" (
                        winget install -e --id Python.Python.3.13
                    ) else (
                        powershell -NoProfile -Command "Start-Process winget -ArgumentList 'install','-e','--id','Python.Python.3.13' -Verb RunAs"
                    )
                    if errorlevel 1 (
                        echo [WARN] winget Python upgrade failed. Trying Chocolatey...
                        call :ensure_choco
                        if "!CHOCO_AVAILABLE!"=="1" (
                            choco install -y python --version=3.13.0 || echo [ERROR] Chocolatey Python upgrade failed.
                        ) else (
                            echo [ERROR] Chocolatey not available. Upgrade skipped.
                        )
                    )
                ) else (
                    echo [INFO] winget unavailable; trying Chocolatey upgrade.
                    if "!CHOCO_AVAILABLE!"=="1" (
                        choco install -y python --version=3.13.0 || echo [ERROR] Chocolatey Python upgrade failed.
                    ) else (
                        echo [ERROR] Cannot upgrade Python.
                    )
                )
            ) else (
                echo [INFO] Keeping existing Python version.
            )
        ) else (
            echo [INFO] Python version is sufficient.
        )
    ) else (
        echo [WARN] Could not parse Python version ^(continuing^).
    )
)

REM Ensure pip, venv and backend deps
where python >NUL 2>&1
if errorlevel 1 (
    echo [ERROR] Python unavailable after installation attempts. Skipping backend setup.
    goto :skip_backend
)

if exist .venv (
    echo [INFO] Virtual environment ^(.venv^) already exists.
) else (
    echo [INFO] Creating virtual environment ^(.venv^)...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] venv creation failed. Backend setup aborted.
        goto :skip_backend
    )
    echo [INFO] Virtual environment created successfully.
)

if not exist .venv\Scripts\python.exe (
    echo [ERROR] Virtual environment Python executable not found at .venv\Scripts\python.exe
    goto :skip_backend
)

echo [INFO] Using Python from virtual environment: .venv\Scripts\python.exe
echo [INFO] Upgrading pip in virtual environment...
.venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 (
    echo [WARN] pip upgrade failed, continuing anyway...
)

if not exist requirements.txt (
    echo [WARN] requirements.txt not found. Skipping backend dependency installation.
    goto :skip_backend
)

echo [INFO] Installing backend requirements into virtual environment...
.venv\Scripts\pip.exe install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install requirements.txt into venv.
) else (
    echo [INFO] Backend requirements installed successfully into venv.
)

:skip_backend

REM ---------------- Node / NPM ----------------
where node >NUL 2>&1
if errorlevel 1 (
    echo [WARN] Node.js not found.
    if "!HAS_WINGET!"=="1" (
        call :ask_yes_no "Install Node.js LTS via winget?"
        if "!ASK_RESULT!"=="1" (
            if "!IS_ADMIN!"=="1" (
                winget install -e --id OpenJS.NodeJS.LTS
            ) else (
                powershell -NoProfile -Command "Start-Process winget -ArgumentList 'install','-e','--id','OpenJS.NodeJS.LTS' -Verb RunAs"
            )
            if errorlevel 1 (
                echo [WARN] winget Node install failed. Trying Chocolatey...
                call :ensure_choco
                if "!CHOCO_AVAILABLE!"=="1" (
                    choco install -y nodejs-lts || choco install -y nodejs || echo [ERROR] Chocolatey Node install failed.
                ) else (
                    echo [ERROR] Chocolatey not available. Node install skipped.
                )
            )
        ) else (
            echo [INFO] User skipped Node winget install.
            if "!CHOCO_AVAILABLE!"=="1" (
                call :ask_yes_no "Install Node.js LTS via Chocolatey instead?"
                if "!ASK_RESULT!"=="1" (
                    choco install -y nodejs-lts || choco install -y nodejs || echo [ERROR] Chocolatey Node install failed.
                ) else (
                    echo [INFO] Skipping Node.js installation.
                )
            )
        )
    ) else (
        echo [INFO] winget unavailable; trying Chocolatey for Node.
        if "!CHOCO_AVAILABLE!"=="1" (
            call :ask_yes_no "Install Node.js LTS via Chocolatey?"
            if "!ASK_RESULT!"=="1" (
                choco install -y nodejs-lts || choco install -y nodejs || echo [ERROR] Chocolatey Node install failed.
            ) else (
                echo [INFO] Skipping Node.js installation.
            )
        ) else (
            echo [ERROR] Cannot install Node.js ^(no winget/choco^).
        )
    )
) else (
    call :detect_node_version
    if defined NODE_VER (
        echo [INFO] Detected Node.js !NODE_VER!
        call :compare_versions !NODE_VER! 18.0.0
        if errorlevel 1 (
            echo [WARN] Node.js ^< 18 detected. Consider upgrading.
            call :ask_yes_no "Upgrade Node.js LTS via winget?"
            if "!ASK_RESULT!"=="1" (
                if "!HAS_WINGET!"=="1" (
                    if "!IS_ADMIN!"=="1" (
                        winget install -e --id OpenJS.NodeJS.LTS
                    ) else (
                        powershell -NoProfile -Command "Start-Process winget -ArgumentList 'install','-e','--id','OpenJS.NodeJS.LTS' -Verb RunAs"
                    )
                    if errorlevel 1 (
                        echo [WARN] winget Node upgrade failed. Trying Chocolatey...
                        call :ensure_choco
                        if "!CHOCO_AVAILABLE!"=="1" (
                            choco install -y nodejs-lts || choco install -y nodejs || echo [ERROR] Chocolatey Node upgrade failed.
                        ) else (
                            echo [ERROR] Chocolatey not available. Upgrade skipped.
                        )
                    )
                ) else (
                    echo [INFO] winget unavailable; using Chocolatey for upgrade.
                    if "!CHOCO_AVAILABLE!"=="1" (
                        choco install -y nodejs-lts || choco install -y nodejs || echo [ERROR] Chocolatey Node upgrade failed.
                    ) else (
                        echo [ERROR] Cannot upgrade Node.js.
                    )
                )
            ) else (
                echo [INFO] Keeping existing Node.js version.
            )
        ) else (
            echo [INFO] Node.js version is sufficient.
        )
    ) else (
        echo [WARN] Could not parse Node.js version.
    )
)

REM Install frontend dependencies
if exist frontend\package.json (
    pushd frontend
    where npm >NUL 2>&1
    if errorlevel 1 (
        echo [WARN] npm not found. Skipping frontend dependency installation.
    ) else (
        if exist package-lock.json (
            echo [INFO] Running npm ci ^(frontend^)...
            npm ci || echo [ERROR] npm ci failed.
        ) else (
            echo [INFO] Running npm install ^(frontend^)...
            npm install || echo [ERROR] npm install failed.
        )
    )
    popd
) else (
    echo [INFO] frontend\package.json not found. Skipping frontend setup.
)

REM ---------------- Redis ----------------
where redis-server >NUL 2>&1
if errorlevel 1 (
    echo [INFO] Redis server not found.
    call :ask_yes_no "Install Redis ^(Y^) or skip ^(N^)?"
    if "!ASK_RESULT!"=="1" (
        if "!HAS_WINGET!"=="1" (
            if "!IS_ADMIN!"=="1" (
                winget install -e --id tporadowski.Redis-64 || winget install -e --id Redis.Redis
            ) else (
                powershell -NoProfile -Command "Start-Process winget -ArgumentList 'install','-e','--id','tporadowski.Redis-64' -Verb RunAs"
            )
            if errorlevel 1 (
                echo [WARN] winget Redis install failed. Trying Chocolatey...
                call :ensure_choco
                if "!CHOCO_AVAILABLE!"=="1" (
                    choco install -y redis-64 || choco install -y redis || echo [ERROR] Chocolatey Redis install failed.
                ) else (
                    echo [ERROR] Chocolatey not available. Redis install skipped.
                )
            )
        ) else (
            echo [INFO] winget unavailable; using Chocolatey for Redis.
            if "!CHOCO_AVAILABLE!"=="1" (
                choco install -y redis-64 || choco install -y redis || echo [ERROR] Chocolatey Redis install failed.
            ) else (
                echo [ERROR] Cannot install Redis ^(no winget/choco^).
            )
        )
    ) else (
        echo [INFO] Skipping Redis installation.
    )
) else (
    echo [INFO] Redis server already installed. Skipping.
)

REM ---------------- Install Sysmon ----------------
if exist scripts\install_sysmon.bat (
    call :ask_yes_no "Run scripts\\install_sysmon.bat with elevation?"
    if "!ASK_RESULT!"=="1" (
        if "!IS_ADMIN!"=="1" (
            echo [INFO] Running install_sysmon.bat as Administrator...
            call scripts\install_sysmon.bat
        ) else (
            echo [INFO] Elevating install_sysmon.bat...
            powershell -NoProfile -Command "Start-Process -FilePath '%cd%\scripts\install_sysmon.bat' -Verb RunAs"
        )
    ) else (
        echo [INFO] Skipping Sysmon installation.
    )
) else (
    echo [WARN] scripts\install_sysmon.bat not found. Skipping.
)

echo.
echo [DONE] Environment setup complete.
echo [TIP] Activate environment: call .venv\Scripts\activate ^&^& cd frontend ^&^& npm start
exit /b 0

