@echo off
setlocal enabledelayedexpansion

:: ============================================
:: Sysmon Auto Installer / Updater Script
:: ============================================
:: Author: <your name>
:: Purpose: Automatically install or update Sysmon using local sysmon.xml
:: Requirements: Run as Administrator
:: ============================================

:: Define variables
set "SYSMON_URL=https://download.sysinternals.com/files/Sysmon.zip"
set "SYSMON_ZIP=%TEMP%\Sysmon.zip"
set "SYSMON_DIR=%TEMP%\SysmonExtracted"
set "SYSMON_EXE=%SYSMON_DIR%\Sysmon64.exe"
set "CONFIG_FILE=%~dp0sysmon.xml"

echo ============================================
echo   Sysmon Setup Script
echo ============================================

:: Check for administrator rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Please run this script as Administrator.
    pause
    exit /b 1
)

:: Check if configuration file exists
if not exist "%CONFIG_FILE%" (
    echo [ERROR] sysmon.xml not found in script directory.
    echo Make sure sysmon.xml is located next to this .bat file.
    pause
    exit /b 1
)

:: Check if Sysmon service exists
sc query Sysmon64 >nul 2>&1
if %errorlevel% equ 0 (
    echo [INFO] Sysmon service detected.
    echo [ACTION] Updating configuration file...
    "%SystemRoot%\Sysmon64.exe" -c "%CONFIG_FILE%"
    if %errorlevel% equ 0 (
        echo [SUCCESS] Sysmon configuration updated successfully.
    ) else (
        echo [ERROR] Failed to update Sysmon configuration.
    )
    goto :end
)

:: If not installed, proceed with download
echo [INFO] Sysmon not found. Downloading from Microsoft...
powershell -Command "Invoke-WebRequest -Uri '%SYSMON_URL%' -OutFile '%SYSMON_ZIP%'"
if not exist "%SYSMON_ZIP%" (
    echo [ERROR] Download failed. Check your internet connection.
    pause
    exit /b 1
)

:: Extract Sysmon.zip
echo [INFO] Extracting Sysmon.zip...
powershell -Command "Expand-Archive -Path '%SYSMON_ZIP%' -DestinationPath '%SYSMON_DIR%' -Force"
if not exist "%SYSMON_EXE%" (
    echo [ERROR] Could not find Sysmon64.exe after extraction.
    pause
    exit /b 1
)

:: Install Sysmon with configuration
echo [INFO] Installing Sysmon...
"%SYSMON_EXE%" -accepteula -i "%CONFIG_FILE%"
if %errorlevel% equ 0 (
    echo [SUCCESS] Sysmon installed successfully.
) else (
    echo [ERROR] Sysmon installation failed.
    pause
    exit /b 1
)

:: Cleanup temporary files
echo [INFO] Cleaning up temporary files...
rd /s /q "%SYSMON_DIR%" >nul 2>&1
del "%SYSMON_ZIP%" >nul 2>&1

:end
echo ============================================
echo   Sysmon setup procedure complete.
echo   You can verify using: Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
echo ============================================
pause
endlocal
exit /b 0