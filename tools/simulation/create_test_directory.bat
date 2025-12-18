@echo off
setlocal enabledelayedexpansion

REM =====================================================
REM Personal Directory Generator - PARALLEL VERSION
REM Creates a realistic user document folder structure
REM with various file types using parallel processing
REM Usage: create_test_directory.bat [--auto|--delete]
REM =====================================================

REM Default to test_files directory (safer)
set "BASE_DIR=%~dp0test_files"
set "USE_REAL_FOLDERS=0"
set "SCRIPT_VERSION=2.2"
set "AUTO_MODE=0"

REM Check for command line arguments
if /i "%~1"=="--auto" goto CREATE_AUTO
if /i "%~1"=="-auto" goto CREATE_AUTO
if /i "%~1"=="/auto" goto CREATE_AUTO
if /i "%~1"=="--real" goto SET_REAL_FOLDERS
if /i "%~1"=="-real" goto SET_REAL_FOLDERS
if /i "%~1"=="/real" goto SET_REAL_FOLDERS
if /i "%~1"=="--delete" goto DELETE_FILES
if /i "%~1"=="-delete" goto DELETE_FILES
if /i "%~1"=="/delete" goto DELETE_FILES
goto MAIN_MENU

:SET_REAL_FOLDERS
set "BASE_DIR=%USERPROFILE%"
set "USE_REAL_FOLDERS=1"
if /i "%~2"=="--auto" set "AUTO_MODE=1"
goto CREATE_AUTO

REM =================================================
REM MAIN MENU
REM =================================================
:MAIN_MENU
cls
echo =====================================================
echo    TEST FILES MANAGER
echo =====================================================
echo.
echo    Current Mode: test_files directory (safe)
echo    Target: %BASE_DIR%
echo    Version: %SCRIPT_VERSION%
echo.
echo =====================================================
echo    MENU OPTIONS
echo =====================================================
echo.
echo    1. Create Test Files (in test_files folder)
echo    2. Create Test Files (in REAL user folders) [DANGER]
echo    3. Delete Test Files
echo    4. Quit
echo.
echo =====================================================
echo.
set /p "CHOICE=Please select an option (1-4): "

if "%CHOICE%"=="1" goto CREATE_FILES_SAFE
if "%CHOICE%"=="2" goto CREATE_FILES_REAL
if "%CHOICE%"=="3" goto DELETE_FILES
if "%CHOICE%"=="4" goto QUIT
echo.
echo [!] Invalid choice. Please select 1-4.
timeout /t 2 >nul
goto MAIN_MENU

REM =================================================
REM CREATE FILES - SAFE MODE (test_files)
REM =================================================
:CREATE_FILES_SAFE
set "BASE_DIR=%~dp0test_files"
set "USE_REAL_FOLDERS=0"
goto CREATE_FILES

REM =================================================
REM CREATE FILES - REAL FOLDERS MODE
REM =================================================
:CREATE_FILES_REAL
set "BASE_DIR=%USERPROFILE%"
set "USE_REAL_FOLDERS=1"
goto CREATE_FILES

REM =================================================
REM CREATE FILES
REM =================================================
:CREATE_FILES
cls
echo =====================================================
echo    CREATE TEST FILES
echo =====================================================
echo.

if "%USE_REAL_FOLDERS%"=="1" (
    echo    Target: REAL User Folders
    echo    Base Directory: %BASE_DIR%
    echo.
    echo [WARNING] Files will be created in your ACTUAL user folders!
) else (
    echo    Target: Safe Test Directory
    echo    Base Directory: %BASE_DIR%
    echo.
)

echo.
set /p "CONFIRM=Continue? (Y/N): "
if /i not "!CONFIRM!"=="Y" (
    echo [*] Cancelled.
    pause
    goto MAIN_MENU
)

REM If using test_files and directory exists, ask to delete
if "%USE_REAL_FOLDERS%"=="0" (
    if exist "%BASE_DIR%" (
        echo.
        echo [!] Directory already exists: %BASE_DIR%
        set /p "RECREATE=Delete and recreate? (Y/N): "
        if /i "!RECREATE!"=="Y" (
            echo [*] Removing existing directory...
            rmdir /s /q "%BASE_DIR%"
        ) else (
            echo [*] Cancelled.
            pause
            goto MAIN_MENU
        )
    )
)

goto DO_CREATE

:CREATE_AUTO
set "AUTO_MODE=1"
if "%USE_REAL_FOLDERS%"=="0" (
    if exist "%BASE_DIR%" (
        echo [*] Auto mode: Removing existing test_files directory...
        rmdir /s /q "%BASE_DIR%"
    )
)
goto DO_CREATE

:DO_CREATE

echo.
if "%USE_REAL_FOLDERS%"=="1" (
    echo [*] Creating directory structure in user folders...
) else (
    echo [*] Creating directory structure in test_files...
)
echo [*] Base Directory: %BASE_DIR%
echo.

REM Create directories based on mode
if "%USE_REAL_FOLDERS%"=="0" (
    REM Create complete directory structure for test_files
    mkdir "%BASE_DIR%"
    mkdir "%BASE_DIR%\Documents\Work"
    mkdir "%BASE_DIR%\Documents\Personal"
    mkdir "%BASE_DIR%\Documents\Finance"
    mkdir "%BASE_DIR%\Documents\Projects\ProjectAlpha"
    mkdir "%BASE_DIR%\Documents\Projects\ProjectBeta"
    mkdir "%BASE_DIR%\Pictures\Vacation2024"
    mkdir "%BASE_DIR%\Pictures\Family"
    mkdir "%BASE_DIR%\Pictures\Screenshots"
    mkdir "%BASE_DIR%\Music\Playlists"
    mkdir "%BASE_DIR%\Videos"
    mkdir "%BASE_DIR%\Downloads"
    mkdir "%BASE_DIR%\Desktop"
    mkdir "%BASE_DIR%\Backup\OldFiles"
    mkdir "%BASE_DIR%\Config"
) else (
    REM Create only subdirectories in existing user folders
    if not exist "%BASE_DIR%\Documents\Work" mkdir "%BASE_DIR%\Documents\Work"
    if not exist "%BASE_DIR%\Documents\Personal" mkdir "%BASE_DIR%\Documents\Personal"
    if not exist "%BASE_DIR%\Documents\Finance" mkdir "%BASE_DIR%\Documents\Finance"
    if not exist "%BASE_DIR%\Documents\Projects\ProjectAlpha" mkdir "%BASE_DIR%\Documents\Projects\ProjectAlpha"
    if not exist "%BASE_DIR%\Documents\Projects\ProjectBeta" mkdir "%BASE_DIR%\Documents\Projects\ProjectBeta"
    if not exist "%BASE_DIR%\Pictures\Vacation2024" mkdir "%BASE_DIR%\Pictures\Vacation2024"
    if not exist "%BASE_DIR%\Pictures\Family" mkdir "%BASE_DIR%\Pictures\Family"
    if not exist "%BASE_DIR%\Pictures\Screenshots" mkdir "%BASE_DIR%\Pictures\Screenshots"
    if not exist "%BASE_DIR%\Music\Playlists" mkdir "%BASE_DIR%\Music\Playlists"
    if not exist "%BASE_DIR%\Backup\OldFiles" mkdir "%BASE_DIR%\Backup\OldFiles"
    if not exist "%BASE_DIR%\Config" mkdir "%BASE_DIR%\Config"
)

echo [+] Directory structure created.
echo.
echo [*] Creating files in parallel...
echo.

REM Call PowerShell script for parallel file creation
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0create_files_parallel.ps1" -BaseDir "%BASE_DIR%"

echo.
echo =====================================================
echo    GENERATION COMPLETE
echo =====================================================
echo.
echo [+] Directory: %BASE_DIR%
echo.
echo [+] File types: txt, docx, xlsx, pptx, pdf, csv, json,
echo     xml, ini, log, bmp, jpg, png, gif, psd, mp3, wav,
echo     flac, mp4, avi, mkv, zip, rar, 7z, exe, dll, msi,
echo     db, m3u, srt, html, iso
echo.
echo [+] Includes large files (100-200 MB each)
echo.
echo =====================================================

if "%AUTO_MODE%"=="1" exit /b 0
pause
goto MAIN_MENU

REM =================================================
REM DELETE FILES
REM =================================================
:DELETE_FILES
cls
echo =====================================================
echo    DELETE TEST FILES
echo =====================================================
echo.

REM Check if test_files directory exists
if exist "%~dp0test_files" (
    echo    Option A: Delete test_files directory
    echo    Location: %~dp0test_files
    echo.
)

REM Check if test folders exist in real user folders
set "REAL_FOLDERS_EXIST=0"
if exist "%USERPROFILE%\Documents\Work" set "REAL_FOLDERS_EXIST=1"
if exist "%USERPROFILE%\Documents\Personal" set "REAL_FOLDERS_EXIST=1"
if exist "%USERPROFILE%\Documents\Finance" set "REAL_FOLDERS_EXIST=1"

if "%REAL_FOLDERS_EXIST%"=="1" (
    echo    Option B: Delete test folders from real user directories
    echo    Location: %USERPROFILE%
    echo    Folders: Documents\Work, Personal, Finance, Projects, etc.
    echo.
)

if not exist "%~dp0test_files" if "%REAL_FOLDERS_EXIST%"=="0" (
    echo [!] No test files found to delete.
    echo.
    pause
    goto MAIN_MENU
)

echo =====================================================
echo    SELECT DELETION TARGET
echo =====================================================
echo.
if exist "%~dp0test_files" echo    1. Delete test_files directory ONLY
if "%REAL_FOLDERS_EXIST%"=="1" echo    2. Delete test folders from REAL user folders
echo    3. Delete BOTH (test_files and real folders)
echo    4. Cancel
echo.
set /p "DELETE_CHOICE=Select option: "

if "%DELETE_CHOICE%"=="1" goto DELETE_TEST_DIR
if "%DELETE_CHOICE%"=="2" goto DELETE_REAL_FOLDERS
if "%DELETE_CHOICE%"=="3" goto DELETE_BOTH
if "%DELETE_CHOICE%"=="4" (
    echo [*] Cancelled.
    pause
    goto MAIN_MENU
)
echo [!] Invalid choice.
timeout /t 2 >nul
goto DELETE_FILES

REM Delete test_files directory only
:DELETE_TEST_DIR
cls
echo =====================================================
echo    DELETE TEST_FILES DIRECTORY
echo =====================================================
echo.
echo [*] Target: %~dp0test_files
echo.

if not exist "%~dp0test_files" (
    echo [!] Directory does not exist.
    pause
    goto MAIN_MENU
)

REM Count files
set "FILE_COUNT=0"
for /r "%~dp0test_files" %%F in (*) do set /a FILE_COUNT+=1

echo [*] Found %FILE_COUNT% file(s) in test_files directory
echo.
echo [WARNING] This will permanently delete the entire test_files directory!
echo.
set /p "CONFIRM=Are you sure? (Y/N): "

if /i not "!CONFIRM!"=="Y" (
    echo [*] Cancelled.
    pause
    goto MAIN_MENU
)

echo.
echo [*] Deleting test_files directory...
rmdir /s /q "%~dp0test_files"

if not exist "%~dp0test_files" (
    echo [+] test_files directory successfully deleted!
) else (
    echo [!] Error: Some files could not be deleted.
)

echo.
pause
goto MAIN_MENU

REM Delete test folders from real user folders
:DELETE_REAL_FOLDERS
cls
echo =====================================================
echo    DELETE TEST FOLDERS FROM REAL USER DIRECTORIES
echo =====================================================
echo.
echo    This will delete ONLY the test folders created:
echo    - Documents\Work, Personal, Finance, Projects
echo    - Pictures\Vacation2024, Family, Screenshots
echo    - Music\Playlists
echo    - Backup\OldFiles
echo    - Config
echo.
echo    Base Directory: %USERPROFILE%
echo.

REM Define folders to delete
set "DELETE_FOLDERS="
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Work""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Personal""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Finance""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Projects""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Vacation2024""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Family""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Screenshots""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Music\Playlists""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Backup""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Config""

REM Count total files
set "TOTAL_FILES=0"
for %%D in (%DELETE_FOLDERS%) do (
    if exist %%D (
        for /r %%D %%F in (*) do set /a TOTAL_FILES+=1
    )
)

echo [*] Found approximately %TOTAL_FILES% test file(s) to delete
echo.
echo [WARNING] This will permanently delete the test files from your user folders!
echo.
set /p "CONFIRM=Are you sure? (Y/N): "

if /i not "!CONFIRM!"=="Y" (
    echo [*] Cancelled.
    pause
    goto MAIN_MENU
)

echo.
echo [*] Deleting test folders from user directories...

for %%D in (%DELETE_FOLDERS%) do (
    if exist %%D (
        echo [*] Deleting %%D...
        rmdir /s /q %%D 2>nul
    )
)

echo.
echo [+] Test folders successfully deleted from user directories!
echo.
pause
goto MAIN_MENU

REM Delete both
:DELETE_BOTH
cls
echo =====================================================
echo    DELETE ALL TEST FILES (BOTH LOCATIONS)
echo =====================================================
echo.
echo    This will delete:
echo    1. test_files directory
echo    2. Test folders from real user directories
echo.
echo [WARNING] This will permanently delete ALL test files!
echo.
set /p "CONFIRM=Are you sure? (Y/N): "

if /i not "!CONFIRM!"=="Y" (
    echo [*] Cancelled.
    pause
    goto MAIN_MENU
)

echo.
echo [*] Deleting all test files...

REM Delete test_files directory
if exist "%~dp0test_files" (
    echo [*] Deleting test_files directory...
    rmdir /s /q "%~dp0test_files"
)

REM Delete from real folders
set "DELETE_FOLDERS="
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Work""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Personal""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Finance""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Documents\Projects""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Vacation2024""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Family""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Pictures\Screenshots""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Music\Playlists""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Backup""
set "DELETE_FOLDERS=%DELETE_FOLDERS% "%USERPROFILE%\Config""

for %%D in (%DELETE_FOLDERS%) do (
    if exist %%D (
        echo [*] Deleting %%D...
        rmdir /s /q %%D 2>nul
    )
)

echo.
echo [+] All test files successfully deleted!
echo.
pause
goto MAIN_MENU

REM =================================================
REM QUIT
REM =================================================
:QUIT
cls
echo.
echo [*] Exiting...
echo.
exit /b 0

