@echo off
REM ============================================================================
REM Quick Unit Test Runner (Unit Tests Only)
REM ============================================================================

REM -----------------------------
REM Resolve project root (assuming this script is in scripts/ or tools/)
REM -----------------------------
SET "PROJECT_ROOT=%~dp0..\.."
FOR %%I IN ("%PROJECT_ROOT%") DO SET "PROJECT_ROOT=%%~fI"

echo Project root: %PROJECT_ROOT%
echo.

REM -----------------------------
REM Check if pytest is installed
REM -----------------------------
python -c "import pytest" 2>nul
if errorlevel 1 (
    echo [ERROR] pytest is not installed!
    echo Installing required test dependencies...
    python -m pip install -r "%PROJECT_ROOT%\requirements.txt"
    echo.
)

REM -----------------------------
REM Run unit tests with coverage
REM -----------------------------
echo [INFO] Running unit tests with coverage analysis...
python -m pytest "%PROJECT_ROOT%\tests\unit" -v ^
    --cov="%PROJECT_ROOT%\backend" ^
    --cov-report=term-missing ^
    --cov-report=html:"%PROJECT_ROOT%\reports\coverage\unit/html" ^
    --cov-report=xml:"%PROJECT_ROOT%\reports\coverage\unit/coverage.xml" ^
    --junitxml="%PROJECT_ROOT%\reports\junit/unit-junit.xml"

REM -----------------------------
REM Open HTML coverage report automatically
REM -----------------------------
IF EXIST "%PROJECT_ROOT%\reports\coverage\unit/html/index.html" (
    echo [INFO] Opening HTML coverage report...
    start "" "%PROJECT_ROOT%\reports\coverage\unit/html/index.html"
)
