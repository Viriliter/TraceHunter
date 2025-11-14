@echo off
REM ============================================================================
REM Automated Test Runner for ThreatHunter
REM This script runs all unit tests with coverage reporting
REM ============================================================================

echo ============================================================
echo ThreatHunter - Automated Test Suite
echo ============================================================
echo.

SET "PROJECT_ROOT=%~dp0..\.."
FOR %%I IN ("%PROJECT_ROOT%") DO SET "PROJECT_ROOT=%%~fI"

REM -----------------------------
REM Resolve project root
REM -----------------------------
SET "PROJECT_ROOT=%~dp0..\.."
FOR %%I IN ("%PROJECT_ROOT%") DO SET "PROJECT_ROOT=%%~fI"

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

REM Create test reports directory if it doesn't exist
SET "REPORTS_DIR=%PROJECT_ROOT%\reports"
SET "COVERAGE_DIR=%REPORTS_DIR%\coverage"
SET "JUNIT_DIR=%REPORTS_DIR%\junit"
SET "LOG_DIR=%REPORTS_DIR%\logs"

IF NOT EXIST "%REPORTS_DIR%" mkdir "%REPORTS_DIR%"
IF NOT EXIST "%COVERAGE_DIR%" mkdir "%COVERAGE_DIR%"
IF NOT EXIST "%JUNIT_DIR%" mkdir "%JUNIT_DIR%"
IF NOT EXIST "%LOG_DIR%" mkdir "%LOG_DIR%"

REM -----------------------------
REM Run all tests with coverage, save logs and reports
REM -----------------------------

echo [INFO] Starting test execution...
echo [INFO] This may take a minute - generating reports...
echo.

REM Use absolute paths for reports
python -m pytest "%PROJECT_ROOT%\tests" ^
    --junitxml="%JUNIT_DIR%\junit.xml" ^
    --cov="%PROJECT_ROOT%\backend" ^
    --cov-report=html:"%COVERAGE_DIR%\html" ^
    --cov-report=xml:"%COVERAGE_DIR%\coverage.xml" ^
    --log-file="%LOG_DIR%\pytest.log" ^
    -v

echo.
echo [INFO] Finalizing reports... Please wait...
echo.

REM -----------------------------
REM Handle test result
REM -----------------------------
IF errorlevel 1 (
    echo.
    echo [FAIL] Some tests failed! Check the report above.
    echo.
    pause
    exit /b 1
) ELSE (
    echo.
    echo [SUCCESS] All tests passed!
    echo.
    echo ============================================================
    echo Test Reports Generated:
    echo ============================================================
    echo   - HTML Report:     %REPORTS_DIR%\report.html
    echo   - Coverage HTML:   %COVERAGE_DIR%\html\index.html
    echo   - Coverage XML:    %COVERAGE_DIR%\coverage.xml
    echo   - JUnit XML:       %JUNIT_DIR%\junit.xml
    echo   - Test Log:        %LOG_DIR%\pytest.log
    echo ============================================================
    echo.
    echo Opening coverage report...
    start "" "%COVERAGE_DIR%\html\index.html"
    pause
    exit /b 0
)
