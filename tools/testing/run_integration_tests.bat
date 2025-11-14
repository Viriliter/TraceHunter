@echo off
REM ============================================================================
REM Integration Test Runner
REM ============================================================================

SET "PROJECT_ROOT=%~dp0..\.."
FOR %%I IN ("%PROJECT_ROOT%") DO SET "PROJECT_ROOT=%%~fI"

REM -----------------------------
REM Generate coverage report folder (if not exists)
REM -----------------------------
SET "COVERAGE_DIR=%PROJECT_ROOT%\reports\coverage\integration"
IF NOT EXIST "%COVERAGE_DIR%" mkdir "%COVERAGE_DIR%"

REM -----------------------------
REM Run integration tests with coverage
REM -----------------------------
echo Running integration tests...
python -m pytest "%PROJECT_ROOT%\tests\integration" -v ^
    --cov="%PROJECT_ROOT%\backend" ^
    --cov-report=term-missing ^
    --cov-report=html:"%COVERAGE_DIR%\html"