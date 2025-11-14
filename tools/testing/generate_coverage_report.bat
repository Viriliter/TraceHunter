@echo off
REM ============================================================================
REM Coverage Report Generator
REM Generates detailed coverage reports without running tests
REM ============================================================================

SET "PROJECT_ROOT=%~dp0..\.."
FOR %%I IN ("%PROJECT_ROOT%") DO SET "PROJECT_ROOT=%%~fI"

REM ===============================
REM Generate coverage report folder (if not exists)
REM ===============================
SET "COVERAGE_DIR=%PROJECT_ROOT%\reports\coverage"

IF NOT EXIST "%COVERAGE_DIR%\html" mkdir "%COVERAGE_DIR%\html"

REM ===============================
REM Run coverage
REM ===============================
echo Generating coverage report...
python -m coverage html
python -m coverage report

REM ===============================
REM Open HTML report
REM ===============================
echo.
echo Coverage report generated at: %COVERAGE_DIR%\html\index.html
start "" "%COVERAGE_DIR%\html\index.html"


