import subprocess
import sys
from pathlib import Path
import time
import webbrowser

PROJECT_ROOT = Path(__file__).parent.parent
REPORTS_DIR = PROJECT_ROOT / "reports"
COVERAGE_DIR = REPORTS_DIR / "coverage"
JUNIT_DIR = REPORTS_DIR / "junit"
LOG_DIR = REPORTS_DIR / "logs"

def create_dirs():
    for d in [REPORTS_DIR, COVERAGE_DIR, JUNIT_DIR, LOG_DIR, COVERAGE_DIR / "html"]:
        d.mkdir(parents=True, exist_ok=True)

def check_pytest():
    try:
        import pytest
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(PROJECT_ROOT / "requirements.txt")])

def run_tests():
    pytest_args = [
        sys.executable, "-m", "pytest",
        str(PROJECT_ROOT / "tests"),
        "--cov=backend",
        f"--cov-report=html:{COVERAGE_DIR / 'html'}",
        f"--cov-report=xml:{COVERAGE_DIR / 'coverage.xml'}",
        f"--junitxml:{JUNIT_DIR / 'junit.xml'}",
        "-v"
    ]
    start_time = time.time()
    result = subprocess.run(pytest_args)
    duration = time.time() - start_time
    print(f"Tests finished in {duration:.2f} seconds")
    return result.returncode

def open_coverage():
    index_file = COVERAGE_DIR / "html" / "index.html"
    if index_file.exists():
        webbrowser.open(f"file:///{index_file.resolve()}")

def main():
    print("=" * 60)
    print("ThreatHunter - Automated Test Suite")
    print("=" * 60)
    print()

    check_pytest()
    create_dirs()

    exit_code = run_tests()
    if exit_code != 0:
        print("[FAIL] Some tests failed! Check logs for details.")
        sys.exit(1)
    else:
        print("[SUCCESS] All tests passed!")
        open_coverage()
        sys.exit(0)

if __name__ == "__main__":
    main()
