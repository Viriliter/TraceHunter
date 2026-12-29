"""
Pytest configuration and shared fixtures for all tests
This file is automatically loaded by pytest and provides common fixtures
"""
import atexit
import shutil
import sys
import os
import json
import tempfile
import pytest
import yaml
from pathlib import Path
from unittest.mock import MagicMock, patch
from datetime import datetime

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


def _use_temporary_config():
    """
    Give this test process its own config file, so tests never read or write the real config.yaml.

    Runs at import time because importing backend loads the configuration immediately. Each
    pytest-xdist worker is a separate process and gets its own file.
    """
    config = yaml.safe_load((project_root / "default-config.yaml").read_text(encoding="utf-8"))

    # Keep monitors and indexing off, and stay away from a running Redis
    config["system_indexer"]["enabled"] = False
    for task in config["tasks"].values():
        task["enabled"] = False
    config["network"]["redis"].update(host="127.0.0.1", port=1)

    # Workers put theirs inside the main process's folder, which removes everything at the end.
    # They can't clean up themselves: pytest-xdist may kill them before atexit runs.
    main_config = os.environ.get("RANSOMWARE_DETECTOR_CONFIG")
    if "PYTEST_XDIST_WORKER" in os.environ and main_config:
        config_dir = Path(tempfile.mkdtemp(dir=Path(main_config).parent))
    else:
        config_dir = Path(tempfile.mkdtemp(prefix="ransomware-detector-tests-"))
        atexit.register(shutil.rmtree, config_dir, ignore_errors=True)
    config_path = config_dir / "config.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    os.environ["RANSOMWARE_DETECTOR_CONFIG"] = str(config_path)


_use_temporary_config()


# ============================================================================
# Session-level fixtures (run once per test session)
# ============================================================================

@pytest.fixture(scope="session")
def project_root_path():
    """Provide the project root path"""
    return project_root


@pytest.fixture(scope="session")
def test_data_dir(tmp_path_factory):
    """Create a temporary directory for test data that persists for the session"""
    return tmp_path_factory.mktemp("test_data")


# ============================================================================
# Function-level fixtures (run for each test)
# ============================================================================

@pytest.fixture
def temp_dir():
    """Provide a temporary directory for a single test"""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def temp_file(temp_dir):
    """Provide a temporary file for a single test"""
    temp_file = temp_dir / "test_file.txt"
    temp_file.write_text("test content")
    return temp_file


@pytest.fixture
def mock_config():
    """Provide a mock configuration dictionary"""
    return {
        "monitoring": {
            "enabled": True,
            "interval": 5,
            "modules": ["filesystem", "process", "network"]
        },
        "detection": {
            "enabled": True,
            "sensitivity": "high"
        },
        "response": {
            "enabled": True,
            "actions": ["alert", "log"]
        }
    }


@pytest.fixture
def mock_process_info():
    """Provide mock process information"""
    return {
        "pid": 1234,
        "name": "test_process.exe",
        "exe": "C:\\Test\\test_process.exe",
        "username": "TestUser",
        "create_time": 1234567890.0,
        "cmdline": ["C:\\Test\\test_process.exe", "--arg1"]
    }


@pytest.fixture
def sample_event_data():
    """Provide sample event data for testing"""
    return {
        "timestamp": datetime.now().isoformat(),
        "event_type": "MONITOR",
        "provider": "TestProvider",
        "data": {
            "action": "test_action",
            "details": "test details"
        }
    }


@pytest.fixture
def mock_message_broker():
    """Provide a mock message broker"""
    broker = MagicMock()
    broker.publish_sync = MagicMock()
    broker.publish = MagicMock()
    broker.subscribe = MagicMock()
    return broker


# ============================================================================
# Test data fixtures
# ============================================================================

@pytest.fixture
def sample_whitelist_processes():
    """Provide sample whitelist process data"""
    return [
        {"name": "explorer.exe", "path": "C:\\Windows\\explorer.exe"},
        {"name": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe"},
        {"name": "chrome.exe", "path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"}
    ]


@pytest.fixture
def sample_suspicious_processes():
    """Provide sample suspicious process data"""
    return [
        {"name": "malware.exe", "path": "C:\\Temp\\malware.exe"},
        {"name": "svchost.exe", "path": "C:\\Temp\\svchost.exe"},  # Wrong path
        {"name": "ransomware.exe", "path": "C:\\Users\\Downloads\\ransomware.exe"}
    ]


@pytest.fixture
def sample_file_operations():
    """Provide sample file operation data"""
    return [
        {
            "operation": "create",
            "path": "C:\\Users\\Test\\document.txt",
            "timestamp": datetime.now().isoformat()
        },
        {
            "operation": "modify",
            "path": "C:\\Users\\Test\\document.txt",
            "timestamp": datetime.now().isoformat()
        },
        {
            "operation": "delete",
            "path": "C:\\Users\\Test\\document.txt",
            "timestamp": datetime.now().isoformat()
        }
    ]


# ============================================================================
# Mock fixtures for system resources
# ============================================================================

@pytest.fixture
def mock_psutil():
    """Mock psutil module"""
    with patch('psutil.process_iter') as mock_proc_iter, \
         patch('psutil.cpu_count') as mock_cpu, \
         patch('psutil.virtual_memory') as mock_memory:

        # Setup default mock returns
        mock_cpu.return_value = 4
        mock_memory.return_value.total = 16000000000

        # Default process list
        mock_proc = MagicMock()
        mock_proc.info = {
            'pid': 1000,
            'name': 'test.exe',
            'exe': 'C:\\test\\test.exe',
            'username': 'TestUser',
            'create_time': 1234567890.0
        }
        mock_proc_iter.return_value = [mock_proc]

        yield {
            'process_iter': mock_proc_iter,
            'cpu_count': mock_cpu,
            'virtual_memory': mock_memory
        }


@pytest.fixture
def reset_singletons():
    """Reset singleton instances before each test"""
    # This fixture ensures singletons are reset between tests
    yield
    # Cleanup code can go here if needed


# ============================================================================
# Pytest hooks for custom behavior
# ============================================================================

def pytest_configure(config):
    """Configure pytest with custom settings"""
    # Create reports directory if it doesn't exist
    reports_dir = project_root / "reports"
    reports_dir.mkdir(exist_ok=True)
    (reports_dir / "coverage").mkdir(exist_ok=True)
    (reports_dir / "junit").mkdir(exist_ok=True)
    (reports_dir / "logs").mkdir(exist_ok=True)


def pytest_collection_modifyitems(config, items):
    """Modify test collection to add markers based on file location"""
    for item in items:
        # Add markers based on test file location or name
        if "core" in str(item.fspath):
            item.add_marker(pytest.mark.core)
        if "monitor" in str(item.fspath):
            item.add_marker(pytest.mark.monitor)
        if "controller" in str(item.fspath):
            item.add_marker(pytest.mark.controller)
        if "executor" in str(item.fspath):
            item.add_marker(pytest.mark.executor)
        if "utils" in str(item.fspath):
            item.add_marker(pytest.mark.utils)

        # Only add whitelist marker if explicitly mentioned in test name
        # Don't auto-add to avoid strict marker issues

        # Mark unit tests by default
        if not any(marker.name in ['integration', 'slow'] for marker in item.iter_markers()):
            item.add_marker(pytest.mark.unit)


@pytest.fixture(autouse=True)
def reset_environment():
    """Reset environment variables and cleanup before each test"""
    yield
    # Cleanup after test
    pass


# ============================================================================
# Performance tracking fixtures
# ============================================================================

@pytest.fixture
def performance_tracker():
    """Track performance metrics for tests"""
    import time
    start_time = time.perf_counter()

    yield

    end_time = time.perf_counter()
    duration = end_time - start_time
    if duration > 5.0:  # Warn if test takes more than 5 seconds
        pytest.warn(f"Test took {duration:.2f}s - consider marking as @pytest.mark.slow")
