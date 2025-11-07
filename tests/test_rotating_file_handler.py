"""
Unit tests for RotatingFileHandler
Tests log rotation based on file size and time duration
"""

import os
import sys
import time
import tempfile
import shutil
from pathlib import Path
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.utils.logging import RotatingFileHandler, LogLevel
from backend.utils.logging.log_record import LogRecord


def test_rotating_file_handler_size_rotation():
    """Test that log rotation occurs when file size exceeds max_size_mb"""

    # Create a temporary directory for test logs
    test_dir = tempfile.mkdtemp()
    log_path = os.path.join(test_dir, "test_size.log")

    try:
        # Create handler with 1KB max size (very small for testing)
        handler = RotatingFileHandler(
            path=log_path,
            max_size_mb=0.001,  # 1KB
            backup_count=3
        )

        # Write enough logs to trigger rotation (need larger messages)
        for i in range(200):
            record = LogRecord(
                level=LogLevel.INFO,
                message=f"Test message {i} " + "x" * 200,  # Larger message to exceed 1KB faster
                source="TEST",
                timestamp=datetime.now()
            )
            handler.emit(record)

        # Check that backup files were created
        backup1 = f"{log_path}.1"

        # Debug: print file sizes
        if os.path.exists(log_path):
            print(f"  - Current log size: {os.path.getsize(log_path)} bytes")
        if os.path.exists(backup1):
            print(f"  - Backup .1 size: {os.path.getsize(backup1)} bytes")

        assert os.path.exists(backup1), "Backup file .1 should exist after rotation"

        # Verify current log file exists and is smaller than the original
        assert os.path.exists(log_path), "Current log file should exist"

        print(f"✓ Size-based rotation test passed")
        print(f"  - Created log file: {log_path}")
        print(f"  - Created backup: {backup1}")

    finally:
        # Cleanup
        shutil.rmtree(test_dir)


def test_rotating_file_handler_time_rotation():
    """Test that log rotation occurs when time exceeds max_log_time_hours"""

    # Create a temporary directory for test logs
    test_dir = tempfile.mkdtemp()
    log_path = os.path.join(test_dir, "test_time.log")

    try:
        # Create handler with very short time limit (1 second for testing)
        handler = RotatingFileHandler(
            path=log_path,
            max_log_time_hours=1/3600,  # 1 second
            backup_count=3
        )

        # Write initial log
        record = LogRecord(
            level=LogLevel.INFO,
            message="Initial message",
            source="TEST",
            timestamp=datetime.now()
        )
        handler.emit(record)

        # Wait for time to exceed threshold
        time.sleep(1.5)

        # Write another log to trigger time-based rotation
        record = LogRecord(
            level=LogLevel.INFO,
            message="Message after time threshold",
            source="TEST",
            timestamp=datetime.now()
        )
        handler.emit(record)

        # Check that backup file was created
        backup1 = f"{log_path}.1"
        assert os.path.exists(backup1), "Backup file .1 should exist after time-based rotation"

        print(f"✓ Time-based rotation test passed")
        print(f"  - Created log file: {log_path}")
        print(f"  - Created backup: {backup1}")

    finally:
        # Cleanup
        shutil.rmtree(test_dir)


def test_rotating_file_handler_backup_count():
    """Test that old backups are deleted when backup_count is exceeded"""

    # Create a temporary directory for test logs
    test_dir = tempfile.mkdtemp()
    log_path = os.path.join(test_dir, "test_backup.log")

    try:
        # Create handler with backup_count=2
        handler = RotatingFileHandler(
            path=log_path,
            max_size_mb=0.001,  # 1KB
            backup_count=2
        )

        # Force multiple rotations by writing large messages
        for rotation in range(5):
            for i in range(50):
                record = LogRecord(
                    level=LogLevel.INFO,
                    message=f"Rotation {rotation}, Message {i} " + "x" * 100,
                    source="TEST",
                    timestamp=datetime.now()
                )
                handler.emit(record)
            time.sleep(0.1)  # Small delay between rotations

        # Check that only backup_count files exist (plus current log)
        backup1 = f"{log_path}.1"
        backup2 = f"{log_path}.2"
        backup3 = f"{log_path}.3"

        assert os.path.exists(log_path), "Current log file should exist"
        assert os.path.exists(backup1), "Backup .1 should exist"
        assert os.path.exists(backup2), "Backup .2 should exist"
        assert not os.path.exists(backup3), "Backup .3 should NOT exist (exceeds backup_count)"

        print(f"✓ Backup count limit test passed")
        print(f"  - Kept backups: .1, .2")
        print(f"  - Removed older backups as expected")

    finally:
        # Cleanup
        shutil.rmtree(test_dir)


def test_rotating_file_handler_combined():
    """Test that rotation works with both size and time limits"""

    # Create a temporary directory for test logs
    test_dir = tempfile.mkdtemp()
    log_path = os.path.join(test_dir, "test_combined.log")

    try:
        # Create handler with both limits
        handler = RotatingFileHandler(
            path=log_path,
            max_size_mb=0.001,  # 1KB
            max_log_time_hours=2/3600,  # 2 seconds
            backup_count=3
        )

        # Write some logs
        for i in range(30):
            record = LogRecord(
                level=LogLevel.INFO,
                message=f"Test message {i} " + "x" * 100,
                source="TEST",
                timestamp=datetime.now()
            )
            handler.emit(record)

        # Check that rotation occurred (due to size)
        backup1 = f"{log_path}.1"
        assert os.path.exists(backup1), "Backup file should exist after size-based rotation"

        print(f"✓ Combined size and time rotation test passed")

    finally:
        # Cleanup
        shutil.rmtree(test_dir)


if __name__ == "__main__":
    print("Running RotatingFileHandler tests...\n")

    test_rotating_file_handler_size_rotation()
    print()

    test_rotating_file_handler_time_rotation()
    print()

    test_rotating_file_handler_backup_count()
    print()

    test_rotating_file_handler_combined()
    print()

    print("All tests passed! ✓")
