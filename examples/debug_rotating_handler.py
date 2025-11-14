"""Debug script to understand why rotation isn't working"""

import os
import sys
import time
import tempfile

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.utils.logging import RotatingFileHandler, LogLevel
from backend.utils.logging.log_record import LogRecord

# Create a temporary directory for test logs
test_dir = tempfile.mkdtemp()
log_path = os.path.join(test_dir, "debug.log")

print(f"Creating log at: {log_path}")
print(f"Max size threshold: 1KB = {1024} bytes\n")

# Create handler with 1KB max size
handler = RotatingFileHandler(
    path=log_path,
    max_size_mb=0.001,  # 1KB
    backup_count=3
)

# Write logs and check size after each write
for i in range(10):
    record = LogRecord(
        level=LogLevel.INFO,
        message=f"Test message {i} " + "x" * 200,
        source="TEST",
        timestamp=time.time()
    )

    # Check size before writing
    if os.path.exists(log_path):
        size_before = os.path.getsize(log_path)
    else:
        size_before = 0

    handler.emit(record)

    # Check size after writing
    if os.path.exists(log_path):
        size_after = os.path.getsize(log_path)
    else:
        size_after = 0

    print(f"Message {i}: size_before={size_before}, size_after={size_after}, formatted_len={len(record.format())}")

    # Check if backup was created
    backup1 = f"{log_path}.1"
    if os.path.exists(backup1):
        print(f"  ✓ Rotation occurred! Backup created: {backup1}")
        break

print(f"\nFinal log size: {os.path.getsize(log_path) if os.path.exists(log_path) else 0} bytes")
print(f"Backup exists: {os.path.exists(f'{log_path}.1')}")

# Read and show log content
if os.path.exists(log_path):
    print(f"\nLog file content (first 500 chars):")
    with open(log_path, 'r') as f:
        content = f.read(500)
        print(content)
        print(f"... (total size: {os.path.getsize(log_path)} bytes)")

# Cleanup
import shutil
shutil.rmtree(test_dir)

