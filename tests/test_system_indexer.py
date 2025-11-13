"""
Unit tests for SystemIndexer
Tests indexing functionality, singleton pattern, progress tracking, and index integrity
"""

import sys
import os
import json
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch, mock_open
from datetime import datetime, timedelta

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from backend.core.system_indexer import SystemIndexer


class TestSystemIndexer:
    """Test suite for SystemIndexer"""

    def setup_method(self):
        """Reset singleton instance before each test"""
        SystemIndexer._SystemIndexer__instance = None
        # Use a temporary test index file
        self.test_index_file = "test_system_index.json"
        self.original_index_file = SystemIndexer.INDEX_FILE
        SystemIndexer.INDEX_FILE = self.test_index_file

    def teardown_method(self):
        """Clean up after each test"""
        SystemIndexer.INDEX_FILE = self.original_index_file
        # Remove test index file if it exists
        if os.path.exists(self.test_index_file):
            try:
                os.remove(self.test_index_file)
            except:
                pass
        # Reset singleton
        SystemIndexer._SystemIndexer__instance = None

    def test_singleton_pattern(self):
        """Test that SystemIndexer follows singleton pattern"""
        print("\n=== Testing Singleton Pattern ===")

        indexer1 = SystemIndexer()
        indexer2 = SystemIndexer()
        indexer3 = SystemIndexer.get()

        assert indexer1 is indexer2, "Multiple instances created instead of singleton"
        assert indexer1 is indexer3, "get() method returns different instance"
        print("✓ Singleton pattern working correctly")

    def test_initialization(self):
        """Test proper initialization of SystemIndexer"""
        print("\n=== Testing Initialization ===")

        indexer = SystemIndexer()

        assert not indexer.is_indexing(), "Should not be indexing on init"
        assert not indexer.is_complete(), "Should not be complete on init"
        assert indexer.get_progress() == (0.0, ""), "Progress should be 0 on init"
        print("✓ Initialization successful")

    def test_needs_indexing_no_file(self):
        """Test needs_indexing returns True when no index file exists"""
        print("\n=== Testing needs_indexing (no file) ===")

        indexer = SystemIndexer()

        # Ensure test file doesn't exist
        if os.path.exists(self.test_index_file):
            os.remove(self.test_index_file)

        assert indexer.needs_indexing() is True, "Should need indexing when file doesn't exist"
        print("✓ needs_indexing correctly returns True when no file exists")

    def test_needs_indexing_old_file(self):
        """Test needs_indexing returns True for old index files"""
        print("\n=== Testing needs_indexing (old file) ===")

        indexer = SystemIndexer()

        # Create a test index file
        with open(self.test_index_file, 'w') as f:
            json.dump({"test": "data"}, f)

        # Modify file timestamp to be 8 days old
        old_time = time.time() - (8 * 24 * 60 * 60)
        os.utime(self.test_index_file, (old_time, old_time))

        assert indexer.needs_indexing() is True, "Should need indexing for old files"
        print("✓ needs_indexing correctly returns True for old files (>7 days)")

    def test_needs_indexing_fresh_file(self):
        """Test needs_indexing returns False for fresh index files"""
        print("\n=== Testing needs_indexing (fresh file) ===")

        indexer = SystemIndexer()

        # Create a fresh test index file
        with open(self.test_index_file, 'w') as f:
            json.dump({"test": "data"}, f)

        assert indexer.needs_indexing() is False, "Should not need indexing for fresh files"
        print("✓ needs_indexing correctly returns False for fresh files")

    def test_save_and_load_index(self):
        """Test saving and loading index with integrity hash"""
        print("\n=== Testing Save and Load Index ===")

        indexer = SystemIndexer()

        # Create sample index data
        indexer._index_data = {
            "indexed_at": datetime.now().isoformat(),
            "system_info": {"hostname": "test-pc"},
            "processes": {"1234": {"name": "test.exe"}},
            "folders": {},
            "executables": {},
        }

        # Save index
        assert indexer.save_index() is True, "save_index should return True"
        assert os.path.exists(self.test_index_file), "Index file should be created"

        # Check that hash was added
        assert "index_hash" in indexer._index_data, "Hash should be added to index data"

        # Reset instance and load
        SystemIndexer._SystemIndexer__instance = None
        indexer2 = SystemIndexer()

        assert indexer2.load_index() is True, "load_index should return True"
        assert "system_info" in indexer2._index_data, "Loaded data should contain system_info"
        assert indexer2._index_data["system_info"]["hostname"] == "test-pc", "Data should match"
        assert indexer2.is_complete() is True, "Should be marked complete after loading"

        print("✓ Save and load index working correctly")

    def test_verify_index_integrity_valid(self):
        """Test integrity verification with valid hash"""
        print("\n=== Testing Index Integrity (Valid) ===")

        indexer = SystemIndexer()

        # Create and save index
        indexer._index_data = {
            "indexed_at": datetime.now().isoformat(),
            "system_info": {"hostname": "test-pc"},
            "processes": {},
            "folders": {},
            "executables": {},
        }
        indexer.save_index()

        # Verify integrity
        assert indexer.verify_index_integrity() is True, "Valid index should pass integrity check"
        print("✓ Integrity verification passed for valid index")

    def test_verify_index_integrity_tampered(self):
        """Test integrity verification detects tampering"""
        print("\n=== Testing Index Integrity (Tampered) ===")

        indexer = SystemIndexer()

        # Create and save index
        indexer._index_data = {
            "indexed_at": datetime.now().isoformat(),
            "system_info": {"hostname": "test-pc"},
            "processes": {},
            "folders": {},
            "executables": {},
        }
        indexer.save_index()

        # Tamper with the data (but keep hash)
        indexer._index_data["system_info"]["hostname"] = "tampered-pc"

        # Verify integrity should fail
        assert indexer.verify_index_integrity() is False, "Tampered index should fail integrity check"
        print("✓ Integrity verification correctly detected tampering")

    def test_progress_callback(self):
        """Test progress callback mechanism"""
        print("\n=== Testing Progress Callbacks ===")

        indexer = SystemIndexer()

        progress_updates = []

        def callback(progress, operation):
            progress_updates.append((progress, operation))

        indexer.add_progress_callback(callback)

        # Simulate progress updates
        indexer._notify_progress(25.0, "Test operation 1")
        indexer._notify_progress(50.0, "Test operation 2")
        indexer._notify_progress(75.0, "Test operation 3")

        assert len(progress_updates) == 3, "Should have 3 progress updates"
        assert progress_updates[0] == (25.0, "Test operation 1"), "First update should match"
        assert progress_updates[2] == (75.0, "Test operation 3"), "Last update should match"

        print("✓ Progress callbacks working correctly")

    def test_indexing_state_management(self):
        """Test that indexing state is properly managed"""
        print("\n=== Testing Indexing State Management ===")

        indexer = SystemIndexer()

        assert not indexer.is_indexing(), "Should not be indexing initially"

        # Simulate starting indexing
        with indexer._lock:
            indexer._is_indexing = True

        assert indexer.is_indexing(), "Should be indexing after state change"

        # Simulate completion
        with indexer._lock:
            indexer._is_indexing = False
            indexer._indexing_complete = True
            indexer._index_progress = 100.0

        assert not indexer.is_indexing(), "Should not be indexing after completion"
        assert indexer.is_complete(), "Should be complete"
        assert indexer.get_progress()[0] == 100.0, "Progress should be 100%"

        print("✓ State management working correctly")

    def test_is_known_executable(self):
        """Test checking if executable is known"""
        print("\n=== Testing is_known_executable ===")

        indexer = SystemIndexer()

        indexer._index_data = {
            "executables": {
                "C:\\Windows\\System32\\notepad.exe": {
                    "name": "notepad.exe",
                    "is_signed": True
                }
            }
        }

        assert indexer.is_known_executable("C:\\Windows\\System32\\notepad.exe"), "Known exe should return True"
        assert not indexer.is_known_executable("C:\\Temp\\malware.exe"), "Unknown exe should return False"

        print("✓ is_known_executable working correctly")

    def test_is_known_process(self):
        """Test checking if process is known"""
        print("\n=== Testing is_known_process ===")

        indexer = SystemIndexer()

        indexer._index_data = {
            "processes": {
                "1234": {"name": "explorer.exe"},
                "5678": {"name": "chrome.exe"}
            }
        }

        assert indexer.is_known_process("explorer.exe"), "Known process should return True"
        assert indexer.is_known_process("EXPLORER.EXE"), "Should be case-insensitive"
        assert not indexer.is_known_process("malware.exe"), "Unknown process should return False"

        print("✓ is_known_process working correctly")

    def test_get_indexed_count(self):
        """Test getting count of indexed items"""
        print("\n=== Testing get_indexed_count ===")

        indexer = SystemIndexer()

        indexer._index_data = {
            "processes": {"1": {}, "2": {}, "3": {}},
            "executables": {"exe1": {}, "exe2": {}},
            "folders": {"folder1": {}}
        }

        assert indexer.get_indexed_count("processes") == 3, "Should return 3 processes"
        assert indexer.get_indexed_count("executables") == 2, "Should return 2 executables"
        assert indexer.get_indexed_count("folders") == 1, "Should return 1 folder"
        assert indexer.get_indexed_count("unknown") == 0, "Should return 0 for unknown category"

        print("✓ get_indexed_count working correctly")

    @patch('psutil.cpu_count', return_value=4)
    @patch('psutil.virtual_memory')
    def test_index_system_info(self, mock_memory, mock_cpu):
        """Test indexing system information"""
        print("\n=== Testing _index_system_info ===")

        mock_memory.return_value.total = 16000000000

        indexer = SystemIndexer()
        indexer._index_data = {
            "system_info": {},
            "processes": {},
            "folders": {},
            "executables": {}
        }

        indexer._index_system_info()

        assert "hostname" in indexer._index_data["system_info"], "Should have hostname"
        assert "cpu_count" in indexer._index_data["system_info"], "Should have cpu_count"
        assert indexer._index_data["system_info"]["cpu_count"] == 4, "CPU count should match"
        assert "total_memory" in indexer._index_data["system_info"], "Should have total_memory"

        print("✓ _index_system_info working correctly")

    @patch('psutil.process_iter')
    def test_index_processes(self, mock_process_iter):
        """Test indexing running processes"""
        print("\n=== Testing _index_processes ===")

        # Mock process data
        mock_proc1 = MagicMock()
        mock_proc1.info = {
            'pid': 1234,
            'name': 'test.exe',
            'exe': 'C:\\test\\test.exe',
            'username': 'testuser',
            'create_time': 1234567890.0
        }

        mock_proc2 = MagicMock()
        mock_proc2.info = {
            'pid': 5678,
            'name': 'system.exe',
            'exe': 'C:\\Windows\\system.exe',
            'username': 'SYSTEM',
            'create_time': 1234567800.0
        }

        mock_process_iter.return_value = [mock_proc1, mock_proc2]

        indexer = SystemIndexer()
        indexer._index_data = {
            "system_info": {},
            "processes": {},
            "folders": {},
            "executables": {}
        }

        indexer._index_processes()

        assert len(indexer._index_data["processes"]) == 2, "Should index 2 processes"
        assert 1234 in indexer._index_data["processes"], "Should have process 1234"
        assert indexer._index_data["processes"][1234]["name"] == "test.exe", "Process name should match"

        print("✓ _index_processes working correctly")

    def test_scan_directory(self):
        """Test directory scanning functionality"""
        print("\n=== Testing _scan_directory ===")

        indexer = SystemIndexer()

        # Create a temporary directory structure for testing
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create some files and subdirs
            test_file1 = Path(tmpdir) / "file1.txt"
            test_file2 = Path(tmpdir) / "file2.txt"
            test_dir = Path(tmpdir) / "subdir"

            test_file1.touch()
            test_file2.touch()
            test_dir.mkdir()

            result = indexer._scan_directory(tmpdir, max_depth=2)

            assert "file_count" in result, "Should have file_count"
            assert "subdirs" in result, "Should have subdirs"
            assert result["file_count"] == 2, "Should count 2 files"
            assert "subdir" in result["subdirs"], "Should list subdir"

        print("✓ _scan_directory working correctly")

    def test_message_broker_integration(self):
        """Test message broker notification system"""
        print("\n=== Testing Message Broker Integration ===")

        indexer = SystemIndexer()

        # Test without broker (should queue notifications)
        indexer._send_notification("Info", "Test", "Test message")
        assert len(indexer._pending_notifications) == 1, "Should queue notification"

        # Set a mock broker
        mock_broker = MagicMock()
        indexer.set_message_broker(mock_broker)

        # Pending notifications should be processed
        assert len(indexer._pending_notifications) == 0, "Pending notifications should be cleared"
        assert mock_broker.publish_sync.called, "Broker should receive queued notifications"

        print("✓ Message broker integration working correctly")

    def test_stop_indexing(self):
        """Test stopping an ongoing indexing operation"""
        print("\n=== Testing Stop Indexing ===")

        indexer = SystemIndexer()

        # Test stop when not indexing
        assert indexer.stop() is False, "Should return False when not indexing"

        # Simulate indexing in progress
        with indexer._lock:
            indexer._is_indexing = True

        # Test stop during indexing
        assert indexer.stop() is True, "Should return True when indexing"
        assert indexer._stop_requested is True, "Stop flag should be set"

        print("✓ Stop indexing working correctly")

    def test_get_index_data(self):
        """Test getting index data returns a copy"""
        print("\n=== Testing get_index_data ===")

        indexer = SystemIndexer()

        indexer._index_data = {
            "test": "data",
            "nested": {"key": "value"}
        }

        # Get data
        data = indexer.get_index_data()

        # Modify returned data
        data["test"] = "modified"
        data["nested"]["key"] = "modified"

        # Original should be unchanged
        assert indexer._index_data["test"] == "data", "Original should not be modified"

        print("✓ get_index_data returns a copy correctly")


def run_tests():
    """Run all tests"""
    print("\n" + "="*60)
    print("SYSTEM INDEXER UNIT TESTS")
    print("="*60)

    test_instance = TestSystemIndexer()

    # List of all test methods
    test_methods = [
        'test_singleton_pattern',
        'test_initialization',
        'test_needs_indexing_no_file',
        'test_needs_indexing_old_file',
        'test_needs_indexing_fresh_file',
        'test_save_and_load_index',
        'test_verify_index_integrity_valid',
        'test_verify_index_integrity_tampered',
        'test_progress_callback',
        'test_indexing_state_management',
        'test_is_known_executable',
        'test_is_known_process',
        'test_get_indexed_count',
        'test_index_system_info',
        'test_index_processes',
        'test_scan_directory',
        'test_message_broker_integration',
        'test_stop_indexing',
        'test_get_index_data',
    ]

    passed = 0
    failed = 0

    for test_name in test_methods:
        try:
            test_instance.setup_method()
            test_method = getattr(test_instance, test_name)
            test_method()
            test_instance.teardown_method()
            passed += 1
        except AssertionError as e:
            print(f"✗ {test_name} FAILED: {e}")
            failed += 1
        except Exception as e:
            print(f"✗ {test_name} ERROR: {e}")
            failed += 1

    print("\n" + "="*60)
    print(f"TEST RESULTS: {passed} passed, {failed} failed")
    print("="*60)

    return failed == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)

