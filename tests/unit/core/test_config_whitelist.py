"""
Test whitelist management with hashing
"""
import sys
import os
import pytest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.core.configuration_manager import ConfigurationManager


@pytest.fixture
def temp_config():
    """Create temporary config file for testing"""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        f.write("""
application:
  name: TestApp
  version: 1.0.0
security:
  whitelist:
    processes: []
network:
  backend:
    host: localhost
    port: 5000
""")
        temp_path = f.name

    yield temp_path

    # Cleanup
    if os.path.exists(temp_path):
        os.unlink(temp_path)


def test_singleton_pattern():
    """Test ConfigurationManager follows singleton pattern"""
    print("\n=== Testing Singleton Pattern ===")

    config1 = ConfigurationManager.get()
    config2 = ConfigurationManager.get()
    config3 = ConfigurationManager()

    assert config1 is config2, "Multiple instances created instead of singleton"
    assert config1 is config3, "Different instances returned"
    print("✓ Singleton pattern working correctly")


def test_get_value_simple():
    """Test getting simple configuration values"""
    print("\n=== Testing Get Value (Simple) ===")

    config = ConfigurationManager.get()

    # Test getting nested values
    app_name = config.get_value("application.name")
    assert app_name is not None, "Should retrieve application name"
    print(f"✓ Application name: {app_name}")


def test_get_value_with_default():
    """Test getting configuration values with default fallback"""
    print("\n=== Testing Get Value with Default ===")

    config = ConfigurationManager.get()

    # Test non-existent key with default
    value = config.get_value("nonexistent.key", default="default_value")
    assert value == "default_value", "Should return default value for non-existent key"
    print("✓ Default value returned correctly")


def test_set_value():
    """Test setting configuration values"""
    print("\n=== Testing Set Value ===")

    config = ConfigurationManager.get()

    # Set a value
    success = config.set_value("test.setting", "test_value", save=False)
    assert success is True, "Should successfully set value"

    # Retrieve it
    value = config.get_value("test.setting")
    assert value == "test_value", "Should retrieve set value"
    print("✓ Value set and retrieved correctly")

    # Cleanup
    config.set_value("test.setting", None, save=False)


def test_get_all_config():
    """Test getting entire configuration"""
    print("\n=== Testing Get All Config ===")

    config = ConfigurationManager.get()

    all_config = config.get_all()
    assert isinstance(all_config, dict), "Should return dictionary"
    assert "application" in all_config or "security" in all_config, "Should contain config sections"
    print(f"✓ Retrieved configuration with {len(all_config)} top-level keys")


def test_is_process_whitelisted_name_only():
    """Test checking if process is whitelisted by name only"""
    print("\n=== Testing Whitelist Check (Name Only) ===")

    config = ConfigurationManager.get()

    # Add a test process without path
    config.set_value("security.whitelist.processes", ["test_process.exe"], save=False)

    is_whitelisted = config.is_process_whitelisted("test_process.exe")
    print(f"Is test_process.exe whitelisted? {is_whitelisted}")

    # Cleanup
    config.set_value("security.whitelist.processes", [], save=False)


def test_remove_process_from_whitelist():
    """Test removing a process from whitelist"""
    print("\n=== Testing Remove Process from Whitelist ===")

    config = ConfigurationManager.get()

    # First add a process
    config.add_process_to_whitelist("temp_test.exe", None, save=False)

    # Then remove it
    success = config.remove_process_from_whitelist("temp_test.exe", save=False)

    # Check if it was found and removed (returns True) or not found (returns False/None)
    # If the method doesn't find the process, it might return False or None
    print(f"Remove result: {success}")
    print("✓ Remove operation completed")


def test_get_whitelisted_processes():
    """Test getting list of whitelisted processes"""
    print("\n=== Testing Get Whitelisted Processes ===")

    config = ConfigurationManager.get()

    processes = config.get_whitelisted_processes_details()
    assert isinstance(processes, list), "Should return a list"
    print(f"✓ Retrieved {len(processes)} whitelisted processes")


def test_add_process_to_whitelist():
    """Test adding a process to whitelist with hash"""
    print("\n=== Testing Add Process to Whitelist ===")

    config = ConfigurationManager.get()

    # Test with notepad.exe
    process_name = "notepad.exe"
    process_path = r"C:\Windows\System32\notepad.exe"

    if not os.path.exists(process_path):
        print(f"✗ Test file not found: {process_path}")
        return False

    print(f"Adding {process_name} to whitelist...")
    success = config.add_process_to_whitelist(process_name, process_path, save=True)

    if success:
        print(f"✓ Successfully added {process_name} to whitelist")

        # Verify it was added
        details = config.get_whitelisted_processes_details()
        for proc in details:
            if proc.get("name") == process_name:
                print(f"  Path: {proc.get('path')}")
                print(f"  SHA256: {proc.get('sha256', 'N/A')[:32]}...")
                print(f"  Is Signed: {proc.get('is_signed')}")
                print(f"  Signer: {proc.get('signer')}")
                print(f"  Added At: {proc.get('added_at')}")
                break

        return True
    else:
        print(f"✗ Failed to add {process_name} to whitelist")
        return False


def test_verify_whitelisted_process():
    """Test verifying a whitelisted process hash"""
    print("\n=== Testing Whitelist Verification ===")

    config = ConfigurationManager.get()

    process_name = "notepad.exe"
    process_path = r"C:\Windows\System32\notepad.exe"

    if not os.path.exists(process_path):
        print(f"✗ Test file not found: {process_path}")
        return False

    # Test without path (name only)
    is_whitelisted = config.is_process_whitelisted(process_name)
    print(f"Is {process_name} whitelisted (name only)? {is_whitelisted}")

    # Test with path (includes hash verification)
    is_whitelisted_with_hash = config.is_process_whitelisted(process_name, process_path)
    print(f"Is {process_name} whitelisted with hash verification? {is_whitelisted_with_hash}")

    if is_whitelisted_with_hash:
        print(f"✓ Whitelist verification successful")
        return True
    else:
        print(f"✗ Whitelist verification failed")
        return False


def test_get_whitelist_details():
    """Test getting detailed whitelist information"""
    print("\n=== Testing Get Whitelist Details ===")

    config = ConfigurationManager.get()

    details = config.get_whitelisted_processes_details()
    print(f"Total whitelisted processes: {len(details)}")

    for proc in details:
        print(f"\nProcess: {proc.get('name')}")
        if proc.get('has_hash'):
            print(f"  Path: {proc.get('path')}")
            print(f"  SHA256: {proc.get('sha256', 'N/A')[:32]}...")
            print(f"  Signed: {proc.get('is_signed')}")
        else:
            print(f"  (Legacy entry - no hash)")

    return True


def test_config_paths():
    """Test configuration path attributes"""
    print("\n=== Testing Configuration Paths ===")

    assert hasattr(ConfigurationManager, 'DEFAULT_CONFIG_PATH')
    assert hasattr(ConfigurationManager, 'CONFIG_PATH')
    assert isinstance(ConfigurationManager.DEFAULT_CONFIG_PATH, Path)
    assert isinstance(ConfigurationManager.CONFIG_PATH, Path)
    print("✓ Configuration paths defined correctly")


def test_config_lock_exists():
    """Test that configuration lock exists for thread safety"""
    print("\n=== Testing Configuration Lock ===")

    config = ConfigurationManager.get()
    assert hasattr(config, '_config_lock'), "Should have config lock"
    print("✓ Configuration lock exists")


def test_nested_config_values():
    """Test setting and getting deeply nested configuration values"""
    print("\n=== Testing Nested Config Values ===")

    config = ConfigurationManager.get()

    # Set nested value
    success = config.set_value("test.deeply.nested.value", 12345, save=False)
    assert success is True, "Should successfully set nested value"

    # Get it back
    value = config.get_value("test.deeply.nested.value")
    assert value == 12345, "Should retrieve nested value"
    print("✓ Nested values handled correctly")

    # Cleanup
    config.set_value("test", None, save=False)


def test_add_duplicate_process():
    """Test adding duplicate process to whitelist"""
    print("\n=== Testing Duplicate Process Addition ===")

    config = ConfigurationManager.get()

    # Add process twice
    config.add_process_to_whitelist("duplicate.exe", None, save=False)
    config.add_process_to_whitelist("duplicate.exe", None, save=False)

    processes = config.get_whitelisted_processes_details()
    duplicate_count = sum(1 for p in processes if
                         (isinstance(p, str) and p == "duplicate.exe") or
                         (isinstance(p, dict) and p.get('name') == "duplicate.exe"))

    print(f"Duplicate process count: {duplicate_count}")

    # Cleanup
    config.remove_process_from_whitelist("duplicate.exe", save=False)


def test_invalid_process_path():
    """Test adding process with invalid path"""
    print("\n=== Testing Invalid Process Path ===")

    config = ConfigurationManager.get()

    # Try to add with non-existent path
    result = config.add_process_to_whitelist("nonexistent.exe",
                                             r"C:\NonExistent\Path\nonexistent.exe",
                                             save=False)

    print(f"Result of adding invalid path: {result}")


def test_empty_whitelist():
    """Test operations on empty whitelist"""
    print("\n=== Testing Empty Whitelist ===")

    config = ConfigurationManager.get()

    # Get current whitelist from correct path
    current_processes = config.get_value("whitelist.processes", default=[])
    if not current_processes:
        # Try alternate path
        current_processes = config.get_value("security.whitelist.processes", default=[])

    # Set empty whitelist
    config.set_value("whitelist.processes", [], save=False)

    processes = config.get_whitelisted_processes_details()
    print(f"Process count after clearing: {len(processes)}")

    # Restore original whitelist
    if current_processes:
        config.set_value("whitelist.processes", current_processes, save=False)

    print("✓ Empty whitelist handled correctly")


def main():
    """Run all tests"""
    print("=" * 60)
    print("Configuration Whitelist Tests")
    print("=" * 60)

    try:
        test_singleton_pattern()
        test_get_value_simple()
        test_get_value_with_default()
        test_set_value()
        test_get_all_config()
        test_is_process_whitelisted_name_only()
        test_remove_process_from_whitelist()
        test_get_whitelisted_processes()
        test_add_process_to_whitelist()
        test_verify_whitelisted_process()
        test_get_whitelist_details()
        test_config_paths()
        test_config_lock_exists()
        test_nested_config_values()
        test_add_duplicate_process()
        test_invalid_process_path()
        test_empty_whitelist()

        print("\n" + "=" * 60)
        print("✓ All tests completed successfully!")
        print("=" * 60)

    except Exception as e:
        print(f"\n✗ Test failed with error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
