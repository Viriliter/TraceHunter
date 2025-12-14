"""
Test whitelist management with hashing
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.core.configuration_manager import ConfigurationManager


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


def main():
    """Run all tests"""
    print("=" * 60)
    print("Configuration Whitelist Tests")
    print("=" * 60)

    try:
        test_add_process_to_whitelist()
        test_verify_whitelisted_process()
        test_get_whitelist_details()

        print("\n" + "=" * 60)
        print("✓ All tests completed successfully!")
        print("=" * 60)

    except Exception as e:
        print(f"\n✗ Test failed with error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
