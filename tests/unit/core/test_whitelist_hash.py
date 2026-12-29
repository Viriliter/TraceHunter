"""
Test script to verify that adding a process to whitelist correctly hashes the executable
and saves it to the config file.
"""
import sys
from pathlib import Path

from backend.utils import HashAlgorithm

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from backend.core.configuration_manager import ConfigurationManager
from backend.utils.logging import LogManager

def test_add_process_with_hash():
    """Test adding a process to whitelist with SHA256 hash calculation"""

    # Get LogManager instance (it initializes itself)
    log_manager = LogManager.get()

    # Get ConfigurationManager instance
    config_manager = ConfigurationManager.get()

    # Test with notepad.exe (should exist on all Windows systems)
    test_process_name = "notepad.exe"
    test_process_path = r"C:\Windows\System32\notepad.exe"

    print(f"\n{'='*70}")
    print(f"Testing: Add {test_process_name} to whitelist with SHA256 hash")
    print(f"{'='*70}\n")

    # Check if path exists
    if not Path(test_process_path).exists():
        print(f"❌ ERROR: {test_process_path} not found!")
        return False

    print(f"📁 Process Path: {test_process_path}")

    # Add process to whitelist
    print(f"\n🔄 Adding process to whitelist...")
    result = config_manager.add_process_to_whitelist(
        process_name=test_process_name,
        process_path=test_process_path,
        save=True
    )

    if not result:
        print(f"❌ Failed to add process to whitelist!")
        return False

    print(f"✅ Process added successfully!")

    # Verify the entry was added with hash
    print(f"\n🔍 Verifying whitelist entry...")
    processes = config_manager.get_whitelisted_processes_details()

    notepad_entry = None
    for proc in processes:
        if proc.get("name") == test_process_name:
            notepad_entry = proc
            break

    if not notepad_entry:
        print(f"❌ Process not found in whitelist!")
        return False

    print(f"✅ Process found in whitelist!")
    print(f"\n📋 Details:")
    print(f"  Name:      {notepad_entry.get('name')}")
    print(f"  Path:      {notepad_entry.get('path')}")
    print(f"  SHA256:    {notepad_entry.get('sha256', 'N/A')}")
    print(f"  Is Signed: {notepad_entry.get('is_signed', False)}")
    print(f"  Signer:    {notepad_entry.get('signer', 'N/A')}")
    print(f"  Added At:  {notepad_entry.get('added_at', 'N/A')}")
    print(f"  Has Hash:  {notepad_entry.get('has_hash', False)}")

    # Verify hash exists
    if not notepad_entry.get(HashAlgorithm.SHA256.value):
        print(f"\n❌ ERROR: No SHA256 hash found for the process!")
        return False

    print(f"\n✅ SHA256 hash verification successful!")

    # Check if config file was saved
    config_path = ConfigurationManager.CONFIG_PATH
    if not config_path.exists():
        print(f"\n❌ ERROR: config.yaml not found!")
        return False

    print(f"✅ config.yaml exists and was updated!")

    # Read config file to verify hash is saved
    import yaml
    with open(config_path, 'r', encoding='utf-8') as f:
        config_data = yaml.safe_load(f)

    file_processes = config_data.get("whitelist", {}).get("processes", [])
    file_notepad = None
    for proc in file_processes:
        if isinstance(proc, dict) and proc.get("name") == test_process_name:
            file_notepad = proc
            break

    if not file_notepad:
        print(f"\n❌ ERROR: Process not found in config.yaml!")
        return False

    if not file_notepad.get(HashAlgorithm.SHA256.value):
        print(f"\n❌ ERROR: SHA256 hash not saved to config.yaml!")
        return False

    print(f"✅ SHA256 hash correctly saved to config.yaml!")

    print(f"\n{'='*70}")
    print(f"✅ ALL TESTS PASSED!")
    print(f"{'='*70}\n")

    # Clean up - remove test entry
    print(f"🧹 Cleaning up test entry...")
    config_manager.remove_process_from_whitelist(test_process_name, save=True)
    print(f"✅ Cleanup complete!")

    return True

if __name__ == "__main__":
    try:
        success = test_add_process_with_hash()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ TEST FAILED WITH EXCEPTION: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
