"""
Test script for ProcessWhitelist
Verifies centralized process whitelist management with path validation
"""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from backend.core.process_whitelist import ProcessWhitelist


def test_legitimate_processes():
    """Test that legitimate system processes are whitelisted when running from correct paths"""
    print("Testing legitimate processes...")

    # Test critical system processes
    assert ProcessWhitelist.is_whitelisted("svchost.exe", r"C:\Windows\System32\svchost.exe")
    print("✓ svchost.exe from System32 is whitelisted")

    assert ProcessWhitelist.is_whitelisted("csrss.exe", r"C:\Windows\System32\csrss.exe")
    print("✓ csrss.exe from System32 is whitelisted")

    assert ProcessWhitelist.is_whitelisted("explorer.exe", r"C:\Windows\explorer.exe")
    print("✓ explorer.exe from Windows folder is whitelisted")

    # Test Windows Defender
    assert ProcessWhitelist.is_whitelisted("MsMpEng.exe", r"C:\Program Files\Windows Defender\MsMpEng.exe")
    print("✓ Windows Defender from legitimate path is whitelisted")

    print("✓ Legitimate process tests passed!\n")


def test_suspicious_paths():
    """Test that known system processes from suspicious paths are NOT whitelisted"""
    print("Testing suspicious paths (malware disguised as system processes)...")

    # svchost.exe from Temp folder - SHOULD NOT BE WHITELISTED
    assert not ProcessWhitelist.is_whitelisted("svchost.exe", r"C:\Temp\svchost.exe")
    print("✓ svchost.exe from C:\\Temp is correctly blocked")

    # csrss.exe from user folder - SHOULD NOT BE WHITELISTED
    assert not ProcessWhitelist.is_whitelisted("csrss.exe", r"C:\Users\Admin\Downloads\csrss.exe")
    print("✓ csrss.exe from Downloads is correctly blocked")

    # explorer.exe from suspicious location - SHOULD NOT BE WHITELISTED
    assert not ProcessWhitelist.is_whitelisted("explorer.exe", r"C:\ProgramData\explorer.exe")
    print("✓ explorer.exe from suspicious path is correctly blocked")

    # Fake Windows Defender
    assert not ProcessWhitelist.is_whitelisted("MsMpEng.exe", r"C:\Users\Public\MsMpEng.exe")
    print("✓ Fake Windows Defender is correctly blocked")

    print("✓ Suspicious path tests passed!\n")


def test_critical_process_check():
    """Test critical process identification"""
    print("Testing critical process identification...")

    # Critical processes
    assert ProcessWhitelist.is_critical_system_process("csrss.exe", r"C:\Windows\System32\csrss.exe")
    print("✓ csrss.exe identified as critical")

    assert ProcessWhitelist.is_critical_system_process("lsass.exe", r"C:\Windows\System32\lsass.exe")
    print("✓ lsass.exe identified as critical")

    # Non-critical processes
    assert not ProcessWhitelist.is_critical_system_process("explorer.exe", r"C:\Windows\explorer.exe")
    print("✓ explorer.exe correctly not marked as critical")

    assert not ProcessWhitelist.is_critical_system_process("notepad.exe", r"C:\Windows\System32\notepad.exe")
    print("✓ notepad.exe correctly not marked as critical")

    print("✓ Critical process tests passed!\n")


def test_path_validation():
    """Test legitimate path validation"""
    print("Testing path validation...")

    # Legitimate paths
    assert ProcessWhitelist.is_legitimate_path(r"C:\Windows\System32\kernel32.dll")
    print("✓ System32 path is legitimate")

    assert ProcessWhitelist.is_legitimate_path(r"C:\Windows\SysWOW64\user32.dll")
    print("✓ SysWOW64 path is legitimate")

    assert ProcessWhitelist.is_legitimate_path(r"C:\Windows\explorer.exe")
    print("✓ Windows path is legitimate")

    # Non-legitimate paths
    assert not ProcessWhitelist.is_legitimate_path(r"C:\Temp\malware.exe")
    print("✓ Temp path is not legitimate")

    assert not ProcessWhitelist.is_legitimate_path(r"C:\Users\Downloads\suspicious.exe")
    print("✓ Downloads path is not legitimate")

    print("✓ Path validation tests passed!\n")


def test_detailed_validation():
    """Test detailed process validation with reasons"""
    print("Testing detailed validation...")

    # Valid process
    is_valid, reason = ProcessWhitelist.validate_process("svchost.exe", r"C:\Windows\System32\svchost.exe")
    assert is_valid
    assert "legitimate path" in reason.lower()
    print(f"✓ Valid process: {reason}")

    # Suspicious process
    is_valid, reason = ProcessWhitelist.validate_process("svchost.exe", r"C:\Temp\svchost.exe")
    assert not is_valid
    assert "suspicious" in reason.lower()
    print(f"✓ Suspicious process: {reason[:80]}...")

    # Unknown process
    is_valid, reason = ProcessWhitelist.validate_process("malware.exe", r"C:\Temp\malware.exe")
    assert not is_valid
    assert "not in whitelist" in reason.lower()
    print(f"✓ Unknown process: {reason}")

    print("✓ Detailed validation tests passed!\n")


def test_get_entry():
    """Test getting whitelist entry details"""
    print("Testing whitelist entry retrieval...")

    entry = ProcessWhitelist.get_entry("svchost.exe")
    assert entry is not None
    assert entry.name == "svchost.exe"
    assert "Service Host" in entry.description
    assert len(entry.legitimate_paths) >= 1
    print(f"✓ svchost.exe entry: {entry.description}")

    entry = ProcessWhitelist.get_entry("explorer.exe")
    assert entry is not None
    assert "Windows Explorer" in entry.description
    print(f"✓ explorer.exe entry: {entry.description}")

    entry = ProcessWhitelist.get_entry("nonexistent.exe")
    assert entry is None
    print("✓ Non-existent process returns None")

    print("✓ Entry retrieval tests passed!\n")


def test_case_insensitivity():
    """Test that process names are case-insensitive"""
    print("Testing case insensitivity...")

    # Different case variations should all work
    assert ProcessWhitelist.is_whitelisted("SVCHOST.EXE", r"C:\Windows\System32\svchost.exe")
    print("✓ SVCHOST.EXE (uppercase) works")

    assert ProcessWhitelist.is_whitelisted("Explorer.exe", r"C:\Windows\explorer.exe")
    print("✓ Explorer.exe (mixed case) works")

    assert ProcessWhitelist.is_whitelisted("csrss.EXE", r"C:\Windows\System32\csrss.exe")
    print("✓ csrss.EXE (mixed case) works")

    print("✓ Case insensitivity tests passed!\n")


def test_no_path_provided():
    """Test behavior when no path is provided"""
    print("Testing behavior without path validation...")

    # Most processes should NOT be whitelisted without path
    assert not ProcessWhitelist.is_whitelisted("svchost.exe", None)
    print("✓ svchost.exe without path is not whitelisted")

    assert not ProcessWhitelist.is_whitelisted("explorer.exe", None)
    print("✓ explorer.exe without path is not whitelisted")

    # Special kernel processes are allowed without path
    assert ProcessWhitelist.is_whitelisted("System", None)
    print("✓ System (kernel) without path is whitelisted")

    print("✓ No-path behavior tests passed!\n")


def test_get_all_processes():
    """Test getting all whitelisted process names"""
    print("Testing get all processes...")

    all_names = ProcessWhitelist.get_all_process_names()
    assert len(all_names) > 0
    assert "svchost.exe" in all_names
    assert "csrss.exe" in all_names
    assert "explorer.exe" in all_names
    print(f"✓ Found {len(all_names)} whitelisted processes")

    all_processes = ProcessWhitelist.get_all_whitelisted_processes()
    assert len(all_processes) == len(all_names)
    print(f"✓ All processes dictionary contains {len(all_processes)} entries")

    print("✓ Get all processes tests passed!\n")


def test_real_world_scenarios():
    """Test real-world malware scenarios"""
    print("Testing real-world malware scenarios...")

    # Scenario 1: Malware disguised as svchost.exe
    print("\n  Scenario 1: Malware disguised as svchost.exe")
    is_valid, reason = ProcessWhitelist.validate_process("svchost.exe", r"C:\Users\Public\svchost.exe")
    assert not is_valid
    print(f"    Result: {reason[:100]}...")

    # Scenario 2: Legitimate svchost.exe
    print("\n  Scenario 2: Legitimate svchost.exe")
    is_valid, reason = ProcessWhitelist.validate_process("svchost.exe", r"C:\Windows\System32\svchost.exe")
    assert is_valid
    print(f"    Result: {reason}")

    # Scenario 3: Fake Windows Defender
    print("\n  Scenario 3: Fake Windows Defender")
    is_valid, reason = ProcessWhitelist.validate_process("MsMpEng.exe", r"C:\Temp\MsMpEng.exe")
    assert not is_valid
    print(f"    Result: {reason[:100]}...")

    # Scenario 4: Real Windows Defender
    print("\n  Scenario 4: Real Windows Defender")
    is_valid, reason = ProcessWhitelist.validate_process("MsMpEng.exe", r"C:\Program Files\Windows Defender\MsMpEng.exe")
    assert is_valid
    print(f"    Result: {reason}")

    print("\n✓ Real-world scenario tests passed!\n")


def main():
    print("=" * 70)
    print("ProcessWhitelist Test Suite")
    print("Testing centralized whitelist with path validation")
    print("=" * 70 + "\n")

    test_legitimate_processes()
    test_suspicious_paths()
    test_critical_process_check()
    test_path_validation()
    test_detailed_validation()
    test_get_entry()
    test_case_insensitivity()
    test_no_path_provided()
    test_get_all_processes()
    test_real_world_scenarios()

    print("=" * 70)
    print("✓ ALL WHITELIST TESTS PASSED!")
    print("=" * 70)
    print("\nKey Security Features Verified:")
    print("  ✓ Process name AND path validation required")
    print("  ✓ Malware using system process names is detected")
    print("  ✓ Legitimate processes from correct paths are allowed")
    print("  ✓ Critical system processes properly identified")
    print("  ✓ Detailed validation reasons provided for debugging")


if __name__ == "__main__":
    main()

