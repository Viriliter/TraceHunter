"""
Test script for DetectionRule enum
Run this to verify the enum implementation works correctly
"""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(project_root))

from backend.core.detection_rules import DetectionRule


def test_enum_basic_access():
    """Test basic enum member access"""
    print("Testing basic enum access...")

    rule = DetectionRule.RAPID_FILE_ENCRYPTION
    assert rule.rule_name == "Rapid File Encryption"
    assert "encrypt files extremely quickly" in rule.description
    print(f"✓ {rule.rule_name}: {rule.description[:50]}...")

    rule = DetectionRule.PRE_ENCRYPTION_EXFILTRATION
    assert rule.rule_name == "Pre-Encryption Exfiltration"
    print(f"✓ {rule.rule_name}: {rule.description[:50]}...")

    print("✓ Basic access tests passed!\n")


def test_enum_string_representation():
    """Test string representation"""
    print("Testing string representation...")

    rule = DetectionRule.RECOVERY_SYSTEM_TAMPERING
    assert str(rule) == "Recovery System Tampering"
    print(f"✓ str(DetectionRule.RECOVERY_SYSTEM_TAMPERING) = '{str(rule)}'")

    print("✓ String representation tests passed!\n")


def test_enum_lookup_by_name():
    """Test lookup by display name"""
    print("Testing lookup by name...")

    rule = DetectionRule.from_name("Rapid File Encryption")
    assert rule == DetectionRule.RAPID_FILE_ENCRYPTION
    print(f"✓ Found rule by name: {rule.rule_name}")

    try:
        DetectionRule.from_name("Nonexistent Rule")
        assert False, "Should have raised ValueError"
    except ValueError as e:
        print(f"✓ Correctly raised ValueError for invalid name")

    print("✓ Lookup tests passed!\n")


def test_enum_get_all_names():
    """Test getting all rule names"""
    print("Testing get_all_names...")

    names = DetectionRule.get_all_names()
    assert len(names) == 19
    assert "Rapid File Encryption" in names
    assert "Pre-Encryption Exfiltration" in names
    print(f"✓ Found {len(names)} rules")

    print("✓ get_all_names tests passed!\n")


def test_enum_iteration():
    """Test iterating over all rules"""
    print("Testing iteration...")

    count = 0
    for rule in DetectionRule:
        count += 1
        print(f"  {count}. {rule.rule_name}")

    assert count == 19
    print(f"✓ Iterated over {count} rules\n")


def test_enum_in_dict():
    """Test using enum in dictionary keys"""
    print("Testing dictionary usage...")

    response_matrix = {
        DetectionRule.RAPID_FILE_ENCRYPTION.rule_name: "terminate_process",
        DetectionRule.PRE_ENCRYPTION_EXFILTRATION.rule_name: "isolate_host",
        DetectionRule.RECOVERY_SYSTEM_TAMPERING.rule_name: "terminate_tree",
    }

    assert response_matrix["Rapid File Encryption"] == "terminate_process"
    assert response_matrix["Pre-Encryption Exfiltration"] == "isolate_host"
    print("✓ Dictionary key usage works correctly\n")


def main():
    print("=" * 60)
    print("DetectionRule Enum Test Suite")
    print("=" * 60 + "\n")

    test_enum_basic_access()
    test_enum_string_representation()
    test_enum_lookup_by_name()
    test_enum_get_all_names()
    test_enum_iteration()
    test_enum_in_dict()

    print("=" * 60)
    print("✓ ALL TESTS PASSED!")
    print("=" * 60)


if __name__ == "__main__":
    main()
