"""
Unit tests for DetectionRule enum and related components
Tests detection rules, categories, and confidence levels
"""
import pytest

from backend.core.detection_rules import DetectionRule
from backend.core.detection_thresholds import RuleCategory, RuleConfidence


class TestDetectionRule:
    """Test suite for DetectionRule enum"""

    def test_all_rules_have_required_attributes(self):
        """Test that all rules have the required tuple structure"""
        for rule in DetectionRule:
            value = rule.value
            assert isinstance(value, tuple), f"{rule.name} should be a tuple"
            assert len(value) >= 6, f"{rule.name} should have at least 6 elements"

            # Unpack the tuple
            rule_id, rule_name, description, category, confidence, score = value[:6]

            assert isinstance(rule_id, str), f"{rule.name} rule_id should be string"
            assert isinstance(rule_name, str), f"{rule.name} rule_name should be string"
            assert isinstance(description, str), f"{rule.name} description should be string"
            assert isinstance(category, RuleCategory), f"{rule.name} category should be RuleCategory"
            assert isinstance(confidence, RuleConfidence), f"{rule.name} confidence should be RuleConfidence"
            assert isinstance(score, int), f"{rule.name} score should be int"

    def test_rule_id_format(self):
        """Test that rule IDs follow the expected format"""
        for rule in DetectionRule:
            rule_id = rule.value[0]
            # Check format: XXX-NNN
            assert '-' in rule_id, f"{rule.name} rule_id should contain hyphen"
            parts = rule_id.split('-')
            assert len(parts) == 2, f"{rule.name} rule_id should have two parts"
            assert parts[0].isalpha(), f"{rule.name} rule_id prefix should be letters"
            assert parts[1].isdigit(), f"{rule.name} rule_id suffix should be digits"

    def test_critical_rules_exist(self):
        """Test that critical rules are defined"""
        assert hasattr(DetectionRule, 'RAPID_FILE_ENCRYPTION')
        assert hasattr(DetectionRule, 'PRE_ENCRYPTION_EXFILTRATION')

        # Verify they are critical
        assert DetectionRule.RAPID_FILE_ENCRYPTION.value[4] == RuleConfidence.CRITICAL
        assert DetectionRule.PRE_ENCRYPTION_EXFILTRATION.value[4] == RuleConfidence.CRITICAL

    def test_high_severity_rules_exist(self):
        """Test that high severity rules are defined"""
        high_rules = [
            'RECOVERY_SYSTEM_TAMPERING',
            'DROPPER_PAYLOAD_EXECUTION',
            'PROCESS_IDENTITY_SPOOFING',
            'NETWORK_SHARE_ENUMERATION',
            'MALICIOUS_C2_TRAFFIC',
        ]

        for rule_name in high_rules:
            assert hasattr(DetectionRule, rule_name), f"{rule_name} should exist"
            rule = getattr(DetectionRule, rule_name)
            assert rule.value[4] in [RuleConfidence.HIGH, RuleConfidence.CRITICAL]

    def test_rule_name_property(self):
        """Test accessing rule_name from rule value"""
        rule = DetectionRule.RAPID_FILE_ENCRYPTION
        assert rule.value[1] == "Rapid File Encryption"

    def test_rule_description_not_empty(self):
        """Test that all rules have descriptions"""
        for rule in DetectionRule:
            description = rule.value[2]
            assert len(description) > 10, f"{rule.name} should have a meaningful description"

    def test_rule_score_range(self):
        """Test that rule scores are within valid range"""
        for rule in DetectionRule:
            score = rule.value[5]
            assert 0 <= score <= 100, f"{rule.name} score should be between 0 and 100"

    def test_unique_rule_ids(self):
        """Test that all rule IDs are unique"""
        rule_ids = [rule.value[0] for rule in DetectionRule]
        assert len(rule_ids) == len(set(rule_ids)), "Rule IDs should be unique"

    def test_rule_categories_coverage(self):
        """Test that multiple categories are covered by rules"""
        categories_used = set()
        for rule in DetectionRule:
            categories_used.add(rule.value[3])

        # Should have rules in multiple categories
        assert len(categories_used) >= 3, "Should have rules in at least 3 categories"


class TestRuleConfidence:
    """Test suite for RuleConfidence enum"""

    def test_confidence_levels(self):
        """Test all confidence levels exist"""
        assert RuleConfidence.CRITICAL.value == "CRITICAL"
        assert RuleConfidence.HIGH.value == "HIGH"
        assert RuleConfidence.MEDIUM_HIGH.value == "MEDIUM-HIGH"
        assert RuleConfidence.MEDIUM.value == "MEDIUM"
        assert RuleConfidence.LOW.value == "LOW"

    def test_confidence_iteration(self):
        """Test that confidence levels can be iterated"""
        levels = list(RuleConfidence)
        assert len(levels) == 5


class TestRuleCategory:
    """Test suite for RuleCategory enum"""

    def test_category_values(self):
        """Test category enum values"""
        assert RuleCategory.CORE_ENCRYPTION_SABOTAGE.value == "Core Encryption & Sabotage"
        assert RuleCategory.DEFENSE_EVASION_STEALTH.value == "Defense Evasion & Stealth"
        assert RuleCategory.DISCOVERY_LATERAL_MOVEMENT.value == "Discovery & Lateral Movement"
        assert RuleCategory.C2_NETWORK_COMMUNICATION.value == "C2 & Network Communication"
        assert RuleCategory.IMPACT_EXTORTION.value == "Impact & Extortion"

    def test_category_iteration(self):
        """Test that categories can be iterated"""
        categories = list(RuleCategory)
        assert len(categories) >= 5


class TestDetectionRuleAccess:
    """Test accessing detection rule properties"""

    def test_access_rule_by_name(self):
        """Test accessing rule by enum name"""
        rule = DetectionRule['RAPID_FILE_ENCRYPTION']
        assert rule == DetectionRule.RAPID_FILE_ENCRYPTION

    def test_access_rule_id(self):
        """Test accessing rule ID"""
        rule = DetectionRule.RANSOM_NOTE_CREATION
        rule_id = rule.value[0]
        assert rule_id == "RNC-012"

    def test_access_rule_name_attribute(self):
        """Test accessing rule_name through value"""
        rule = DetectionRule.RECOVERY_SYSTEM_TAMPERING
        assert "Recovery System" in rule.value[1]

    def test_rule_has_name_attribute(self):
        """Test that rules have rule_name property via convention"""
        # Check if DetectionRule has a rule_name property or access pattern
        for rule in DetectionRule:
            # Access through value tuple
            rule_name = rule.value[1]
            assert isinstance(rule_name, str)
            assert len(rule_name) > 0


class TestRuleIntegrity:
    """Test rule definition integrity"""

    def test_no_duplicate_names(self):
        """Test that rule names are unique"""
        rule_names = [rule.value[1] for rule in DetectionRule]
        assert len(rule_names) == len(set(rule_names)), "Rule names should be unique"

    def test_description_quality(self):
        """Test that descriptions are informative"""
        for rule in DetectionRule:
            description = rule.value[2]
            # Description should be substantial (at least 50 chars)
            assert len(description) >= 50, f"{rule.name} should have detailed description (got {len(description)} chars)"
            # Description should not be empty or just whitespace
            assert description.strip(), f"{rule.name} description should not be empty"

