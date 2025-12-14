"""
Unit tests for DetectionThresholds configuration
Tests threshold values and configuration dataclass
"""
import pytest
from backend.core.detection_thresholds import (
    DetectionThresholds,
    RuleCategory,
    RuleConfidence
)


class TestDetectionThresholdsDefaults:
    """Test default threshold values"""

    @pytest.fixture
    def thresholds(self):
        """Create DetectionThresholds instance with defaults"""
        return DetectionThresholds()

    def test_rapid_encryption_defaults(self, thresholds):
        """Test rapid encryption threshold defaults"""
        assert thresholds.rapid_encryption_file_count == 10
        assert thresholds.rapid_encryption_time_window == 60
        assert thresholds.rapid_encryption_files_per_second == 10.0
        assert thresholds.rapid_encryption_sustained_seconds == 5
        assert thresholds.rapid_encryption_min_extensions == 3

    def test_early_encryption_defaults(self, thresholds):
        """Test early stage encryption threshold defaults"""
        assert thresholds.early_encryption_file_count == 10
        assert thresholds.early_encryption_time_window == 30
        assert thresholds.early_encryption_files_per_second == 2.0
        assert thresholds.early_encryption_min_extensions == 3
        assert thresholds.early_encryption_sustained_seconds == 10

    def test_exfiltration_defaults(self, thresholds):
        """Test exfiltration threshold defaults"""
        assert thresholds.exfiltration_mb_threshold == 100
        assert thresholds.exfiltration_time_window == 300
        assert thresholds.exfiltration_min_encrypted_files == 50
        assert thresholds.exfiltration_correlation_window == 600

    def test_recovery_tampering_defaults(self, thresholds):
        """Test recovery tampering threshold defaults"""
        assert thresholds.recovery_tampering_correlation_window == 120
        assert thresholds.recovery_tampering_min_encrypted_files == 10

    def test_dropper_defaults(self, thresholds):
        """Test dropper detection threshold defaults"""
        assert thresholds.dropper_spawn_time_window == 30
        assert thresholds.dropper_child_min_encrypted_files == 50

    def test_spoofing_defaults(self, thresholds):
        """Test process spoofing threshold defaults"""
        assert thresholds.spoofing_min_file_operations == 10
        assert thresholds.spoofing_min_entropy_files == 0

    def test_network_share_defaults(self, thresholds):
        """Test network share enumeration threshold defaults"""
        assert thresholds.network_share_access_threshold == 2
        assert thresholds.mass_exfiltration_mb_threshold == 20
        assert thresholds.directory_enumeration_threshold == 20

    def test_c2_traffic_defaults(self, thresholds):
        """Test C2 traffic threshold defaults"""
        assert len(thresholds.c2_suspicious_ports) > 0
        assert 4444 in thresholds.c2_suspicious_ports
        assert 8080 in thresholds.c2_suspicious_ports
        assert thresholds.c2_connection_count_threshold == 5
        assert thresholds.c2_time_window == 300

    def test_port_scan_defaults(self, thresholds):
        """Test port scanning threshold defaults"""
        assert thresholds.port_scan_min_ports == 10
        assert thresholds.port_scan_time_window == 60
        assert thresholds.port_scan_min_hosts == 5


class TestDetectionThresholdsCustomization:
    """Test customizing threshold values"""

    def test_custom_rapid_encryption(self):
        """Test creating thresholds with custom rapid encryption values"""
        thresholds = DetectionThresholds(
            rapid_encryption_file_count=20,
            rapid_encryption_time_window=120
        )

        assert thresholds.rapid_encryption_file_count == 20
        assert thresholds.rapid_encryption_time_window == 120
        # Other values should still be defaults
        assert thresholds.rapid_encryption_files_per_second == 10.0

    def test_custom_c2_ports(self):
        """Test creating thresholds with custom C2 ports"""
        custom_ports = [1234, 5678, 9999]
        thresholds = DetectionThresholds(
            c2_suspicious_ports=custom_ports
        )

        assert thresholds.c2_suspicious_ports == custom_ports

    def test_all_values_customizable(self):
        """Test that all values can be customized"""
        thresholds = DetectionThresholds(
            rapid_encryption_file_count=100,
            exfiltration_mb_threshold=500,
            c2_connection_count_threshold=10
        )

        assert thresholds.rapid_encryption_file_count == 100
        assert thresholds.exfiltration_mb_threshold == 500
        assert thresholds.c2_connection_count_threshold == 10


class TestThresholdValidation:
    """Test threshold value validation and constraints"""

    def test_time_windows_are_positive(self):
        """Test that time window defaults are positive"""
        thresholds = DetectionThresholds()

        assert thresholds.rapid_encryption_time_window > 0
        assert thresholds.early_encryption_time_window > 0
        assert thresholds.exfiltration_time_window > 0
        assert thresholds.c2_time_window > 0
        assert thresholds.port_scan_time_window > 0

    def test_counts_are_non_negative(self):
        """Test that count defaults are non-negative"""
        thresholds = DetectionThresholds()

        assert thresholds.rapid_encryption_file_count >= 0
        assert thresholds.exfiltration_min_encrypted_files >= 0
        assert thresholds.c2_connection_count_threshold >= 0

    def test_rates_are_positive(self):
        """Test that rate defaults are positive"""
        thresholds = DetectionThresholds()

        assert thresholds.rapid_encryption_files_per_second > 0
        assert thresholds.early_encryption_files_per_second > 0


class TestRuleConfidenceEnum:
    """Test RuleConfidence enum"""

    def test_all_confidence_levels(self):
        """Test all confidence levels are defined"""
        assert len(list(RuleConfidence)) == 5

    def test_confidence_comparison(self):
        """Test confidence level string values"""
        assert RuleConfidence.CRITICAL.value == "CRITICAL"
        assert RuleConfidence.HIGH.value == "HIGH"
        assert RuleConfidence.MEDIUM.value == "MEDIUM"
        assert RuleConfidence.LOW.value == "LOW"


class TestRuleCategoryEnum:
    """Test RuleCategory enum"""

    def test_all_categories_defined(self):
        """Test all categories are defined"""
        assert len(list(RuleCategory)) >= 5

    def test_category_values(self):
        """Test category string values"""
        assert "Encryption" in RuleCategory.CORE_ENCRYPTION_SABOTAGE.value
        assert "Defense" in RuleCategory.DEFENSE_EVASION_STEALTH.value
        assert "Lateral" in RuleCategory.DISCOVERY_LATERAL_MOVEMENT.value
        assert "C2" in RuleCategory.C2_NETWORK_COMMUNICATION.value
        assert "Impact" in RuleCategory.IMPACT_EXTORTION.value

    def test_category_uniqueness(self):
        """Test that category values are unique"""
        values = [cat.value for cat in RuleCategory]
        assert len(values) == len(set(values))

