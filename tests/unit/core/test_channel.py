"""
Unit tests for Channel enum
Tests channel definitions and string representation
"""
import pytest
from backend.core.channel import Channel


class TestChannel:
    """Test suite for Channel enum"""

    def test_all_channels_exist(self):
        """Test that all expected channels are defined"""
        expected_channels = [
            "SYSTEM", "MONITOR", "MONITOR_HANDLER",
            "DETECTION_ENGINE", "ALERT", "EXECUTOR",
            "ANALYSIS", "USER"
        ]

        for channel_name in expected_channels:
            assert hasattr(Channel, channel_name), f"Channel.{channel_name} should exist"

    def test_channel_values(self):
        """Test channel enum values"""
        assert Channel.SYSTEM.value == "System"
        assert Channel.MONITOR.value == "Monitor"
        assert Channel.MONITOR_HANDLER.value == "MonitorHandler"
        assert Channel.DETECTION_ENGINE.value == "DetectionEngine"
        assert Channel.ALERT.value == "Alert"
        assert Channel.EXECUTOR.value == "Executor"
        assert Channel.ANALYSIS.value == "Analysis"
        assert Channel.USER.value == "User"

    def test_channel_str_representation(self):
        """Test __str__ method returns the value"""
        assert str(Channel.SYSTEM) == "System"
        assert str(Channel.MONITOR) == "Monitor"
        assert str(Channel.ALERT) == "Alert"

    def test_channel_iteration(self):
        """Test that all channels can be iterated"""
        channels = list(Channel)
        assert len(channels) == 8

    def test_channel_comparison(self):
        """Test channel comparison operations"""
        assert Channel.SYSTEM == Channel.SYSTEM
        assert Channel.SYSTEM != Channel.MONITOR

    def test_channel_from_value(self):
        """Test creating channel from value"""
        channel = Channel("System")
        assert channel == Channel.SYSTEM

    def test_channel_invalid_value(self):
        """Test that invalid value raises ValueError"""
        with pytest.raises(ValueError):
            Channel("InvalidChannel")

