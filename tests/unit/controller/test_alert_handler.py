"""
Unit tests for AlertHandler class
Tests alert processing, severity revision, and whitelisting
"""
import pytest
import uuid
from datetime import datetime
from unittest.mock import MagicMock, AsyncMock, patch

from backend.controller.alert_handler import AlertHandler, AlertData
from backend.core.message_broker import MessageBroker
from backend.core.event import Event, EventType, Metadata, Payload
from backend.core.detection_rules import DetectionRule


@pytest.fixture
def mock_broker():
    """Create a mock message broker"""
    broker = MagicMock(spec=MessageBroker)
    broker.subscribe = AsyncMock()
    broker.publish = AsyncMock()
    return broker


@pytest.fixture
def alert_handler(mock_broker):
    """Create AlertHandler instance"""
    return AlertHandler(mock_broker)


class TestAlertData:
    """Test AlertData dataclass"""

    def test_alert_data_creation(self):
        """Test creating AlertData"""
        alert = AlertData(
            alert_id="test-123",
            rule_id="RAPID_FILE_ENCRYPTION",
            confidence="High",
            process_name="malware.exe",
            process_path="C:\\temp\\malware.exe",
            pid=1234,
            parent_pid=5678,
            description="Test alert",
            severity="High",
            score=75,
            timestamp=datetime.now()
        )

        assert alert.alert_id == "test-123"
        assert alert.rule_id == "RAPID_FILE_ENCRYPTION"
        assert alert.confidence == "High"
        assert alert.process_name == "malware.exe"
        assert alert.pid == 1234

    def test_alert_data_with_defaults(self):
        """Test AlertData with default values"""
        alert = AlertData(
            alert_id="test-123",
            rule_id=None,
            confidence="Medium",
            process_name="test.exe",
            process_path=None,
            pid=1234,
            parent_pid=None,
            description="Test",
            severity="Medium",
            score=0,
            timestamp=datetime.now()
        )

        assert alert.related_events == []
        assert alert.response_plan is None


class TestAlertHandlerInit:
    """Test AlertHandler initialization"""

    def test_init(self, mock_broker):
        """Test basic initialization"""
        handler = AlertHandler(mock_broker)

        assert handler.task_name == "AlertHandler"
        assert handler._alerts == {}
        assert handler._orchestrator is None

    def test_rule_weights_defined(self, alert_handler):
        """Test that rule weights are defined"""
        assert AlertHandler.RULE_WEIGHTS is not None
        assert len(AlertHandler.RULE_WEIGHTS) > 0

    def test_severity_thresholds_defined(self, alert_handler):
        """Test that severity thresholds are defined"""
        assert AlertHandler.SEVERITY_THRESHOLDS is not None
        assert "Critical" in AlertHandler.SEVERITY_THRESHOLDS
        assert "High" in AlertHandler.SEVERITY_THRESHOLDS
        assert "Medium" in AlertHandler.SEVERITY_THRESHOLDS
        assert "Low" in AlertHandler.SEVERITY_THRESHOLDS


class TestRuleWeights:
    """Test rule weight mappings"""

    def test_critical_rules_have_highest_weight(self):
        """Test that critical rules have weight of 100"""
        critical_rules = [
            DetectionRule.RAPID_FILE_ENCRYPTION.rule_name,
            DetectionRule.PRE_ENCRYPTION_EXFILTRATION.rule_name,
        ]

        for rule_name in critical_rules:
            assert AlertHandler.RULE_WEIGHTS.get(rule_name) == 100

    def test_high_severity_rules_have_weight_50(self):
        """Test that high severity rules have weight of 50"""
        high_rules = [
            DetectionRule.RECOVERY_SYSTEM_TAMPERING.rule_name,
            DetectionRule.RANSOM_NOTE_CREATION.rule_name,
            DetectionRule.DROPPER_PAYLOAD_EXECUTION.rule_name,
        ]

        for rule_name in high_rules:
            assert AlertHandler.RULE_WEIGHTS.get(rule_name) == 50

    def test_medium_severity_rules_have_weight_25(self):
        """Test that medium severity rules have weight of 25"""
        medium_rules = [
            DetectionRule.LOTL_TOOL_ABUSE.rule_name,
            DetectionRule.FILE_TIMESTAMP_TAMPERING.rule_name,
        ]

        for rule_name in medium_rules:
            assert AlertHandler.RULE_WEIGHTS.get(rule_name) == 25

    def test_low_severity_rules_have_weight_10(self):
        """Test that low severity rules have weight of 10"""
        low_rules = [
            DetectionRule.UNSIGNED_CHILD_PROCESS_SPAWN.rule_name,
            DetectionRule.SUSPICIOUS_EXTERNAL_CONNECTION.rule_name,
        ]

        for rule_name in low_rules:
            assert AlertHandler.RULE_WEIGHTS.get(rule_name) == 10


class TestExtractAlertData:
    """Test _extract_alert_data method"""

    def test_extract_full_payload(self, alert_handler):
        """Test extracting alert data from full payload"""
        metadata = Metadata(event_type=EventType.ALERT, provider="DetectionEngine")
        payload_data = {
            "alert_id": "test-alert-123",
            "rule_id": "RAPID_FILE_ENCRYPTION",
            "confidence": "High",
            "involved_process_name": "ransomware.exe",
            "involved_process_path": "C:\\temp\\ransomware.exe",
            "involved_process_id": 1234,
            "parent_process_id": 5678,
            "description": "High entropy file creation detected",
            "severity": "Critical",
            "score": 100,
            "related_events": [{"event": "test"}]
        }
        payload = Payload(payload_data)
        event = Event(metadata, payload)

        alert_data = alert_handler._extract_alert_data(event, payload)

        assert alert_data.alert_id == "test-alert-123"
        assert alert_data.rule_id == "RAPID_FILE_ENCRYPTION"
        assert alert_data.confidence == "High"
        assert alert_data.process_name == "ransomware.exe"
        assert alert_data.pid == 1234

    def test_extract_minimal_payload(self, alert_handler):
        """Test extracting alert data from minimal payload"""
        metadata = Metadata(event_type=EventType.ALERT, provider="DetectionEngine")
        payload = Payload({})
        event = Event(metadata, payload)

        alert_data = alert_handler._extract_alert_data(event, payload)

        assert alert_data.alert_id is not None  # UUID generated
        assert alert_data.confidence == "Medium"  # Default
        assert alert_data.process_name == "unknown"  # Default
        assert alert_data.severity == "Medium"  # Default


class TestReviseAlertSeverity:
    """Test _revise_alert_severity method"""

    def test_revise_severity_adds_rule_weight(self, alert_handler):
        """Test that rule weight is added to score"""
        alert = AlertData(
            alert_id="test-123",
            rule_id=DetectionRule.RAPID_FILE_ENCRYPTION.rule_name,
            confidence="Medium",
            process_name="test.exe",
            process_path=None,
            pid=1234,
            parent_pid=None,
            description="Test",
            severity="Medium",
            score=0,
            timestamp=datetime.now()
        )

        alert_handler._revise_alert_severity(alert)

        # Rule weight (100) + confidence score (25 for MEDIUM)
        assert alert.score >= 100

    def test_revise_severity_adds_confidence_score(self, alert_handler):
        """Test that confidence score is added"""
        alert = AlertData(
            alert_id="test-123",
            rule_id=None,
            confidence="CRITICAL",
            process_name="test.exe",
            process_path=None,
            pid=1234,
            parent_pid=None,
            description="Test",
            severity="Low",
            score=0,
            timestamp=datetime.now()
        )

        alert_handler._revise_alert_severity(alert)

        # Should include critical confidence bonus (100)
        assert alert.score >= 100

    def test_revise_severity_shadow_copy_event(self, alert_handler):
        """Test that ShadowCopy deletion adds score"""
        alert = AlertData(
            alert_id="test-123",
            rule_id=None,
            confidence="Medium",
            process_name="test.exe",
            process_path=None,
            pid=1234,
            parent_pid=None,
            description="Test",
            severity="Low",
            score=0,
            timestamp=datetime.now(),
            related_events=[{"activity": "ShadowCopy Delete"}]
        )

        alert_handler._revise_alert_severity(alert)

        # Should include shadow copy bonus (50)
        assert alert.score >= 50

    def test_revise_severity_updates_severity_level(self, alert_handler):
        """Test that severity level is updated based on score"""
        alert = AlertData(
            alert_id="test-123",
            rule_id=DetectionRule.RAPID_FILE_ENCRYPTION.rule_name,
            confidence="HIGH",
            process_name="test.exe",
            process_path=None,
            pid=1234,
            parent_pid=None,
            description="Test",
            severity="Low",
            score=0,
            timestamp=datetime.now()
        )

        alert_handler._revise_alert_severity(alert)

        # Should be Critical (score >= 150)
        assert alert.severity in ["Critical", "High"]


class TestScoreToSeverity:
    """Test _score_to_severity method"""

    def test_critical_threshold(self, alert_handler):
        """Test critical severity threshold"""
        assert alert_handler._score_to_severity(150) == "Critical"
        assert alert_handler._score_to_severity(200) == "Critical"

    def test_high_threshold(self, alert_handler):
        """Test high severity threshold"""
        assert alert_handler._score_to_severity(100) == "High"
        assert alert_handler._score_to_severity(149) == "High"

    def test_medium_threshold(self, alert_handler):
        """Test medium severity threshold"""
        assert alert_handler._score_to_severity(50) == "Medium"
        assert alert_handler._score_to_severity(99) == "Medium"

    def test_low_threshold(self, alert_handler):
        """Test low severity threshold"""
        assert alert_handler._score_to_severity(0) == "Low"
        assert alert_handler._score_to_severity(49) == "Low"


class TestIsWhitelisted:
    """Test _is_whitelisted method"""

    @patch('backend.controller.alert_handler.ProcessWhitelist')
    def test_whitelisted_process(self, mock_whitelist, alert_handler):
        """Test checking if process is whitelisted"""
        mock_whitelist.is_whitelisted.return_value = True

        result = alert_handler._is_whitelisted("svchost.exe", "C:\\Windows\\System32\\svchost.exe")

        assert result is True
        mock_whitelist.is_whitelisted.assert_called_once()

    @patch('backend.controller.alert_handler.ProcessWhitelist')
    def test_non_whitelisted_process(self, mock_whitelist, alert_handler):
        """Test checking if process is not whitelisted"""
        mock_whitelist.is_whitelisted.return_value = False

        result = alert_handler._is_whitelisted("malware.exe", "C:\\temp\\malware.exe")

        assert result is False


class TestAlertStorage:
    """Test alert storage functionality"""

    @pytest.mark.asyncio
    async def test_alerts_stored_after_processing(self, alert_handler):
        """Test that alerts are stored after processing"""
        metadata = Metadata(event_type=EventType.ALERT, provider="DetectionEngine")
        payload = Payload({
            "alert_id": "store-test-123",
            "involved_process_name": "test.exe",
            "severity": "Medium"
        })
        event = Event(metadata, payload)

        with patch.object(alert_handler, '_is_whitelisted', return_value=False):
            with patch.object(alert_handler, '_forward_to_orchestrator', new_callable=AsyncMock):
                with patch.object(alert_handler, '_publish_alert_to_frontend', new_callable=AsyncMock):
                    await alert_handler._process_alert_event(event)

        assert "store-test-123" in alert_handler._alerts

    @pytest.mark.asyncio
    async def test_whitelisted_alerts_still_stored(self, alert_handler):
        """Test that whitelisted alerts are still stored"""
        metadata = Metadata(event_type=EventType.ALERT, provider="DetectionEngine")
        payload = Payload({
            "alert_id": "whitelist-test-123",
            "involved_process_name": "svchost.exe",
            "severity": "High"
        })
        event = Event(metadata, payload)

        with patch.object(alert_handler, '_is_whitelisted', return_value=True):
            await alert_handler._process_alert_event(event)

        assert "whitelist-test-123" in alert_handler._alerts
        assert "[WHITELISTED]" in alert_handler._alerts["whitelist-test-123"].description

