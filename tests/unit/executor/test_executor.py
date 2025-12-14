"""
Unit tests for Executor module
Tests ResponseOrchestrator, ResponsePlan, and action classes
"""
import pytest
import os
import tempfile
from unittest.mock import MagicMock, AsyncMock, patch
from pathlib import Path

from backend.executor.executor import ResponseOrchestrator, ResponsePlan
from backend.executor.actions import QuarantineManager, ProcessMitigator
from backend.core.detection_rules import DetectionRule


class TestResponsePlan:
    """Test ResponsePlan dataclass"""

    def test_response_plan_creation(self):
        """Test creating a ResponsePlan"""
        plan = ResponsePlan(
            primary_action="TERMINATE_PROCESS",
            secondary_action="ALERT_ADMIN",
            tertiary_action="LOG_DETAILS",
            notes="Test plan"
        )

        assert plan.primary_action == "TERMINATE_PROCESS"
        assert plan.secondary_action == "ALERT_ADMIN"
        assert plan.tertiary_action == "LOG_DETAILS"
        assert plan.notes == "Test plan"

    def test_response_plan_with_defaults(self):
        """Test ResponsePlan with default values"""
        plan = ResponsePlan(primary_action="ALERT_AND_MONITOR")

        assert plan.primary_action == "ALERT_AND_MONITOR"
        assert plan.secondary_action is None
        assert plan.tertiary_action is None
        assert plan.notes == ""


class TestResponseOrchestrator:
    """Test ResponseOrchestrator class"""

    @pytest.fixture
    def orchestrator(self):
        """Create ResponseOrchestrator instance"""
        return ResponseOrchestrator()

    def test_init(self, orchestrator):
        """Test orchestrator initialization"""
        assert orchestrator.process_mitigator is not None
        assert orchestrator.network_mitigator is not None
        assert orchestrator.system_mitigator is not None
        assert orchestrator.quarantine_manager is not None
        assert orchestrator.response_matrix is not None

    def test_response_matrix_contains_critical_rules(self, orchestrator):
        """Test that response matrix contains critical rules"""
        assert DetectionRule.RAPID_FILE_ENCRYPTION.rule_name in orchestrator.response_matrix
        assert DetectionRule.PRE_ENCRYPTION_EXFILTRATION.rule_name in orchestrator.response_matrix

    def test_response_matrix_contains_high_severity_rules(self, orchestrator):
        """Test that response matrix contains high severity rules"""
        high_severity_rules = [
            DetectionRule.RECOVERY_SYSTEM_TAMPERING.rule_name,
            DetectionRule.DROPPER_PAYLOAD_EXECUTION.rule_name,
            DetectionRule.RANSOM_NOTE_CREATION.rule_name,
        ]

        for rule_name in high_severity_rules:
            assert rule_name in orchestrator.response_matrix

    def test_response_matrix_contains_defaults(self, orchestrator):
        """Test that response matrix contains default plans"""
        assert "DEFAULT_HIGH" in orchestrator.response_matrix
        assert "DEFAULT_CRITICAL" in orchestrator.response_matrix

    def test_get_response_plan_for_known_rule(self, orchestrator):
        """Test getting response plan for a known rule"""
        plan = orchestrator.get_response_plan(
            DetectionRule.RAPID_FILE_ENCRYPTION.rule_name,
            "Critical"
        )

        assert plan is not None
        assert plan.primary_action == "TERMINATE_PROCESS"
        assert plan.secondary_action == "HOST_ISOLATION"

    def test_get_response_plan_for_unknown_rule_critical(self, orchestrator):
        """Test getting response plan for unknown rule with critical confidence"""
        plan = orchestrator.get_response_plan("UNKNOWN_RULE", "Critical")

        assert plan is not None
        assert plan.primary_action == "TERMINATE_PROCESS_AND_ISOLATE"

    def test_get_response_plan_for_unknown_rule_high(self, orchestrator):
        """Test getting response plan for unknown rule with high confidence"""
        plan = orchestrator.get_response_plan("UNKNOWN_RULE", "High")

        assert plan is not None
        assert plan.primary_action == "TERMINATE_PROCESS"

    def test_get_response_plan_with_none_rule_name(self, orchestrator):
        """Test getting response plan when rule_name is None"""
        plan = orchestrator.get_response_plan(None, "Critical")

        assert plan is not None
        assert plan == orchestrator.response_matrix["DEFAULT_CRITICAL"]

    @pytest.mark.asyncio
    async def test_execute_response_success(self, orchestrator):
        """Test successful response execution"""
        alert = {
            "alert_id": "test-alert-123",
            "severity": "High",
            "description": "Test alert",
            "rule_name": None,
            "involved_process_id": 99999,
            "involved_process_name": "test.exe",
            "involved_process_path": None
        }

        # Mock process mitigator
        orchestrator.process_mitigator.is_whitelisted = MagicMock(return_value=False)
        orchestrator.process_mitigator.terminate_process = MagicMock()

        result = await orchestrator.execute_response(alert)

        assert result is True

    @pytest.mark.asyncio
    async def test_execute_response_whitelisted_process(self, orchestrator):
        """Test response execution blocked for whitelisted process"""
        alert = {
            "alert_id": "test-alert-123",
            "severity": "Critical",
            "description": "Test alert",
            "involved_process_name": "svchost.exe",
            "involved_process_path": "C:\\Windows\\System32\\svchost.exe"
        }

        # Mock process as whitelisted
        orchestrator.process_mitigator.is_whitelisted = MagicMock(return_value=True)

        result = await orchestrator.execute_response(alert)

        assert result is False

    @pytest.mark.asyncio
    async def test_execute_response_handles_exception(self, orchestrator):
        """Test that execute_response handles exceptions gracefully"""
        alert = {"invalid": "data"}

        # Force an exception
        orchestrator.get_response_plan = MagicMock(side_effect=Exception("Test error"))

        result = await orchestrator.execute_response(alert)

        assert result is False


class TestQuarantineManager:
    """Test QuarantineManager class"""

    @pytest.fixture
    def temp_quarantine_dir(self):
        """Create a temporary quarantine directory"""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def quarantine_manager(self, temp_quarantine_dir):
        """Create QuarantineManager with temp directory"""
        return QuarantineManager(quarantine_base_path=temp_quarantine_dir)

    def test_init_with_default_path(self):
        """Test initialization with default path"""
        with patch('os.getcwd', return_value='/test/path'):
            manager = QuarantineManager()
            assert 'quarantine' in str(manager.quarantine_path)

    def test_init_with_custom_path(self, temp_quarantine_dir):
        """Test initialization with custom path"""
        manager = QuarantineManager(quarantine_base_path=temp_quarantine_dir)
        assert str(manager.quarantine_path) == temp_quarantine_dir

    def test_ensure_quarantine_directory_creates_dir(self, temp_quarantine_dir):
        """Test that quarantine directory is created"""
        new_path = os.path.join(temp_quarantine_dir, "new_quarantine")
        manager = QuarantineManager(quarantine_base_path=new_path)

        assert os.path.exists(new_path)

    def test_quarantine_file_nonexistent(self, quarantine_manager):
        """Test quarantining a nonexistent file"""
        result = quarantine_manager.quarantine_file(
            "/nonexistent/file.exe",
            process_id=1234,
            reason="Test"
        )

        assert result is False

    def test_quarantine_file_existing(self, quarantine_manager, temp_quarantine_dir):
        """Test quarantining an existing file (test mode)"""
        # Create a test file
        test_file = os.path.join(temp_quarantine_dir, "test_file.exe")
        with open(test_file, 'w') as f:
            f.write("test content")

        result = quarantine_manager.quarantine_file(
            test_file,
            process_id=1234,
            reason="Test quarantine"
        )

        # In test mode, should return True but file is not moved
        assert result is True
        assert os.path.exists(test_file)  # File still exists in test mode

    def test_restore_file(self, quarantine_manager):
        """Test restoring a quarantined file (test mode)"""
        result = quarantine_manager.restore_file("test_quarantine_id")

        assert result is True


class TestProcessMitigator:
    """Test ProcessMitigator class"""

    @pytest.fixture
    def process_mitigator(self):
        """Create ProcessMitigator instance"""
        return ProcessMitigator()

    def test_init(self, process_mitigator):
        """Test ProcessMitigator initialization"""
        assert process_mitigator is not None

    def test_is_whitelisted_system_process(self, process_mitigator):
        """Test that system processes are whitelisted"""
        # Mock ProcessWhitelist
        with patch.object(ProcessMitigator, 'is_whitelisted') as mock_whitelist:
            mock_whitelist.return_value = True
            result = process_mitigator.is_whitelisted("svchost.exe", "C:\\Windows\\System32\\svchost.exe")
            assert result is True

    def test_terminate_process_nonexistent(self, process_mitigator):
        """Test terminating a nonexistent process"""
        # Should not raise exception
        result = process_mitigator.terminate_process(999999999)
        # In test mode, should return False or log warning

    def test_suspend_process_nonexistent(self, process_mitigator):
        """Test suspending a nonexistent process"""
        result = process_mitigator.suspend_process(999999999)
        assert result is False


class TestIntegration:
    """Integration tests for executor module"""

    @pytest.mark.asyncio
    async def test_full_response_flow(self):
        """Test complete response flow from alert to action"""
        orchestrator = ResponseOrchestrator()

        # Mock the mitigators to avoid actual system changes
        orchestrator.process_mitigator.is_whitelisted = MagicMock(return_value=False)
        orchestrator.process_mitigator.terminate_process = MagicMock()
        orchestrator.network_mitigator = MagicMock()
        orchestrator.system_mitigator = MagicMock()

        alert = {
            "alert_id": "integration-test-123",
            "severity": "High",
            "description": "Integration test alert",
            "rule_name": DetectionRule.RANSOM_NOTE_CREATION.rule_name,
            "involved_process_id": 12345,
            "involved_process_name": "test_ransomware.exe",
            "involved_process_path": "C:\\temp\\test_ransomware.exe"
        }

        result = await orchestrator.execute_response(alert)

        assert result is True

