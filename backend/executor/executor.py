# response_executor/executor.py
import asyncio
from typing import Dict, Optional
from dataclasses import dataclass

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType
from backend.core.detection_rules import DetectionRule as DetectionRuleEnum
from backend.executor.actions import (
    QuarantineManager,
    ProcessMitigator,
    NetworkMitigator,
    SystemMitigator
)


@dataclass
class ResponsePlan:
    """Defines a response plan for a specific threat level."""
    primary_action: str
    secondary_action: Optional[str] = None
    tertiary_action: Optional[str] = None
    notes: str = ""


class ResponseOrchestrator:
    """
    Orchestrates automated response actions based on alert severity and rule type.
    Implements the rule-to-response mapping matrix from the OVERVIEW documentation.
    """

    def __init__(self):
        self.process_mitigator = ProcessMitigator()
        self.network_mitigator = NetworkMitigator()
        self.system_mitigator = SystemMitigator()
        self.quarantine_manager = QuarantineManager()
        self.response_matrix = self._build_response_matrix()

    def _build_response_matrix(self) -> Dict[str, ResponsePlan]:
        """Build the rule-to-response mapping matrix."""
        return {
            # Critical Rules
            DetectionRuleEnum.RAPID_FILE_ENCRYPTION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="HOST_ISOLATION",
                tertiary_action="MEMORY_DUMP",
                notes="No delay - maximum damage prevention"
            ),
            DetectionRuleEnum.PRE_ENCRYPTION_EXFILTRATION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS_AND_ISOLATE",
                secondary_action="BLOCK_EXTERNAL_IPS",
                tertiary_action="MEMORY_DUMP",
                notes="Critical data theft detected"
            ),

            # High Severity Rules
            DetectionRuleEnum.RECOVERY_SYSTEM_TAMPERING.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS_TREE",
                secondary_action="BLOCK_NETWORK",
                tertiary_action="ALERT_ADMIN",
                notes="Preemptive before encryption starts"
            ),
            DetectionRuleEnum.DROPPER_PAYLOAD_EXECUTION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS_TREE",
                secondary_action="QUARANTINE_FILES",
                tertiary_action="BLOCK_NETWORK",
                notes="Stop the entire attack chain"
            ),
            DetectionRuleEnum.PROCESS_IDENTITY_SPOOFING.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="QUARANTINE_FILES",
                tertiary_action="BLOCK_EXECUTION",
                notes="Definite malicious process"
            ),
            DetectionRuleEnum.NETWORK_SHARE_ENUMERATION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_NETWORK_SHARES",
                tertiary_action="ALERT_ADMIN",
                notes="Prevent lateral encryption"
            ),
            DetectionRuleEnum.MALICIOUS_C2_TRAFFIC.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_EXTERNAL_IPS",
                tertiary_action="ALERT_ADMIN",
                notes="Cut off C2 communication"
            ),
            DetectionRuleEnum.MULTIPORT_PROBING_ACTIVITY.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_NETWORK",
                tertiary_action="ALERT_ADMIN",
                notes="Stop reconnaissance activity"
            ),
            DetectionRuleEnum.REPEATED_BEACON_TRAFFIC.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_EXTERNAL_IPS",
                tertiary_action="ALERT_ADMIN",
                notes="Stop beaconing to C2"
            ),
            DetectionRuleEnum.MASS_DATA_EXFILTRATION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_EXTERNAL_IPS",
                tertiary_action="MEMORY_DUMP",
                notes="Stop data exfiltration immediately"
            ),
            DetectionRuleEnum.TOR_CONNECTION_ACTIVITY.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="BLOCK_TOR_NODES",
                tertiary_action="ALERT_ADMIN",
                notes="Block Tor communication"
            ),
            DetectionRuleEnum.RANSOM_NOTE_CREATION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="RESTORE_BACKUP",
                tertiary_action="FULL_SCAN",
                notes="Attack is complete - damage control"
            ),
            DetectionRuleEnum.DESKTOP_WALLPAPER_MODIFICATION.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="SESSION_LOCK",
                tertiary_action="ALERT_ADMIN",
                notes="User is about to see ransom demand"
            ),

            # Medium-High Severity Rules
            DetectionRuleEnum.LOTL_TOOL_ABUSE.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="LOG_COMMAND_LINE",
                tertiary_action="ALERT_FOR_REVIEW",
                notes="Caution with system tools"
            ),
            DetectionRuleEnum.FILESYSTEM_RECON_ACTIVITY.rule_name: ResponsePlan(
                primary_action="ALERT_AND_MONITOR",
                secondary_action="INCREASE_MONITORING",
                tertiary_action="NO_TERMINATION",
                notes="Wait for follow-on activity"
            ),

            # Medium Severity Rules
            DetectionRuleEnum.FILE_TIMESTAMP_TAMPERING.rule_name: ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="ALERT_ADMIN",
                tertiary_action="CONTINUE_MONITORING",
                notes="Combined with other indicators"
            ),

            # Low Severity Rules
            DetectionRuleEnum.UNSIGNED_CHILD_PROCESS_SPAWN.rule_name: ResponsePlan(
                primary_action="ALERT_AND_MONITOR",
                secondary_action="LOG_DETAILS",
                tertiary_action="NO_TERMINATION",
                notes="Monitor for escalation"
            ),
            DetectionRuleEnum.SUSPICIOUS_EXTERNAL_CONNECTION.rule_name: ResponsePlan(
                primary_action="ALERT_AND_MONITOR",
                secondary_action="LOG_DETAILS",
                tertiary_action="NO_TERMINATION",
                notes="Monitor for escalation"
            ),

            # Default for unspecified rules
            "DEFAULT_HIGH": ResponsePlan(
                primary_action="TERMINATE_PROCESS",
                secondary_action="ALERT_ADMIN",
                tertiary_action="CONTINUE_MONITORING",
                notes="Standard high severity response"
            ),
            "DEFAULT_CRITICAL": ResponsePlan(
                primary_action="TERMINATE_PROCESS_AND_ISOLATE",
                secondary_action="MEMORY_DUMP",
                tertiary_action="ALERT_ADMIN",
                notes="Standard critical response"
            ),
        }

    def get_response_plan(self, rule_name: Optional[str], confidence: str) -> ResponsePlan:
        """
        Get the appropriate response plan for a rule and confidence level.

        Args:
            rule_name: Name of the triggered rule
            confidence: Confidence level (CRITICAL, HIGH, MEDIUM, etc.)

        Returns:
            ResponsePlan object
        """
        # Try to get specific rule plan
        if rule_name and rule_name in self.response_matrix:
            return self.response_matrix[rule_name]

        # Fall back to default based on confidence
        if confidence == "Critical":
            return self.response_matrix["DEFAULT_CRITICAL"]
        else:
            return self.response_matrix["DEFAULT_HIGH"]

    async def execute_response(self, alert: Dict) -> bool:
        """
        Execute automated response based on alert details.

        Args:
            alert: Alert payload containing threat information

        Returns:
            True if response was successful
        """
        try:
            # Extract alert details
            alert_id = alert.get("alert_id", "unknown")
            severity = alert.get("severity", "Medium")
            description = alert.get("description", "")
            rule_name = alert.get("rule_name")
            process_id = alert.get("involved_process_id")
            process_name = alert.get("involved_process_name", "unknown")
            process_path = alert.get("involved_process_path")

            LogManager.get().info(
                f"Executing response for alert {alert_id}: {description}",
                source="ResponseOrchestrator"
            )

            # Check whitelist to prevent false positive damage
            if self.process_mitigator.is_whitelisted(process_name, process_path):
                LogManager.get().warning(
                    f"[SAFETY] Whitelisted process triggered alert: {process_name} - Response blocked",
                    source="ResponseOrchestrator"
                )
                return False

            # Get response plan
            response_plan = self.get_response_plan(rule_name, severity)

            LogManager.get().info(
                f"Response plan: Primary={response_plan.primary_action}, "
                f"Secondary={response_plan.secondary_action}, "
                f"Tertiary={response_plan.tertiary_action}",
                source="ResponseOrchestrator"
            )

            # Execute primary action
            await self._execute_action(
                response_plan.primary_action,
                process_id,
                process_name,
                process_path,
                alert
            )

            # Execute secondary action
            if response_plan.secondary_action:
                await self._execute_action(
                    response_plan.secondary_action,
                    process_id,
                    process_name,
                    process_path,
                    alert
                )

            # Execute tertiary action
            if response_plan.tertiary_action:
                await self._execute_action(
                    response_plan.tertiary_action,
                    process_id,
                    process_name,
                    process_path,
                    alert
                )

            LogManager.get().info(
                f"Response executed successfully for alert {alert_id}",
                source="ResponseOrchestrator"
            )

            return True

        except Exception as e:
            LogManager.get().error(
                f"Failed to execute response: {e}",
                source="ResponseOrchestrator"
            )
            return False

    async def _execute_action(
        self,
        action: str,
        process_id: Optional[int],
        process_name: str,
        process_path: Optional[str],
        alert: Dict
    ):
        """Execute a specific action."""
        try:
            if action == "TERMINATE_PROCESS":
                if process_id:
                    self.process_mitigator.terminate_process(process_id)

            elif action == "TERMINATE_PROCESS_TREE":
                if process_id:
                    self.process_mitigator.terminate_process_tree(process_id)

            elif action == "TERMINATE_PROCESS_AND_ISOLATE":
                if process_id:
                    self.process_mitigator.terminate_process(process_id, force=True)
                self.network_mitigator.isolate_host_network()

            elif action == "HOST_ISOLATION":
                self.network_mitigator.isolate_host_network()

            elif action == "BLOCK_NETWORK":
                if process_id:
                    self.network_mitigator.block_process_network(process_id, process_name)

            elif action == "BLOCK_EXTERNAL_IPS":
                # Extract IPs from alert if available
                external_ips = alert.get("external_ips", [])
                for ip in external_ips:
                    self.network_mitigator.block_ip_address(ip)

            elif action == "BLOCK_NETWORK_SHARES":
                username = alert.get("username", "unknown")
                self.network_mitigator.block_network_shares(username)

            elif action == "QUARANTINE_FILES":
                reason = alert.get("description", "Malicious activity detected")
                if process_path:
                    self.quarantine_manager.quarantine_file(process_path, process_id or 0, reason)
                # Also quarantine related files from alert
                related_files = alert.get("related_files", [])
                for file_path in related_files:
                    self.quarantine_manager.quarantine_file(file_path, process_id or 0, reason)

            elif action == "MEMORY_DUMP":
                if process_id:
                    self.process_mitigator.capture_process_memory(process_id)

            elif action == "SESSION_LOCK":
                self.system_mitigator.lock_user_session()

            elif action == "BLOCK_EXECUTION":
                # Disable autorun and prevent future execution
                self.system_mitigator.disable_autorun_registry(process_name)

            elif action == "SUSPEND_PROCESS":
                if process_id:
                    self.process_mitigator.suspend_process(process_id)

            elif action == "ALERT_AND_MONITOR":
                LogManager.get().warning(
                    f"[ALERT] Monitoring process {process_name} (PID: {process_id}) - No immediate termination",
                    source="ResponseOrchestrator"
                )

            elif action == "INCREASE_MONITORING":
                LogManager.get().info(
                    f"[ACTION] Increasing monitoring level for process {process_name}",
                    source="ResponseOrchestrator"
                )

            elif action in ["ALERT_ADMIN", "LOG_COMMAND_LINE", "CONTINUE_MONITORING",
                           "NO_TERMINATION", "RESTORE_BACKUP", "FULL_SCAN", "ALERT_FOR_REVIEW"]:
                # These are logging/notification actions
                LogManager.get().info(
                    f"[ACTION] {action} for process {process_name} (PID: {process_id})",
                    source="ResponseOrchestrator"
                )
            else:
                LogManager.get().warning(
                    f"Unknown action type: {action}",
                    source="ResponseOrchestrator"
                )

            # Small delay to allow async processing
            await asyncio.sleep(0.01)

        except Exception as e:
            LogManager.get().error(
                f"Failed to execute action {action}: {e}",
                source="ResponseOrchestrator"
            )


class Executor(BaseTask):
    task_name = "Executor"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.orchestrator = ResponseOrchestrator()

    async def _run_impl(self) -> None:
        LogManager.get().info(f"Executor started - Waiting for actions...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.ANALYSIS, stop_check=self.is_stopped):
            if not self.should_continue():
                break

            if not isinstance(event, Event):
                # Skip unknown payloads
                LogManager.get().error(f"Skipping non-Event payload: {event}", source=self.task_name)
                continue

            evt_type = event.get_type()

            # Handle SYSTEM events (which may contain action requests)
            if evt_type == EventType.SYSTEM:
                await self._handle_system_action(event)
            # Handle ALERT events (for automated responses)
            elif evt_type == EventType.ALERT:
                await self._handle_alert_response(event)
            else:
                LogManager.get().debug(f"Ignored event type {evt_type}", source=self.task_name)

    async def cleanup(self) -> None:
        LogManager.get().info("Executor shutting down", source=self.task_name)

    async def _handle_system_action(self, event: Event):
        """Handle SYSTEM events that contain action requests."""
        payload = event.get_payload()
        event_detail = payload.get("event_detail", "")
        details = payload.get("details", {})

        LogManager.get().info(f"Execute system action: {event_detail}", source=self.task_name)

        if event_detail == "AlertResponse":
            action = details.get("action")
            process_id = details.get("process_id")
            process_name = details.get("process_name")
            process_path = details.get("process_path")

            if action == "investigate":
                LogManager.get().trace(
                    f"Investigating process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                # Could implement detailed investigation logic here

            elif action == "terminate":
                LogManager.get().info(
                    f"Terminating process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                self.orchestrator.process_mitigator.terminate_process(process_id)

            elif action == "quarantine":
                LogManager.get().info(
                    f"Quarantining process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                if process_path:
                    reason = details.get("reason", "Manual quarantine request")
                    self.orchestrator.quarantine_manager.quarantine_file(
                        process_path, process_id, reason
                    )
        else:
            LogManager.get().debug(f"No specific handler for: {event_detail}", source=self.task_name)

    async def _handle_alert_response(self, event: Event):
        """Handle ALERT events for automated responses."""
        payload = event.get_payload()
        severity = payload.get("severity", "Medium")
        alert_id = payload.get("alert_id", "unknown")
        process_id = payload.get("involved_process_id")
        process_name = payload.get("involved_process_name", "unknown")

        LogManager.get().info(
            f"Processing alert response: {alert_id} (Severity: {severity})",
            source=self.task_name
        )

        # Execute automated response through orchestrator
        await self.orchestrator.execute_response(payload)
