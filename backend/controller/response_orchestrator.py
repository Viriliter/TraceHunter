"""
ResponseOrchestrator - Plans automated responses based on alert severity and rule type
Execution is left for Executor component (TODO)
"""
from typing import Dict, Optional
from backend.utils.logging import LogManager


class ResponseOrchestrator:
    """
    ResponseOrchestrator determines the appropriate automated response actions
    based on alert severity and detection rule type. Maps rules to response actions
    as defined in OVERVIEW.md section 2.5.2 (Rule-to-Response Mapping Matrix).

    Note: Actual execution of response actions is left for the Executor component (TODO).
    """

    def __init__(self):
        # Rule-to-Response Mapping Matrix per OVERVIEW.md section 2.5.2
        self.response_matrix = {
            # Core Encryption & Sabotage rules
            "blitzkrieg_encryption": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "HOST_ISOLATION",
                "tertiary_action": "MEMORY_DUMP_AND_ALERT",
                "notes": "No delay - maximum damage prevention"
            },
            "Blitzkrieg Encryption": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "HOST_ISOLATION",
                "tertiary_action": "MEMORY_DUMP_AND_ALERT",
                "notes": "No delay - maximum damage prevention"
            },

            "silent_preparation": {
                "primary_action": "TERMINATE_PROCESS_TREE",
                "secondary_action": "BLOCK_NETWORK_FOR_PROCESS_TREE",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "Preemptive before encryption starts"
            },
            "Silent Preparation": {
                "primary_action": "TERMINATE_PROCESS_TREE",
                "secondary_action": "BLOCK_NETWORK_FOR_PROCESS_TREE",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "Preemptive before encryption starts"
            },

            "bootstrap_destroy": {
                "primary_action": "TERMINATE_CHILD_AND_PARENT",
                "secondary_action": "QUARANTINE_EXECUTABLES",
                "tertiary_action": "BLOCK_NETWORK",
                "notes": "Stop the entire attack chain"
            },
            "Bootstrap & Destroy": {
                "primary_action": "TERMINATE_CHILD_AND_PARENT",
                "secondary_action": "QUARANTINE_EXECUTABLES",
                "tertiary_action": "BLOCK_NETWORK",
                "notes": "Stop the entire attack chain"
            },

            # Defense Evasion & Stealth rules
            "lotl_ransomware": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "LOG_COMMAND_LINE",
                "tertiary_action": "ALERT_FOR_REVIEW",
                "notes": "Caution with system tools"
            },
            "Living Off the Land Ransomware": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "LOG_COMMAND_LINE",
                "tertiary_action": "ALERT_FOR_REVIEW",
                "notes": "Caution with system tools"
            },

            "process_masquerading": {
                "primary_action": "TERMINATE_IMMEDIATELY",
                "secondary_action": "QUARANTINE_FILE",
                "tertiary_action": "BLOCK_IMAGE_EXECUTION",
                "notes": "Definite malicious process"
            },
            "Process Masquerading": {
                "primary_action": "TERMINATE_IMMEDIATELY",
                "secondary_action": "QUARANTINE_FILE",
                "tertiary_action": "BLOCK_IMAGE_EXECUTION",
                "notes": "Definite malicious process"
            },

            "timestomping": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "ALERT_ADMIN",
                "tertiary_action": "CONTINUE_MONITORING",
                "notes": "Combined with other indicators"
            },
            "Timestomping Indicator": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "ALERT_ADMIN",
                "tertiary_action": "CONTINUE_MONITORING",
                "notes": "Combined with other indicators"
            },

            # Discovery & Lateral Movement rules
            "reconnaissance": {
                "primary_action": "ALERT_AND_MONITOR",
                "secondary_action": "INCREASE_PROCESS_MONITORING",
                "tertiary_action": "NO_TERMINATION_YET",
                "notes": "Wait for follow-on activity"
            },
            "Reconnaissance before the Storm": {
                "primary_action": "ALERT_AND_MONITOR",
                "secondary_action": "INCREASE_PROCESS_MONITORING",
                "tertiary_action": "NO_TERMINATION_YET",
                "notes": "Wait for follow-on activity"
            },

            "network_spider": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "BLOCK_NETWORK_SHARES",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "Prevent lateral encryption"
            },
            "Network Spider": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "BLOCK_NETWORK_SHARES",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "Prevent lateral encryption"
            },

            # Impact & Extortion rules
            "double_extortion": {
                "primary_action": "TERMINATE_AND_ISOLATE",
                "secondary_action": "BLOCK_EXTERNAL_IPS",
                "tertiary_action": "MEMORY_DUMP",
                "notes": "Critical data theft detected"
            },
            "Double Extortion Fulfillment": {
                "primary_action": "TERMINATE_AND_ISOLATE",
                "secondary_action": "BLOCK_EXTERNAL_IPS",
                "tertiary_action": "MEMORY_DUMP",
                "notes": "Critical data theft detected"
            },

            "ransom_note_deployment": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "RESTORE_FROM_BACKUP",
                "tertiary_action": "FULL_HOST_SCAN",
                "notes": "Attack is complete - damage control"
            },
            "Ransom Note Deployment": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "RESTORE_FROM_BACKUP",
                "tertiary_action": "FULL_HOST_SCAN",
                "notes": "Attack is complete - damage control"
            },

            "wallpaper_change": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "SESSION_LOCK",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "User is about to see ransom demand"
            },
            "Wallpaper Change": {
                "primary_action": "TERMINATE_PROCESS",
                "secondary_action": "SESSION_LOCK",
                "tertiary_action": "ALERT_ADMIN",
                "notes": "User is about to see ransom demand"
            },

            # Default response for unknown rules
            "default": {
                "primary_action": "ALERT_ONLY",
                "secondary_action": None,
                "tertiary_action": None,
                "notes": "Unknown rule - manual review required"
            }
        }

    def get_response_plan(self, alert) -> Dict:
        """
        Determine the appropriate response plan based on alert characteristics.

        Args:
            alert: AlertData object or dict containing alert information

        Returns:
            Dictionary with response plan including:
                - primary_action: Main response action
                - secondary_action: Follow-up action
                - tertiary_action: Additional action
                - notes: Implementation notes
        """
        # Extract rule_id from alert
        if hasattr(alert, 'rule_id'):
            rule_id = alert.rule_id
            severity = alert.severity
            process_name = alert.process_name
            score = alert.score
        else:
            # Alert is a dict
            rule_id = alert.get('rule_id')
            severity = alert.get('severity', 'Medium')
            process_name = alert.get('process_name', 'unknown')
            score = alert.get('score', 0)

        # Get response plan from matrix
        plan = self.response_matrix.get(rule_id, self.response_matrix["default"])

        # Enhance plan with severity-based adjustments
        enhanced_plan = plan.copy()

        # For Critical severity, escalate response
        if severity == "Critical" and enhanced_plan["primary_action"] == "TERMINATE_PROCESS":
            enhanced_plan["primary_action"] = "TERMINATE_AND_ISOLATE"
            enhanced_plan["notes"] = f"{plan.get('notes', '')} [Escalated due to Critical severity]"

        # Log the response plan
        LogManager.get().warning(
            f"Response plan generated for {process_name}: "
            f"Severity={severity}, Score={score}, "
            f"Primary={enhanced_plan['primary_action']}, "
            f"Secondary={enhanced_plan['secondary_action']}",
            source="ResponseOrchestrator"
        )

        return enhanced_plan

    def execute_plan(self, alert, plan: Dict):
        """
        Execute the response plan.

        NOTE: This method is intentionally left unimplemented as per requirements.
        Actual execution will be handled by the Executor component in future implementation.

        Args:
            alert: AlertData object
            plan: Response plan dictionary

        Raises:
            NotImplementedError: Always, as execution is deferred to Executor
        """
        LogManager.get().info(
            "Response plan execution requested but deferred to Executor component (TODO)",
            source="ResponseOrchestrator"
        )
        raise NotImplementedError(
            "Response plan execution is deferred to Executor component. "
            "This will be implemented in the future to perform actions such as: "
            "process termination, network isolation, file quarantine, etc."
        )

    def get_available_actions(self) -> list:
        """
        Get list of all available response actions.

        Returns:
            List of action names
        """
        actions = set()
        for plan in self.response_matrix.values():
            if plan.get("primary_action"):
                actions.add(plan["primary_action"])
            if plan.get("secondary_action"):
                actions.add(plan["secondary_action"])
            if plan.get("tertiary_action"):
                actions.add(plan["tertiary_action"])

        return sorted(list(actions - {None}))

    def validate_response_matrix(self) -> bool:
        """
        Validate that all response plans have required fields.

        Returns:
            True if valid, False otherwise
        """
        required_fields = ["primary_action", "secondary_action", "tertiary_action", "notes"]

        for rule_id, plan in self.response_matrix.items():
            for field in required_fields:
                if field not in plan:
                    LogManager.get().error(
                        f"Response matrix validation failed: Rule '{rule_id}' missing field '{field}'",
                        source="ResponseOrchestrator"
                    )
                    return False

        LogManager.get().info(
            "Response matrix validation successful",
            source="ResponseOrchestrator"
        )
        return True

