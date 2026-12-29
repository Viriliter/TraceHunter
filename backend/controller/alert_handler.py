"""
AlertHandler - Evaluates alerts, revises severity, and forwards to ResponseOrchestrator
"""
import uuid
from datetime import datetime
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, field

from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType
from backend.utils.logging import LogManager
from backend.core.detection_rules import DetectionRule as DetectionRuleEnum
from backend.core.detection_thresholds import THRESHOLDS
from backend.core.process_whitelist import ProcessWhitelist


@dataclass
class AlertData:
    """Represents an alert with all relevant information"""
    alert_id: str
    rule_id: Optional[str]
    confidence: str
    process_name: str
    process_path: Optional[str]
    pid: int
    parent_pid: Optional[int]
    description: str
    severity: str  # Low, Medium, High, Critical
    score: int
    timestamp: datetime
    related_events: List[Dict] = field(default_factory=list)
    response_plan: Optional[str] = None
    detection_details: Optional[Dict] = None


class AlertHandler(BaseTask):
    """
    AlertHandler evaluates alerts from DetectionEngine, revises severity based on
    scoring rules, stores alerts, and forwards high-severity alerts to ResponseOrchestrator
    for automated response planning.
    """

    task_name = "AlertHandler"

    # Rule weight mapping per OVERVIEW.md section 2.1.2
    RULE_WEIGHTS: Dict[str, int] = {
        # Critical Indicators (Score +100)
        DetectionRuleEnum.RAPID_FILE_ENCRYPTION.rule_name: 100,
        DetectionRuleEnum.PRE_ENCRYPTION_EXFILTRATION.rule_name: 100,

        # High Indicators (Score +50)
        DetectionRuleEnum.RECOVERY_SYSTEM_TAMPERING.rule_name: 50,
        DetectionRuleEnum.DROPPER_PAYLOAD_EXECUTION.rule_name: 50,
        DetectionRuleEnum.NETWORK_SHARE_ENUMERATION.rule_name: 50,
        DetectionRuleEnum.RANSOM_NOTE_CREATION.rule_name: 50,
        DetectionRuleEnum.DESKTOP_WALLPAPER_MODIFICATION.rule_name: 50,
        DetectionRuleEnum.PROCESS_IDENTITY_SPOOFING.rule_name: 50,
        DetectionRuleEnum.MALICIOUS_C2_TRAFFIC.rule_name: 50,
        DetectionRuleEnum.MULTIPORT_PROBING_ACTIVITY.rule_name: 50,
        DetectionRuleEnum.REPEATED_BEACON_TRAFFIC.rule_name: 50,
        DetectionRuleEnum.MASS_DATA_EXFILTRATION.rule_name: 50,
        DetectionRuleEnum.TOR_CONNECTION_ACTIVITY.rule_name: 50,

        # Medium Indicators (Score +25)
        DetectionRuleEnum.LOTL_TOOL_ABUSE.rule_name: 25,
        DetectionRuleEnum.FILE_TIMESTAMP_TAMPERING.rule_name: 25,
        DetectionRuleEnum.FILESYSTEM_RECON_ACTIVITY.rule_name: 25,

        # Low Indicators (Score +10)
        DetectionRuleEnum.UNSIGNED_CHILD_PROCESS_SPAWN.rule_name: 10,
        DetectionRuleEnum.SUSPICIOUS_EXTERNAL_CONNECTION.rule_name: 10,

        # Default
        DetectionRuleEnum.DEFAULT.rule_name: 10
    }

    # Score thresholds for severity mapping
    SEVERITY_THRESHOLDS = {
        "Critical": 150,
        "High": 100,
        "Medium": 50,
        "Low": 0,
    }

    SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]

    # Oldest alerts are dropped beyond this; the engine can emit one alert per event
    MAX_STORED_ALERTS = 500

    def __init__(self, broker):
        super().__init__(broker)

        # Alert storage (in-memory, could be extended to database)
        self._alerts: Dict[str, AlertData] = {}

        # No longer maintain separate whitelist - use centralized ProcessWhitelist

        # Import ResponseOrchestrator (lazy to avoid circular imports)
        self._orchestrator = None

    async def _run_impl(self) -> None:
        """Main loop: process alert events from DetectionEngine"""
        LogManager.get().info(
            "AlertHandler started and listening for alert events...",
            source=self.task_name
        )

        # Initialize ResponseOrchestrator
        from backend.controller.response_orchestrator import ResponseOrchestrator
        self._orchestrator = ResponseOrchestrator()

        # Listen to DETECTION_ENGINE channel for raw alerts from DetectionEngine
        async for event in self._broker.subscribe(Channel.DETECTION_ENGINE, stop_check=self.is_stopped):
            if not self.should_continue():
                break

            if not isinstance(event, Event):
                continue

            # Only process ALERT type events
            if event.get_type() != EventType.ALERT:
                continue

            await self._process_alert_event(event)

    async def _process_alert_event(self, event: Event) -> None:
        """Process an incoming alert event"""
        try:
            payload = event.get_payload()

            # Extract alert information
            alert_data = self._extract_alert_data(event, payload)

            # Check whitelist
            if self._is_whitelisted(alert_data.process_name, alert_data.process_path):
                LogManager.get().info(
                    f"Alert for whitelisted process {alert_data.process_name} - not escalating",
                    source=self.task_name
                )
                # Store and show it, but don't escalate. It must stay visible: DetectionEngine
                # suppresses a child's alert once its parent (e.g. explorer.exe) has one.
                alert_data.description += " [WHITELISTED]"
                self._store_alert(alert_data)
                await self._publish_alert_to_frontend(alert_data)
                return

            # Revise alert severity based on scoring
            self._revise_alert_severity(alert_data)

            # Store alert
            self._store_alert(alert_data)

            LogManager.get().warning(
                f"Alert processed: {alert_data.severity} - {alert_data.process_name} "
                f"(PID: {alert_data.pid}, Score: {alert_data.score})",
                source=self.task_name
            )

            # Forward high-severity alerts to ResponseOrchestrator
            if alert_data.severity in ["High", "Critical"]:
                await self._forward_to_orchestrator(alert_data)

            # Publish alert event for frontend/logging
            await self._publish_alert_to_frontend(alert_data)

        except Exception as e:
            LogManager.get().error(
                f"Error processing alert event: {e}",
                source=self.task_name
            )

    def _store_alert(self, alert: AlertData) -> None:
        """Store an alert, dropping the oldest ones beyond MAX_STORED_ALERTS"""
        self._alerts[alert.alert_id] = alert
        while len(self._alerts) > self.MAX_STORED_ALERTS:
            self._alerts.pop(next(iter(self._alerts)))

    def _extract_alert_data(self, event: Event, payload: Dict) -> AlertData:
        """Extract alert data from event payload"""
        alert_id = payload.get("alert_id", str(uuid.uuid4()))

        # Try to extract rule information from description or payload
        rule_id = payload.get("rule_id")
        confidence = payload.get("confidence", "Medium")

        # Extract process information
        process_name = payload.get("involved_process_name", "unknown")
        process_path = payload.get("involved_process_path")
        pid = payload.get("involved_process_id", 0)
        parent_pid = payload.get("parent_process_id")

        description = payload.get("description", "")
        severity = payload.get("severity", "Medium")

        # Initial score from payload or 0
        score = payload.get("score", 0)

        related_events = payload.get("related_events", [])

        return AlertData(
            alert_id=alert_id,
            rule_id=rule_id,
            confidence=confidence,
            process_name=process_name,
            process_path=process_path,
            pid=pid,
            parent_pid=parent_pid,
            description=description,
            severity=severity,
            score=score,
            timestamp=datetime.now(),
            related_events=related_events,
            response_plan=payload.get("response_plan"),
            detection_details=payload.get("detection_details")
        )

    def _revise_alert_severity(self, alert: AlertData) -> None:
        """
        Revise alert severity based on comprehensive scoring.
        Uses rule weights, confidence levels, and related events to compute final score.
        Severity is only ever raised: DetectionEngine uses lower score thresholds, so mapping
        its scores with SEVERITY_THRESHOLDS alone would downgrade real alerts.
        """
        # Start with existing score
        total_score = alert.score

        # Add rule weight if known
        if alert.rule_id:
            rule_weight = self.RULE_WEIGHTS.get(alert.rule_id, self.RULE_WEIGHTS.get(DetectionRuleEnum.DEFAULT.rule_name, 10))
            total_score += rule_weight

        # Add confidence-based score
        confidence_scores = {
            "CRITICAL": 100,
            "HIGH": 50,
            "MEDIUM-HIGH": 35,
            "MEDIUM": 25,
            "LOW": 10,
        }

        confidence_upper = alert.confidence.upper()
        if confidence_upper in confidence_scores:
            total_score += confidence_scores[confidence_upper]

        # Analyze related events for additional scoring. Each indicator counts once per alert,
        # because DetectionEngine has already scored the individual events.
        indicator_scores = {}
        for event_data in alert.related_events:
            activity = event_data.get("activity") or ""

            # High-risk activities
            if "ShadowCopy" in activity and "Delete" in activity:
                indicator_scores["shadow_copy_deletion"] = 50
            elif "RansomNote" in activity:
                indicator_scores["ransom_note"] = 50
            elif "Encrypt" in activity or self._has_high_entropy(event_data):
                indicator_scores["encryption"] = 25
            elif "Registry" in activity and "Write" in activity:
                indicator_scores["registry_write"] = 10
        total_score += sum(indicator_scores.values())

        # Update score
        old_severity = alert.severity
        alert.score = total_score

        # Map score to severity
        new_severity = self._score_to_severity(total_score)

        if self._severity_rank(new_severity) > self._severity_rank(old_severity):
            alert.severity = new_severity
            alert.description += f" [Severity revised: {old_severity} -> {new_severity} by AlertHandler]"

            LogManager.get().info(
                f"Alert severity revised: {old_severity} -> {new_severity} "
                f"(Score: {total_score}) for {alert.process_name}",
                source=self.task_name
            )

    @staticmethod
    def _has_high_entropy(event_data: Dict) -> bool:
        """Check for a measured high entropy (monitors report -1 when it was not measured)"""
        details = event_data.get("details")
        entropy = details.get("entropy") if isinstance(details, dict) else None
        return isinstance(entropy, (int, float)) and entropy > THRESHOLDS.high_entropy_threshold

    def _severity_rank(self, severity: str) -> int:
        """Position of a severity in SEVERITY_ORDER, or -1 if unknown"""
        return self.SEVERITY_ORDER.index(severity) if severity in self.SEVERITY_ORDER else -1

    def _score_to_severity(self, score: int) -> str:
        """Map numeric score to severity level"""
        if score >= self.SEVERITY_THRESHOLDS["Critical"]:
            return "Critical"
        elif score >= self.SEVERITY_THRESHOLDS["High"]:
            return "High"
        elif score >= self.SEVERITY_THRESHOLDS["Medium"]:
            return "Medium"
        else:
            return "Low"

    def _is_whitelisted(self, process_name: str, process_path: Optional[str]) -> bool:
        """Check if process is whitelisted using centralized whitelist manager."""
        return ProcessWhitelist.is_whitelisted(process_name, process_path)

    async def _forward_to_orchestrator(self, alert: AlertData) -> None:
        """Forward high-severity alert to ResponseOrchestrator for action planning"""
        if not self._orchestrator:
            LogManager.get().warning(
                "ResponseOrchestrator not initialized",
                source=self.task_name
            )
            return

        try:
            # Get response plan
            response_plan = self._orchestrator.get_response_plan(alert)

            # Without a rule-specific plan, keep the one DetectionEngine suggested
            if alert.response_plan and response_plan.get("primary_action") == "ALERT_ONLY":
                return

            alert.response_plan = response_plan.get("primary_action")

            # Update description with response plan
            alert.description += f" [Response Plan: {response_plan.get('primary_action')}]"

            LogManager.get().warning(
                f"Response plan for {alert.process_name} (PID: {alert.pid}): "
                f"Primary={response_plan.get('primary_action')}, "
                f"Secondary={response_plan.get('secondary_action')}",
                source=self.task_name
            )

            # Note: Actual execution is left for Executor component (TODO)
            # self._orchestrator.execute_plan(alert, response_plan)

        except Exception as e:
            LogManager.get().error(
                f"Error forwarding to orchestrator: {e}",
                source=self.task_name
            )

    async def _publish_alert_to_frontend(self, alert: AlertData) -> None:
        """Publish alert event for frontend display"""
        try:
            # Create alert payload
            alert_payload = {
                "alert_id": alert.alert_id,
                "severity": alert.severity,
                "description": alert.description,
                "involved_process_name": alert.process_name,
                "involved_process_id": alert.pid,
                "involved_process_path": alert.process_path,
                "score": alert.score,
                "confidence": alert.confidence,
                "rule_id": alert.rule_id,
                "timestamp": alert.timestamp.isoformat(),
                "related_events": alert.related_events,
                "response_plan": alert.response_plan,
            }

            # Use create_alert_event helper function
            from backend.core.event import create_alert_event
            alert_event = create_alert_event(
                alert_id=alert.alert_id,
                severity=alert.severity,
                description=alert.description,
                involved_process_name=alert.process_name,
                involved_process_id=alert.pid,
                involved_process_path=alert.process_path,
                related_events=alert.related_events,
                score=alert.score,
                response_plan=alert.response_plan,
                detection_details=alert.detection_details
            )

            # Publish to ALERT channel for frontend consumption
            await self._broker.publish(Channel.ALERT, alert_event)

            LogManager.get().info(
                f"Alert published to ALERT channel: {alert.alert_id} - {alert.severity} - {alert.process_name}",
                source=self.task_name
            )

        except Exception as e:
            LogManager.get().error(
                f"Error publishing alert to frontend: {e}",
                source=self.task_name
            )
            import traceback
            LogManager.get().error(f"Traceback: {traceback.format_exc()}", source=self.task_name)

    def get_alerts(self, limit: int = 100, severity_filter: Optional[str] = None) -> List[AlertData]:
        """Get stored alerts with optional filtering"""
        alerts = list(self._alerts.values())

        # Filter by severity if specified
        if severity_filter:
            alerts = [a for a in alerts if a.severity == severity_filter]

        # Sort by timestamp (newest first)
        alerts.sort(key=lambda a: a.timestamp, reverse=True)

        return alerts[:limit]

    def clear_alerts(self) -> int:
        """Clear all stored alerts"""
        count = len(self._alerts)
        self._alerts.clear()
        LogManager.get().info(f"Cleared {count} alerts", source=self.task_name)
        return count
