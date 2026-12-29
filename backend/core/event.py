from enum import Enum
from typing import Optional, Any, Dict, List
import json
from uuid import uuid4
from datetime import datetime, timezone


class EventType(Enum):
    """Event type categories as per system architecture."""
    MONITOR = "MONITOR"
    ALERT = "ALERT"
    SYSTEM = "SYSTEM"
    USER = "USER"

    def __str__(self):
        return self.value


class Metadata:
    """Event metadata containing common contextual fields."""

    def __init__(
        self,
        event_type: EventType,
        provider: str,
        event_id: Optional[str] = None,
        schema_version: str = "v1",
        timestamp: Optional[str] = None
    ):
        self.event_id = event_id or str(uuid4())                                # Generate UUID if not provided
        self.event_type = event_type                                            # EventType enum
        self.provider = provider                                                # Component name generating the event
        self.schema_version = schema_version                                    # Schema version, default "v1"
        self.timestamp = timestamp or datetime.now(timezone.utc).isoformat()    # ISO 8601 UTC timestamp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "provider": self.provider,
            "schema_version": self.schema_version,
            "timestamp": self.timestamp
        }

class Payload(dict):
    """Event payload containing domain-specific data."""

    def __init__(self, payload: Any = None):
        super().__init__()

        if payload is None:
            return

        if isinstance(payload, dict):
            self.update(payload)
        elif isinstance(payload, str):
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    self.update(parsed)
                else:
                    self["data"] = payload
            except json.JSONDecodeError:
                self["data"] = payload
        else:
            self["data"] = str(payload)


class Event:
    """Generic event following metadata/payload contract as per system architecture."""

    def __init__(self, metadata: Metadata, payload: Optional[Payload] = None):
        self.metadata = metadata
        self.payload = payload or Payload()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(),
            "payload": dict(self.payload)
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def get_type(self) -> EventType:
        """Get event type from metadata."""
        return self.metadata.event_type

    def get_provider(self) -> str:
        """Get event provider from metadata."""
        return self.metadata.provider

    def get_id(self) -> str:
        """Get event id from metadata."""
        return self.metadata.event_id

    def get_payload(self) -> Payload:
        """Get event payload."""
        return self.payload

    def __str__(self):
        return f"[{self.metadata.provider}] {self.metadata.event_type.value} @ {self.metadata.timestamp}"


# Helper functions for creating monitor events

def create_monitor_event(
    provider: str,
    process_id: int,
    process_name: str,
    activity: str,
    details: Dict[str, Any],
    process_path: Optional[str] = None,
    thread_id: Optional[int] = None,
    subject_domain_name: Optional[str] = None,
    process_creation_time: Optional[str] = None
) -> Event:
    """Create a monitor event following the specification.

    Args:
        provider: Monitor component name (e.g., "FilesystemMonitor")
        process_id: Process identifier
        process_name: Name of the process
        activity: Activity name (e.g., "FileCreation")
        details: Activity-specific details
        process_path: Optional full path to the process executable
        thread_id: Optional thread identifier
        subject_domain_name: Optional domain name
        process_creation_time: Optional process creation time
    """
    metadata = Metadata(
        event_type=EventType.MONITOR,
        provider=provider
    )

    payload_data = {
        "process_id": process_id,
        "process_name": process_name,
        "activity": activity,
        "details": details
    }

    if process_path:
        payload_data["process_path"] = process_path
    if thread_id is not None:
        payload_data["thread_id"] = thread_id
    if subject_domain_name:
        payload_data["subject_domain_name"] = subject_domain_name
    if process_creation_time:
        payload_data["process_creation_time"] = process_creation_time

    return Event(metadata, Payload(payload_data))


def create_alert_event(
    alert_id: str,
    severity: str,
    description: str,
    involved_process_name: str,
    involved_process_id: int,
    involved_process_path: Optional[str] = None,
    related_events: Optional[List[Dict[str, Any]]] = None,
    score: Optional[int] = None,
    response_plan: Optional[str] = None,
    detection_details: Optional[Dict[str, Any]] = None
) -> Event:
    """Create an alert event following the specification.

    Args:
        alert_id: Unique alert identifier
        severity: Alert severity (e.g., "High", "Medium", "Low")
        description: Description of the alert
        involved_process_name: Name of the involved process
        involved_process_id: Process identifier
        involved_process_path: Optional full path to the involved process
        related_events: Optional list of related events
        score: Optional alert score
        response_plan: Optional response plan action
        detection_details: Optional reasons for the alert, such as the matched rules
    """
    metadata = Metadata(
        event_type=EventType.ALERT,
        provider="AlertHandler"
    )

    payload_data = {
        "alert_id": alert_id,
        "severity": severity,
        "description": description,
        "involved_process_name": involved_process_name,
        "involved_process_id": involved_process_id,
        "related_events": related_events or []
    }

    if involved_process_path:
        payload_data["involved_process_path"] = involved_process_path

    if score is not None:
        payload_data["score"] = score

    if response_plan:
        payload_data["response_plan"] = response_plan

    if detection_details:
        payload_data["detection_details"] = detection_details

    return Event(metadata, Payload(payload_data))


def create_system_event(
    provider: str,
    event_type_detail: str,
    details: Dict[str, Any]
) -> Event:
    """Create a system event for internal state changes.

    Args:
        provider: System component name (e.g., "DetectionEngine")
        event_type_detail: Specific system event type
        details: Event-specific details
    """
    metadata = Metadata(
        event_type=EventType.SYSTEM,
        provider=provider
    )

    payload_data = {
        "event_detail": event_type_detail,
        "details": details
    }

    return Event(metadata, Payload(payload_data))


def create_user_event(
    provider: str,
    action: str,
    details: Dict[str, Any]
) -> Event:
    """Create a user event for user-initiated actions.

    Args:
        provider: Component receiving the user action
        action: User action type
        details: Action-specific details
    """
    metadata = Metadata(
        event_type=EventType.USER,
        provider=provider
    )

    payload_data = {
        "action": action,
        "details": details
    }

    return Event(metadata, Payload(payload_data))
