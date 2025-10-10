from enum import Enum
from typing import Optional, Any
import json
from backend.core.messages import MessageType

class Payload(dict):
    def __init__(self, payload: Any):
        super().__init__()

        if isinstance(payload, dict):
            self.update(payload)

        elif isinstance(payload, str):
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    self.update(parsed)
                else:
                    self["data"] = payload
            except json.decoder.JSONDecodeError:
                self["data"] = payload

class EventType(Enum):
    UNKNOWN = "Unknown"
    SYSTEM = "System"
    ALERT = "Alert"
    INFO = "Info"
    WARNING = "Warning"
    ERROR = "Error"
    DEBUG = "Debug"
    METRIC = "Metric"
    SYSTEM_ACTION = "SystemAction"
    USER_ACTION = "UserAction"

class Event:
    def __init__(self, event_type: EventType, message_type: MessageType, payload: Payload = None):
        self.__event_type = event_type
        self.__message_type = message_type
        self.__payload = payload

    def to_dict(self):
        return {
            "type": self.__event_type.value,
            "message": self.__message_type.value,
            "details": json.dumps(self.__payload)
        }

    def get_type(self) -> EventType:
        return self.__event_type

    def get_message(self) -> MessageType:
        return self.__message_type

    def get_details(self) -> Optional[str]:
        return json.dumps(self.__payload)

    def __str__(self):
        return f"[{self.__event_type.value}] {self.__message_type} - {json.dumps(self.__payload)}"