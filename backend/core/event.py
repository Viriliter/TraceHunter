from enum import Enum
from typing import Optional

from backend.core.messages import MessageType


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
    def __init__(self, event_type: EventType, message: MessageType, details: str = None):
        self.__event_type = event_type
        self.__message = message
        self.__details = details

    def to_dict(self):
        return {
            "type": self.__event_type.value,
            "message": self.__message.value,
            "details": self.__details,
        }

    def get_type(self) -> EventType:
        return self.__event_type

    def get_message(self) -> MessageType:
        return self.__message

    def get_details(self) -> Optional[str]:
        return self.__details

    def __str__(self):
        return f"[{self.__event_type.value}] {self.__message} - Details: {self.__details}"