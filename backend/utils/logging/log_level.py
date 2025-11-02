from enum import Enum

class LogLevel(Enum):
    TRACE = 0
    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50
    EXCEPTION = 60

    def __str__(self) -> str:
        return self.name

    @staticmethod
    def from_str(label: str) -> 'LogLevel':
        label = (label or "").strip().upper()
        for lvl in LogLevel:
            if lvl.name == label:
                return lvl
        return LogLevel.INFO

