from enum import Enum

class Channel(Enum):
    SYSTEM = "System"
    MONITOR = "Monitor"
    EXECUTOR = "Executor"
    ANALYSIS = "Analysis"
    USER = "User"
    ALERT_RAW = "AlertRaw"  # DetectionEngine -> AlertHandler (raw alerts)
    ALERT = "Alert"  # AlertHandler -> Frontend (processed alerts)

    def __str__(self):
        return self.value