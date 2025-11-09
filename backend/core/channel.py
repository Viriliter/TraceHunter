from enum import Enum

class Channel(Enum):
    SYSTEM = "System"
    MONITOR = "Monitor"  # Monitoring components -> MonitorHandler
    MONITOR_HANDLER = "MonitorHandler"  # MonitorHandler -> DetectionEngine
    DETECTION_ENGINE = "DetectionEngine"  # DetectionEngine -> AlertHandler (raw alerts)
    ALERT = "Alert"  # AlertHandler -> Router
    EXECUTOR = "Executor"  # Executor -> Router
    ANALYSIS = "Analysis"
    USER = "User"

    def __str__(self):
        return self.value