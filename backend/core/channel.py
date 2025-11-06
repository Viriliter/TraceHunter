from enum import Enum

class Channel(Enum):
    SYSTEM = "System"
    MONITOR = "Monitor"
    EXECUTOR = "Executor"
    ANALYSIS = "Analysis"
    USER = "User"
    ALERT = "Alert"

    def __str__(self):
        return self.value