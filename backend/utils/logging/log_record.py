from datetime import datetime
from dataclasses import dataclass
from typing import Optional

from .log_level import LogLevel

@dataclass(frozen=True)
class LogRecord:
    timestamp: datetime
    level: LogLevel
    source: str
    message: str
    file: Optional[str] = None
    line: Optional[int] = None
    thread_id: Optional[int] = None

    def format(self) -> str:
        ts = self.timestamp.strftime("%Y-%m-%d %H:%M:%S") + f".{int(self.timestamp.microsecond / 1000):03d}"
        loc = f"{self.file}:{self.line}" if self.file and self.line else ""
        return f"{ts:<19}\t[{self.level:<9}]\t[{self.source:<14}]\t{loc:<20}\t{self.message}"