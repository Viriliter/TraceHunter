from enum import Enum
from typing import Protocol
from dataclasses import dataclass

import sys
import os
import threading

from .log_record import LogRecord
from .log_level import LogLevel


@dataclass(frozen=True)
class TerminalColors:
    RESET: str = "\033[0m"
    DIM: str = "\033[2m"
    RED: str = ")\033[31m"
    GREEN: str = "\033[32m"
    YELLOW: str = "\033[33m"
    BLUE: str = "\033[34m"
    MAGENTA: str = "\033[35m"
    CYAN: str = "\033[36m"
    BOLD: str = "\033[1m"
    UNDERLINE: str = "\033[4m"

class LevelColors(Enum):
    TRACE     : str = TerminalColors.DIM
    DEBUG     : str = TerminalColors.CYAN
    INFO      : str = TerminalColors.BLUE
    WARNING   : str = TerminalColors.YELLOW
    ERROR     : str = TerminalColors.RED
    CRITICAL  : str = TerminalColors.MAGENTA
    EXCEPTION : str = TerminalColors.BOLD + TerminalColors.RED

class LogHandler(Protocol):
    def emit(self, record: LogRecord) -> None:  # pragma: no cover - interface
        ...

class ConsoleHandler:
    def __init__(self, stream=None) -> None:
        self._stream = stream or sys.stdout
        self._lock = threading.RLock()

    @staticmethod
    def _colorize(text: str, level: LogLevel) -> str:
        level_color = LevelColors.__getitem__(level.name)
        if not level_color:
            return text

        return f"{level_color.value}{text}{TerminalColors.RESET}"

    def emit(self, record: LogRecord) -> None:
        out = record.format()
        out = self._colorize(out, record.level)
        with self._lock:
            self._stream.write(out + "\n")
            self._stream.flush()


class FileHandler:
    def __init__(self, path: str, mode: str = "a", encoding: str = "utf-8") -> None:
        self._path = path
        self._mode = mode
        self._encoding = encoding
        self._lock = threading.RLock()
        # Ensure directory exists
        parent = os.path.dirname(os.path.abspath(self._path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)

    def emit(self, record: LogRecord) -> None:
        with self._lock:
            with open(self._path, self._mode, encoding=self._encoding) as f:
                f.write(record.format() + "\n")
