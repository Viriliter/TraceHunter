from typing import Protocol

import sys
import os
import threading

from .log_record import LogRecord
from .log_level import LogLevel

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
except Exception:
    class _Dummy:
        RESET_ALL = ""
    class _Fore(_Dummy):
        RED = YELLOW = CYAN = LIGHTRED_EX = ""
    class _Style(_Dummy):
        BRIGHT = DIM = ""
    Fore, Style = _Fore(), _Style()


class LogHandler(Protocol):
    def emit(self, record: LogRecord) -> None:  # pragma: no cover - interface
        ...


class ConsoleHandler:
    def __init__(self, stream=None) -> None:
        self._stream = stream or sys.stdout
        self._lock = threading.RLock()

    def _colorize(self, text: str, level: LogLevel) -> str:
        if level == LogLevel.DEBUG:
            return f"{Style.DIM}{Fore.CYAN}{text}{Style.RESET_ALL}"
        if level == LogLevel.INFO:
            return text
        if level == LogLevel.WARNING:
            return f"{Fore.YELLOW}{text}{Style.RESET_ALL}"
        if level == LogLevel.ERROR:
            return f"{Fore.RED}{text}{Style.RESET_ALL}"
        if level == LogLevel.CRITICAL:
            return f"{Style.BRIGHT}{Fore.LIGHTRED_EX}{text}{Style.RESET_ALL}"
        return text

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
