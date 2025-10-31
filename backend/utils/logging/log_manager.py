from __future__ import annotations

import sys
import os
import threading
import inspect
from datetime import datetime
from typing import List, Optional

from .log_level import LogLevel
from .log_record import LogRecord
from .handlers import LogHandler, ConsoleHandler, FileHandler

class LogManager:
    __instance: Optional['LogManager'] = None
    __lock = threading.RLock()

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(LogManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self, level_filter: int = 0) -> None:
        if getattr(self, "_initialized", False):
            return  # Prevent re-initialization

        self._level_filter: int = level_filter
        self._handlers: List[LogHandler] = [ConsoleHandler()]  # Default to console handler

        self._initialized = True  # Mark as initialized

    @classmethod
    def get(cls) -> 'LogManager':
        """
        Get the singleton instance of LogManager.
        Returns:
            The singleton LogManager instance
        """
        return cls()

    def set_level(self, level: int) -> None:
        print("xxxxxxxxxxxxxxxxxxxxxxxxxx", level)
        self._level_filter = level

    def add_handler(self, handler: LogHandler) -> None:
        with self.__lock:
            self._handlers.append(handler)

    def clear_handlers(self) -> None:
        with self.__lock:
            self._handlers.clear()

    def _log(
        self,
        level: LogLevel,
        message: str,
        *,
        source: Optional[str] = None,
        file: Optional[str] = None,
        line: Optional[int] = None,
    ) -> None:
        # Filter out messages below the current level (exclusive)
        if level.value < self._level_filter:
            return

        # Auto-detect source/file/line if not provided
        if source is None or file is None or line is None:
            frame = inspect.currentframe()
            if frame is not None:
                # Go back two frames: log() caller
                caller = frame.f_back.f_back if frame.f_back and frame.f_back.f_back else frame
                if source is None:
                    src_mod = inspect.getmodule(caller)
                    source = src_mod.__name__ if src_mod else "unknown"
                if file is None:
                    file = os.path.basename(caller.f_code.co_filename)
                if line is None:
                    line = caller.f_lineno

        thread_id = threading.get_ident()

        record = LogRecord(
            timestamp=datetime.now(),
            level=level,
            source=source or "unknown",
            message=str(message),
            file=file,
            line=line,
            thread_id=thread_id
        )

        with self.__lock:
            for h in list(self._handlers):
                try:
                    h.emit(record)
                except Exception as e:
                    # Never crash app due to logging
                    sys.stderr.write(f"Logging handler error: {e}\n")

    def debug(self, msg: str, **kw) -> None:
        self._log(LogLevel.DEBUG, msg, **kw)

    def info(self, msg: str, **kw) -> None:
        self._log(LogLevel.INFO, msg, **kw)

    def warning(self, msg: str, **kw) -> None:
        self._log(LogLevel.WARNING, msg, **kw)

    def error(self, msg: str, **kw) -> None:
        self._log(LogLevel.ERROR, msg, **kw)

    def critical(self, msg: str, **kw) -> None:
        self._log(LogLevel.CRITICAL, msg, **kw)

    def exception(self, msg: str, **kw) -> None:
        self._log(LogLevel.EXCEPTION, msg, **kw)

    def trace(self, msg: str, **kw) -> None:
        self._log(LogLevel.TRACE, msg, **kw)