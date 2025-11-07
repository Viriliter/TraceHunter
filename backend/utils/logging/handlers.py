from datetime import datetime
from enum import Enum
from typing import Protocol, Optional
from dataclasses import dataclass

import sys
import os
import threading
import time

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
        """
        Constructor of the class
        Args:
            path: File path with optional timestamp patterns (%Y, %m, %d, %H, %M, %S, etc.)
                  Supports both absolute and relative paths.
            mode: File open mode (default: "a" for append)
            encoding: File encoding (default: "utf-8")
        """

        self._path_template = path
        self._mode = mode
        self._encoding = encoding
        self._lock = threading.RLock()

        # Resolve timestamp patterns
        timestamp = datetime.now()
        resolved_path = timestamp.strftime(self._path_template)

        # Handle relative paths - convert to absolute
        if not os.path.isabs(resolved_path):
            resolved_path = os.path.abspath(resolved_path)

        self._resolved_path = resolved_path

        # Ensure all parent directories exist
        parent = os.path.dirname(self._resolved_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def emit(self, record: LogRecord) -> None:
        with self._lock:
            with open(self._resolved_path, self._mode, encoding=self._encoding) as f:
                f.write(record.format() + "\n")


class RotatingFileHandler:
    """
    File handler with automatic log rotation based on file size and/or time duration.
    Creates new log files when any of the configured conditions are met:
    - File size exceeds max_size_mb
    - Time since file creation exceeds max_log_time_hours
    """

    def __init__(
        self,
        path: str,
        max_size_mb: Optional[float] = None,
        max_log_time_hours: Optional[float] = None,
        backup_count: int = 5,
        mode: str = "a",
        encoding: str = "utf-8"
    ) -> None:
        """
        Initialize rotating file handler.

        Args:
            path: Base file path for logs (e.g., "logs/application.log")
            max_size_mb: Maximum file size in megabytes before rotation (None = no size limit)
            max_log_time_hours: Maximum time in hours before rotation (None = no time limit)
            backup_count: Number of backup files to keep (older files are deleted)
            mode: File open mode (default: "a" for append)
            encoding: File encoding (default: "utf-8")
        """
        if max_size_mb is None and max_log_time_hours is None:
            raise ValueError("At least one of max_size_mb or max_log_time_hours must be specified")

        self._base_path = path
        self._max_size_bytes = int(max_size_mb * 1024 * 1024) if max_size_mb else None
        self._max_log_time_seconds = max_log_time_hours * 3600 if max_log_time_hours else None
        self._backup_count = backup_count
        self._mode = mode
        self._encoding = encoding
        self._lock = threading.RLock()

        # Handle relative paths - convert to absolute
        if not os.path.isabs(self._base_path):
            self._base_path = os.path.abspath(self._base_path)

        # Ensure parent directory exists
        parent = os.path.dirname(self._base_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

        # Track current log file creation time
        self._current_file_created_at: Optional[float] = None

        # Initialize the log file
        self._initialize_log_file()

    def _initialize_log_file(self) -> None:
        """Initialize or re-initialize the current log file."""
        with self._lock:
            file_existed = os.path.exists(self._base_path)

            if not file_existed:
                # Create new file
                with open(self._base_path, 'w', encoding=self._encoding) as f:
                    f.write(f"# Log started at {datetime.now().isoformat()}\n")

            # Record creation time only if file was just created
            # If file already existed, use its modification time
            if not file_existed:
                self._current_file_created_at = time.time()
            elif self._current_file_created_at is None:
                # First initialization of an existing file - use file's creation/modification time
                try:
                    self._current_file_created_at = os.path.getmtime(self._base_path)
                except OSError:
                    self._current_file_created_at = time.time()

    def _should_rotate(self) -> bool:
        """Check if log rotation is needed based on configured conditions."""
        if not os.path.exists(self._base_path):
            return False

        # Check file size condition
        if self._max_size_bytes is not None:
            try:
                file_size = os.path.getsize(self._base_path)
                if file_size >= self._max_size_bytes:
                    return True
            except OSError:
                pass

        # Check time condition
        if self._max_log_time_seconds is not None and self._current_file_created_at is not None:
            elapsed_time = time.time() - self._current_file_created_at
            if elapsed_time >= self._max_log_time_seconds:
                return True

        return False

    def _rotate_logs(self) -> None:
        """Perform log rotation by renaming existing files."""
        with self._lock:
            if not os.path.exists(self._base_path):
                return

            # Delete the oldest backup if we're at the limit
            oldest_backup = f"{self._base_path}.{self._backup_count}"
            if os.path.exists(oldest_backup):
                try:
                    os.remove(oldest_backup)
                except OSError:
                    pass

            # Rotate existing backups
            for i in range(self._backup_count - 1, 0, -1):
                src = f"{self._base_path}.{i}"
                dst = f"{self._base_path}.{i + 1}"
                if os.path.exists(src):
                    try:
                        if os.path.exists(dst):
                            os.remove(dst)
                        os.rename(src, dst)
                    except OSError:
                        pass

            # Rotate current log file to .1
            backup_path = f"{self._base_path}.1"
            try:
                if os.path.exists(backup_path):
                    os.remove(backup_path)
                os.rename(self._base_path, backup_path)
            except OSError:
                pass

            # Initialize new log file
            self._initialize_log_file()

    def emit(self, record: LogRecord) -> None:
        """Write log record to file, rotating if necessary."""
        with self._lock:
            # Check if rotation is needed
            if self._should_rotate():
                self._rotate_logs()

            # Write the log record
            try:
                with open(self._base_path, self._mode, encoding=self._encoding) as f:
                    f.write(record.format() + "\n")
            except Exception:
                # Silently fail to avoid crashing the application
                pass
