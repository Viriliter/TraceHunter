from collections import deque
from threading import Lock

from backend.utils.logging import LogManager


class SharedState:
    def __init__(self):
        self.alerts_store = deque(maxlen=50)  # keep last 50 alerts
        self.monitor_stats = {}
        self.performance_data = {}
        self.lock = Lock()  # thread-safe access
        # Dismissed items memory (runtime only)
        self._dismissed_pids: set[int] = set()
        self._dismissed_paths: set[str] = set()

    # Alerts
    def add_alert(self, alert):
        with self.lock:
            self.alerts_store.append(alert)

    def get_alerts(self):
        with self.lock:
            return list(self.alerts_store)

    # Monitors
    def update_monitor(self, monitor_name, status):
        with self.lock:
            self.monitor_stats[monitor_name] = status

    def get_monitors(self):
        with self.lock:
            return dict(self.monitor_stats)

    # Performance
    def update_performance(self, data):
        with self.lock:
            self.performance_data = data

    def get_performance(self):
        with self.lock:
            return dict(self.performance_data)

    # Dismissed processes/paths
    def dismiss_process(self, pid: int | None = None, process_path: str | None = None):
        """
        Remember a dismissed alert by PID and/or executable path. Either can be provided.
        Future events for the same PID or any process running from the same path
        will be ignored by the detection engine.
        """
        with self.lock:
            if pid is not None:
                try:
                    LogManager.get().trace(f"Dismissing process with PID: {pid}")
                    self._dismissed_pids.add(int(pid))
                except Exception:
                    # Ignore invalid pid values
                    pass
            if process_path:
                # Normalize path to lowercase for case-insensitive comparison on Windows
                LogManager.get().trace(f"Dismissing process path: {process_path}")
                self._dismissed_paths.add(str(process_path).lower())

    def is_dismissed(self, pid: int | None = None, process_path: str | None = None) -> bool:
        """Check if a PID or path has been dismissed."""
        with self.lock:
            if pid is not None:
                try:
                    if int(pid) in self._dismissed_pids:
                        return True
                except Exception:
                    pass
            if process_path:
                if str(process_path).lower() in self._dismissed_paths:
                    return True
            return False

    def get_dismissed(self) -> dict:
        """Return a snapshot of dismissed PIDs and paths."""
        with self.lock:
            return {
                "pids": list(self._dismissed_pids),
                "paths": list(self._dismissed_paths),
            }

    def clear_dismissed(self):
        """Clear all dismissed entries (useful for tests)."""
        with self.lock:
            self._dismissed_pids.clear()
            self._dismissed_paths.clear()


# single instance shared across app
SHARED_STATE = SharedState()
