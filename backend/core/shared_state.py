from collections import deque
from threading import Lock

class SharedState:
    def __init__(self):
        self.alerts_store = deque(maxlen=50)  # keep last 50 alerts
        self.monitor_stats = {}
        self.performance_data = {}
        self.lock = Lock()  # thread-safe access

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


# single instance shared across app
SHARED_STATE = SharedState()
