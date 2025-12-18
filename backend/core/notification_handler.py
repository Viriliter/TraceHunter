import asyncio
import threading
from datetime import datetime

from flask_socketio import SocketIO

from backend import SystemIndexer
from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.redis_state_manager import RedisStateManager
from backend.core.message_broker import MessageBroker
from backend.core.session_manager import SessionManager
from backend.utils.logging import LogManager


class NotificationHandler:
    def __init__(self, broker: MessageBroker, socketio: SocketIO):
        self.broker = broker
        self.socketio = socketio
        self.notification_history = {}

        # Per-PID alert aggregation: within this short window, only the highest-scored alert is emitted
        self._AGGREGATION_WINDOW_SEC = 5.0
        # pid -> {"best": alert_obj, "score": int, "timer": asyncio.Task}
        self._alert_buffers = {}

        # Start background listeners
        threading.Thread(target=self._start_async_listeners, daemon=True).start()

    @staticmethod
    def build_notification(ntype, title, message, severity="Info", data=None):
        return {
            "id": f"notif-{ntype}-{int(datetime.now().timestamp() * 1000)}",
            "type": ntype,
            "severity": severity,
            "title": title,
            "message": message,
            "timestamp": datetime.now().isoformat(),
            "data": data or {}
        }

    # -------------------------
    # WebSocket Lifecycle Events
    # -------------------------
    def ws_connect(self):
        """Call on 'connect' event"""
        LogManager.get().info("WebSocket client connected", source="NotificationHandler")
        self.socketio.emit("connection_response", {"status": "connected"})
        # Send initial state
        self.socketio.emit("initial_alerts", RedisStateManager.get().get_list("alerts:store"))
        self.socketio.emit("initial_monitors", list(RedisStateManager.get().get_hash("monitors:stats").values()))
        self.socketio.emit("performance_update", RedisStateManager.get().get_value("performance:data") or {
            "cpu": {"usage": 0, "cores": 0},
            "memory": {"used": 0, "total": 0, "percentage": 0},
            "disk": {"read": 0, "write": 0, "usage": 0},
            "network": {"sent": 0, "received": 0, "bandwidth": 0},
            "timestamp": datetime.now().isoformat()
        })

    # -------------------------
    # Alert Listener
    # -------------------------
    async def _listen_alerts(self):
        counter = 0
        async for event in self.broker.subscribe(Channel.ALERT):
            if event.get_type() != EventType.ALERT:
                continue

            counter += 1
            payload = event.get_payload()
            metadata = event.metadata
            alert_obj = {
                "id": f"{int(datetime.now().timestamp()*1000)}-{counter}",
                "alert_id": payload.get("alert_id", f"alert-{counter}"),
                "severity": payload.get("severity", "Medium"),
                "message": payload.get("description", str(event)),
                "timestamp": metadata.timestamp,
                "details": payload
            }

            # Aggregation key: involved process id
            payload_score = payload.get("score")
            try:
                score_val = int(payload_score) if payload_score is not None else 0
            except Exception:
                score_val = 0

            pid = payload.get("involved_process_id") or payload.get("process_id")

            # If the user has dismissed this PID or executable path, drop the alert silently
            try:
                dismissed_pids = RedisStateManager.get().get_set("dismissed:pids")
                dismissed_paths = RedisStateManager.get().get_set("dismissed:paths")
                path_normalized = str(payload.get("involved_process_path", "")).lower()

                if pid and pid in dismissed_pids:
                    LogManager.get().trace(
                        f"Dropping alert for dismissed PID={pid}",
                        source="NotificationHandler"
                    )
                    continue
                if path_normalized and path_normalized in dismissed_paths:
                    LogManager.get().trace(
                        f"Dropping alert for dismissed path={path_normalized}",
                        source="NotificationHandler"
                    )
                    continue
            except Exception:
                pass

            # If PID is not present, fallback to immediately emit to avoid dropping alerts
            if pid is None:
                RedisStateManager.get().push_to_list("alerts:store", alert_obj, max_size=50, channel="alerts")
                self.socketio.emit("new_alert", alert_obj)
                continue

            # Initialize buffer entry if not present
            buf = self._alert_buffers.get(pid)

            if buf is None:
                # Create a buffer and arm a one-shot timer; window starts at first alert
                self._alert_buffers[pid] = {"highest": alert_obj, "score": score_val, "timer": None}

                async def flush_after_window(pid_key: int):
                    try:
                        await asyncio.sleep(self._AGGREGATION_WINDOW_SEC)
                        entry = self._alert_buffers.get(pid_key)
                        if not entry:
                            return
                        highest_alert = entry.get("highest")
                        # Emit the selected the highest-scored alert and store it
                        RedisStateManager.get().push_to_list("alerts:store", highest_alert, max_size=50, channel="alerts")
                        self.socketio.emit("new_alert", highest_alert)
                    finally:
                        # Clear buffer for this pid after emission
                        self._alert_buffers.pop(pid_key, None)

                timer_task = asyncio.create_task(flush_after_window(pid))
                self._alert_buffers[pid]["timer"] = timer_task
            else:
                # Update the highest-scored alert if this one has a higher score; window end is unchanged
                if score_val > (buf.get("score") or 0):
                    buf["highest"] = alert_obj
                    buf["score"] = score_val
                # Do not reschedule timer to keep a fixed window from the first alert

    # -------------------------
    # System Listener
    # -------------------------
    async def _listen_system_events(self):
        LogManager.get().trace("Starting system event listener", source="NotificationHandler")
        async for event in self.broker.subscribe(Channel.SYSTEM):
            LogManager.get().trace("Received system event", source="NotificationHandler")
            payload = event.get_payload()

            event_detail = payload.get("event_type_detail") or payload.get("event_detail", "")
            details = payload.get("details", {})

            # ---- SystemIndexer Notification ----
            if payload.get("type") == SystemIndexer.PROVIDER_NAME:
                self.socketio.emit("notification", NotificationHandler.build_notification(
                    SystemIndexer.PROVIDER_NAME,
                    payload.get("title", "System Indexer"),
                    payload.get("message", "System indexer notification"),
                    severity=payload.get("severity", "Info"),
                    data=payload.get("data")
                ))
                continue

            # Performance update
            if payload.get("event_detail") == "PerformanceMetrics":
                RedisStateManager.get().set_value("performance:data", details, channel="performance")
                self.socketio.emit("performance_update", details)
                continue

            # Monitor status
            elif payload.get("event_detail") == "MonitorStatus":
                monitor_name = details.get("monitor", "Unknown")
                status = details.get("status", "error")
                status_data = {
                    "name": monitor_name,
                    "status": status,
                    "events_processed": details.get("events_processed", 0),
                    "last_update": details.get("last_update", datetime.now().isoformat())
                }
                RedisStateManager.get().set_hash_field("monitors:stats", monitor_name, status_data, channel="monitors")
                SessionManager.get().update_monitor_status(monitor_name, status_data)
                self.socketio.emit("monitor_update", status_data)

                if status in ("stopped", "error", "stale"):
                    sev = "Medium" if status == "stale" else "High"
                    self.socketio.emit("notification", NotificationHandler.build_notification(
                        "monitor_status",
                        "Monitor Status Change",
                        f"Monitor '{monitor_name}' changed status to: {status}",
                        severity=sev,
                        data=status_data
                    ))
                continue

            # ---- Generic System Event ----
            self.socketio.emit("notification", NotificationHandler.build_notification(
                "system_activity",
                "System Activity",
                f"{event_detail}: {details.get('message', 'System event occurred')}",
                severity="Low",
                data=details
            ))

    # -------------------------
    # Async Runner
    # -------------------------
    def _start_async_listeners(self):
        LogManager.get().trace("Starting async listeners for NotificationHandler", source="NotificationHandler")
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(
            asyncio.gather(
                self._listen_alerts(),
                self._listen_system_events()
            )
        )
