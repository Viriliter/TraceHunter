import asyncio
import threading
from datetime import datetime

from flask_socketio import SocketIO

from backend import SystemIndexer
from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker
from backend.core.session_manager import SessionManager
from backend.core.shared_state import SHARED_STATE
from backend.utils.logging import LogManager


class NotificationService:
    def __init__(self, broker: MessageBroker, socketio: SocketIO):
        self.broker = broker
        self.socketio = socketio
        self.notification_history = {}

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
        LogManager.get().info("WebSocket client connected", source="NotificationService")
        self.socketio.emit("connection_response", {"status": "connected"})
        # Send initial state
        self.socketio.emit("initial_alerts", list(SHARED_STATE.alerts_store))
        self.socketio.emit("initial_monitors", list(SHARED_STATE.monitor_stats.values()))
        self.socketio.emit("performance_update", SHARED_STATE.performance_data or {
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

            SHARED_STATE.alerts_store.append(alert_obj)
            self.socketio.emit("new_alert", alert_obj)

    # -------------------------
    # System Listener
    # -------------------------
    async def _listen_system_events(self):
        LogManager.get().trace("Starting system event listener", source="NotificationService")
        async for event in self.broker.subscribe(Channel.SYSTEM):
            LogManager.get().trace("Received system event", source="NotificationService")
            payload = event.get_payload()
            details = payload.get("details", {})

            event_detail = payload.get("event_type_detail") or payload.get("event_detail", "")
            details = payload.get("details", {})

            # ---- SystemIndexer Notification ----
            if payload.get("type") == SystemIndexer.PROVIDER_NAME:
                self.socketio.emit("notification", NotificationService.build_notification(
                    SystemIndexer.PROVIDER_NAME,
                    payload.get("title", "System Indexer"),
                    payload.get("message", "System indexer notification"),
                    severity=payload.get("severity", "Info"),
                    data=payload.get("data")
                ))
                continue

            # Performance update
            if payload.get("event_detail") == "PerformanceMetrics":
                SHARED_STATE.performance_data = details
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
                SHARED_STATE.monitor_stats[monitor_name] = status_data
                SessionManager.get().update_monitor_status(monitor_name, status_data)
                self.socketio.emit("monitor_update", status_data)

                if status in ("stopped", "error", "stale"):
                    sev = "Medium" if status == "stale" else "High"
                    self.socketio.emit("notification", NotificationService.build_notification(
                        "monitor_status",
                        "Monitor Status Change",
                        f"Monitor '{monitor_name}' changed status to: {status}",
                        severity=sev,
                        data=status_data
                    ))
                continue

            # ---- Generic System Event ----
            self.socketio.emit("notification", NotificationService.build_notification(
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
        LogManager.get().trace("Starting async listeners for NotificationService", source="NotificationService")
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(
            asyncio.gather(
                self._listen_alerts(),
                self._listen_system_events()
            )
        )
