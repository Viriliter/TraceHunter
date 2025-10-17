from flask import Blueprint, render_template, jsonify, Flask, make_response
from flask_socketio import SocketIO, emit

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker
import json

# Create blueprint
main_bp = Blueprint("main", __name__)

alerts_store = []  # Could be updated via Redis events
monitor_stats = {}  # Store monitor statistics
performance_data = {}  # Store latest performance metrics

@main_bp.route("/")
def index():
    """Home page"""
    return make_response(render_template("index.html"))

@main_bp.route("/alerts")
def alerts():
    """Return last 20 alerts as JSON"""
    return jsonify(alerts_store)

@main_bp.route("/api/monitors")
def get_monitors():
    """Return monitor status"""
    return jsonify(monitor_stats)

@main_bp.route("/api/stats")
def get_stats():
    """Return system statistics"""
    stats = {
        "totalAlerts": len(alerts_store),
        "criticalAlerts": sum(1 for a in alerts_store if "critical" in str(a).lower()),
        "activeMonitors": sum(1 for m in monitor_stats.values() if m.get("status") == "active"),
        "threatsBlocked": len([a for a in alerts_store if "blocked" in str(a).lower()])
    }
    return jsonify(stats)

@main_bp.route("/api/performance")
def get_performance():
    """Return system performance metrics"""
    return jsonify(performance_data if performance_data else {
        "cpu": {"usage": 0, "cores": 0},
        "memory": {"used": 0, "total": 0, "percentage": 0},
        "disk": {"read": 0, "write": 0, "usage": 0},
        "network": {"sent": 0, "received": 0, "bandwidth": 0},
        "timestamp": ""
    })

def register_routes(app: Flask, broker: MessageBroker, socketio: SocketIO):
    """Register blueprint and start listening to Redis alerts"""
    app.register_blueprint(main_bp)

    # Background task to update alerts_store and emit via WebSocket
    import threading
    import asyncio

    def update_alerts():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def listen_alerts():
            async for event in broker.subscribe(Channel.MONITOR):
                event_type = event.get_type()

                # Parse event details
                try:
                    details_str = event.get_details()
                    details = json.loads(details_str) if details_str else {}
                except (json.JSONDecodeError, TypeError):
                    details = {}

                # Handle different event types
                if event_type == EventType.ALERT:
                    # Parse alert from event payload
                    alert_obj = {
                        "id": len(alerts_store) + 1,
                        "type": details.get("type", "Security Alert"),
                        "severity": details.get("severity", "medium"),
                        "message": details.get("message", str(event)),
                        "timestamp": details.get("timestamp"),
                        "source": details.get("source", "System"),
                        "details": details.get("details", {})
                    }

                    alerts_store.append(alert_obj)
                    if len(alerts_store) > 50:
                        alerts_store.pop(0)

                    # Emit alert to all connected clients via WebSocket
                    socketio.emit('new_alert', alert_obj, namespace='/')
                    LogManager().trace(f"Alert emitted via WebSocket: [{alert_obj['severity']}] {alert_obj['message']}")

                elif event_type == EventType.METRIC:
                    # Check if this is a system performance update
                    message_type = event.get_message()

                    if str(message_type) == "system_performance":
                        # System performance update
                        global performance_data
                        performance_data = details

                        # Emit performance data to all connected clients
                        socketio.emit('performance_update', performance_data, namespace='/')
                    else:
                        # Monitor status update
                        monitor_name = details.get("monitor", "Unknown")
                        monitor_data = {
                            "name": monitor_name,
                            "status": details.get("status", "active"),
                            "eventsProcessed": details.get("eventsProcessed", 0),
                            "lastUpdate": details.get("lastUpdate")
                        }

                        monitor_stats[monitor_name] = monitor_data

                        # Emit monitor status update
                        socketio.emit('monitor_update', monitor_data, namespace='/')
                        LogManager().trace(f"Monitor update emitted via WebSocket: {monitor_name} - {monitor_data['eventsProcessed']} events")

        loop.run_until_complete(listen_alerts())

    thread = threading.Thread(target=update_alerts, daemon=True)
    thread.start()

    # WebSocket event handlers
    @socketio.on('connect')
    def handle_connect():
        """Handle client connection"""
        LogManager().trace("Client connected to WebSocket")
        emit('connection_response', {'status': 'connected'})

    @socketio.on('disconnect')
    def handle_disconnect():
        """Handle client disconnection"""
        LogManager().trace("Client disconnected from WebSocket")

    @socketio.on('request_initial_data')
    def handle_initial_data():
        """Send initial data when client connects"""
        emit('initial_alerts', alerts_store)
        emit('initial_monitors', list(monitor_stats.values()))
        LogManager().trace(f"Initial data sent: {len(alerts_store)} alerts, {len(monitor_stats)} monitors")
