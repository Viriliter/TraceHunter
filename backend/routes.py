from flask import Blueprint, render_template, jsonify, Flask, make_response
from flask_socketio import SocketIO, emit

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker
import json
from datetime import datetime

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
        "total_alerts": len(alerts_store),
        "critical_alerts": sum(1 for a in alerts_store if a.get("severity", "").lower() in ["critical", "high"]),
        "active_monitors": sum(1 for m in monitor_stats.values() if m.get("status") == "active"),
        "threats_blocked": len([a for a in alerts_store if "blocked" in str(a).lower()])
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

@main_bp.route("/api/process-tree")
def get_process_tree():
    """Return process tree as JSON"""
    try:
        # Get detection engine instance from session manager
        from backend.core.session_manager import SessionManager
        session_manager = SessionManager.get()
        detection_engine = session_manager.get_task("DetectionEngine")

        if detection_engine and hasattr(detection_engine, 'process_tree'):
            # Get process tree as dictionary
            tree_dict = detection_engine.process_tree.to_dict(include_events=False)
            return jsonify(tree_dict)
        else:
            return jsonify({
                "error": "Detection engine not available",
                "metadata": {
                    "total_processes": 0,
                    "orphaned_processes": 0,
                    "timestamp": datetime.now().isoformat()
                },
                "statistics": {
                    "total_processes": 0,
                    "root_processes": 0,
                    "orphaned_processes": 0,
                    "threat_distribution": {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
                },
                "processes": {},
                "orphaned_pids": []
            })
    except Exception as e:
        LogManager().error(f"Error fetching process tree: {e}")
        return jsonify({
            "error": str(e),
            "metadata": {
                "total_processes": 0,
                "orphaned_processes": 0,
                "timestamp": datetime.now().isoformat()
            },
            "statistics": {
                "total_processes": 0,
                "root_processes": 0,
                "orphaned_processes": 0,
                "threat_distribution": {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
            },
            "processes": {},
            "orphaned_pids": []
        })

def register_routes(app: Flask, broker: MessageBroker, socketio: SocketIO):
    """Register blueprint and start listening to Redis alerts"""
    app.register_blueprint(main_bp)

    # Background task to update alerts_store and emit via WebSocket
    import threading
    import asyncio

    alert_counter = 0  # Counter for unique IDs

    def update_alerts():
        nonlocal alert_counter
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def listen_alerts():
            nonlocal alert_counter
            async for event in broker.subscribe(Channel.MONITOR):
                event_type = event.get_type()
                payload = event.get_payload()
                provider = event.get_provider()
                metadata = event.metadata

                # Handle different event types
                if event_type == EventType.ALERT:
                    # Generate truly unique ID
                    alert_counter += 1
                    unique_id = f"{int(datetime.now().timestamp() * 1000)}-{alert_counter}"

                    # Parse alert from new event payload structure
                    alert_obj = {
                        "id": unique_id,
                        "alert_id": payload.get("alert_id", f"alert-{alert_counter}"),
                        "type": "Security Alert",
                        "severity": payload.get("severity", "Medium"),
                        "message": payload.get("description", str(event)),
                        "timestamp": metadata.timestamp,
                        "source": provider,
                        "process_name": payload.get("involved_process_name", "Unknown"),
                        "process_id": payload.get("involved_process_id"),
                        "process_path": payload.get("involved_process_path"),
                        "details": {
                            "related_events": payload.get("related_events", [])
                        }
                    }

                    alerts_store.append(alert_obj)
                    if len(alerts_store) > 50:
                        alerts_store.pop(0)

                    # Emit alert to all connected clients via WebSocket
                    socketio.emit('new_alert', alert_obj, namespace='/')
                    LogManager().trace(f"Alert emitted via WebSocket: [{alert_obj['severity']}] {alert_obj['message']}")

                elif event_type == EventType.SYSTEM:
                    # Handle SYSTEM events (performance metrics, monitor status)
                    event_detail = payload.get("event_detail", "")
                    details = payload.get("details", {})

                    if event_detail == "PerformanceMetrics":
                        # System performance update
                        global performance_data
                        performance_data = details

                        # Emit performance data to all connected clients
                        socketio.emit('performance_update', performance_data, namespace='/')
                        LogManager().trace(f"Performance update emitted via WebSocket")

                    elif event_detail == "MonitorStatus":
                        # Monitor status update
                        monitor_name = details.get("monitor", "Unknown")
                        monitor_data = {
                            "name": monitor_name,
                            "status": details.get("status", "active"),
                            "events_processed": details.get("events_processed", 0),
                            "last_update": details.get("last_update", metadata.timestamp)
                        }

                        monitor_stats[monitor_name] = monitor_data

                        # Emit monitor status update
                        socketio.emit('monitor_update', monitor_data, namespace='/')
                        LogManager().trace(f"Monitor update emitted via WebSocket: {monitor_name} - {monitor_data['events_processed']} events")

                elif event_type == EventType.MONITOR:
                    # Handle MONITOR events - could be displayed in a monitoring dashboard
                    activity = payload.get("activity", "Unknown")
                    process_name = payload.get("process_name", "Unknown")

                    # Optionally emit monitor events to frontend for real-time monitoring
                    monitor_event_obj = {
                        "provider": provider,
                        "activity": activity,
                        "process_name": process_name,
                        "process_id": payload.get("process_id"),
                        "timestamp": metadata.timestamp,
                        "details": payload.get("details", {})
                    }

                    socketio.emit('monitor_event', monitor_event_obj, namespace='/')
                    #LogManager().trace(f"Monitor event: {provider} - {activity} from {process_name}")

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
