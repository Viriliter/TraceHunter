from datetime import datetime
import os
import yaml

from flask import Blueprint, render_template, jsonify, Flask, make_response
from flask_socketio import SocketIO, emit

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker
from backend.core.task_manager import TaskManager
from backend.core.configuration_manager import ConfigurationManager
from backend.core.session_manager import SessionManager
from backend.core.system_indexer import SystemIndexer

# Create blueprint
main_bp = Blueprint("main", __name__)

alerts_store = []  # Could be updated via Redis events
monitor_stats = {}  # Store monitor statistics
performance_data = {}  # Store latest performance metrics

# Path to default configuration file
DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'default-config.yaml')

def load_default_config():
    """Load default configuration from YAML file"""
    try:
        with open(DEFAULT_CONFIG_PATH, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        LogManager().error(f"Default configuration file not found at {DEFAULT_CONFIG_PATH}")
        return None
    except yaml.YAMLError as e:
        LogManager().error(f"Error parsing default configuration YAML: {e}")
        return None
    except Exception as e:
        LogManager().error(f"Error loading default configuration: {e}")
        return None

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

@main_bp.route("/api/monitors/all")
def get_all_monitors():
    """Return status of all monitors (active and inactive)"""

    task_manager = TaskManager.get()
    config = ConfigurationManager.get()
    session_manager = SessionManager.get()

    # Get all available monitors from SessionManager
    all_monitors = session_manager.get_available_monitor_names()

    monitor_list = []
    for monitor_name in all_monitors:
        is_running = task_manager.is_task_running(monitor_name)
        is_enabled = config.is_task_enabled(monitor_name)

        # Only use cached stats if monitor is actually running
        # This prevents showing stale data from previously stopped monitors
        if is_running:
            monitor_data = session_manager.get_monitor_status(monitor_name) or {}
            events_processed = monitor_data.get("events_processed", 0)
            last_update = monitor_data.get("last_update", None)

            # Check if status is stale (more than 30 seconds old)
            status_is_stale = False
            if last_update and isinstance(last_update, str):
                try:
                    # Parse ISO format datetime string
                    last_update_dt = datetime.fromisoformat(last_update.replace('Z', '+00:00'))
                    # Make naive datetime for comparison
                    if last_update_dt.tzinfo:
                        last_update_dt = last_update_dt.replace(tzinfo=None)
                    time_since_update = (datetime.now() - last_update_dt).total_seconds()
                    status_is_stale = time_since_update > 30
                except Exception as e:
                    # If parsing fails, assume not stale
                    LogManager().trace(f"Failed to parse last_update for {monitor_name}: {e}")
                    status_is_stale = False

            actual_status = "stale" if status_is_stale else "active"
        else:
            # Monitor is not running - clear any cached data
            session_manager.clear_monitor_status(monitor_name)
            events_processed = 0
            last_update = None
            actual_status = "enabled" if is_enabled else "disabled"

        monitor_info = {
            "name": monitor_name,
            "status": actual_status,
            "running": is_running,
            "enabled_in_config": is_enabled,
            "events_processed": events_processed,
            "last_update": last_update
        }

        monitor_list.append(monitor_info)

    return jsonify({
        "monitors": monitor_list,
        "total": len(monitor_list),
        "active": sum(1 for m in monitor_list if m["running"]),
        "enabled": sum(1 for m in monitor_list if m["enabled_in_config"]),
        "timestamp": datetime.now().isoformat()
    })

@main_bp.route("/api/monitors/<monitor_name>/start", methods=["POST"])
def start_monitor(monitor_name: str):
    """Start a specific monitor"""
    try:
        from flask import request
        task_manager = TaskManager.get()
        session_manager = SessionManager.get()

        # Check if monitor exists in available monitors
        if not session_manager.is_monitor_available(monitor_name):
            return jsonify({
                "success": False,
                "error": f"Monitor '{monitor_name}' not found in available monitors"
            }), 404

        # Check if already running
        if task_manager.is_task_running(monitor_name):
            return jsonify({
                "success": False,
                "error": f"Monitor '{monitor_name}' is already running"
            }), 400

        # Get the monitor class and create new instance
        monitor_class = session_manager.get_available_monitors().get(monitor_name)
        if not monitor_class:
            return jsonify({
                "success": False,
                "error": f"Monitor class for '{monitor_name}' not found"
            }), 500

        # Create new monitor instance with broker
        broker = session_manager._broker
        if not broker:
            return jsonify({
                "success": False,
                "error": "Message broker not available"
            }), 500

        monitor_instance = monitor_class(broker)

        # Mark as user-started to prevent watchdog from restarting
        session_manager.mark_monitor_user_stopped(monitor_name, False)

        # Add to task manager
        task_manager.add(monitor_instance)

        LogManager().info(f"Monitor '{monitor_name}' started by user request")

        return jsonify({
            "success": True,
            "message": f"Monitor '{monitor_name}' started successfully"
        })

    except Exception as e:
        LogManager().error(f"Error starting monitor '{monitor_name}': {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/monitors/<monitor_name>/stop", methods=["POST"])
def stop_monitor(monitor_name: str):
    """Stop a specific monitor"""
    try:
        task_manager = TaskManager.get()
        session_manager = SessionManager.get()

        # Check if monitor is running
        if not task_manager.is_task_running(monitor_name):
            return jsonify({
                "success": False,
                "error": f"Monitor '{monitor_name}' is not running"
            }), 400

        # Mark as user-stopped to prevent watchdog from restarting
        session_manager.mark_monitor_user_stopped(monitor_name, True)

        # Stop the monitor
        success = task_manager.stop_sync(monitor_name)

        if success:
            LogManager().info(f"Monitor '{monitor_name}' stopped by user request")

            # Clear cached status
            session_manager.clear_monitor_status(monitor_name)

            return jsonify({
                "success": True,
                "message": f"Monitor '{monitor_name}' stopped successfully"
            })
        else:
            return jsonify({
                "success": False,
                "error": f"Failed to stop monitor '{monitor_name}'"
            }), 500

    except Exception as e:
        LogManager().error(f"Error stopping monitor '{monitor_name}': {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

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

@main_bp.route("/api/config", methods=["GET"])
def get_config():
    """Get current configuration settings"""
    try:
        config = ConfigurationManager.get()
        config_data = config.get_all()
        return jsonify({
            "success": True,
            "config": config_data
        })
    except Exception as e:
        LogManager().error(f"Error fetching configuration: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/config", methods=["PUT"])
def update_config():
    """Update configuration settings"""
    try:
        from flask import request
        data = request.get_json()

        if not data:
            return jsonify({
                "success": False,
                "error": "No data provided"
            }), 400

        config = ConfigurationManager.get()

        # Update configuration with new values
        for key, value in data.items():
            if isinstance(value, dict):
                # Handle nested dictionaries
                for subkey, subvalue in value.items():
                    if isinstance(subvalue, dict):
                        # Handle deeply nested dictionaries (e.g., tasks.FilesystemMonitor.enabled)
                        for subsubkey, subsubvalue in subvalue.items():
                            config.set_value(f"{key}.{subkey}.{subsubkey}", subsubvalue, save=False)
                    else:
                        config.set_value(f"{key}.{subkey}", subvalue, save=False)
            else:
                config.set_value(key, value, save=False)

        # Save all changes at once
        success = config.save_configuration()

        if success:
            LogManager().info("Configuration updated successfully")
            return jsonify({
                "success": True,
                "message": "Configuration updated successfully"
            })
        else:
            return jsonify({
                "success": False,
                "error": "Failed to save configuration"
            }), 500

    except Exception as e:
        LogManager().error(f"Error updating configuration: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/config/defaults", methods=["GET"])
def get_default_config():
    """Get default configuration settings from YAML file"""
    defaults = load_default_config()

    if defaults is None:
        return jsonify({
            "success": False,
            "error": "Failed to load default configuration file"
        }), 500

    return jsonify({
        "success": True,
        "defaults": defaults
    })

@main_bp.route("/api/config/reset", methods=["POST"])
def reset_config():
    """Reset configuration to defaults"""
    try:
        config = ConfigurationManager.get()

        # Get defaults
        defaults = get_default_config().get_json()["defaults"]

        # Update configuration with defaults
        for key, value in defaults.items():
            if isinstance(value, dict):
                for subkey, subvalue in value.items():
                    if isinstance(subvalue, dict):
                        for subsubkey, subsubvalue in subvalue.items():
                            config.set_value(f"{key}.{subkey}.{subsubkey}", subsubvalue, save=False)
                    else:
                        config.set_value(f"{key}.{subkey}", subvalue, save=False)
            else:
                config.set_value(key, value, save=False)

        # Save all changes
        success = config.save_configuration()

        if success:
            LogManager().info("Configuration reset to defaults")
            return jsonify({
                "success": True,
                "message": "Configuration reset to defaults successfully"
            })
        else:
            return jsonify({
                "success": False,
                "error": "Failed to save configuration"
            }), 500

    except Exception as e:
        LogManager().error(f"Error resetting configuration: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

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

@main_bp.route("/api/indexing/status", methods=["GET"])
def get_indexing_status():
    """Get current status of system indexing"""
    try:
        indexer = SystemIndexer.get()
        progress, operation = indexer.get_progress()

        return jsonify({
            "success": True,
            "indexing": indexer.is_indexing(),
            "complete": indexer.is_complete(),
            "progress": progress,
            "current_operation": operation,
            "needs_indexing": indexer.needs_indexing(),
            "index_counts": {
                "processes": indexer.get_indexed_count("processes"),
                "executables": indexer.get_indexed_count("executables"),
                "folders": indexer.get_indexed_count("folders")
            }
        })
    except Exception as e:
        LogManager().error(f"Error fetching indexing status: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/indexing/start", methods=["POST"])
def start_indexing():
    """Start system indexing"""
    try:
        indexer = SystemIndexer.get()

        # Start indexing in a background thread
        from threading import Thread

        def run_indexer():
            try:
                indexer.run()
            except Exception as e:
                LogManager().error(f"Error in indexing thread: {e}")

        thread = Thread(target=run_indexer, daemon=True)
        thread.start()

        return jsonify({
            "success": True,
            "message": "Indexing started"
        })
    except Exception as e:
        LogManager().error(f"Error starting indexing: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/indexing/stop", methods=["POST"])
def stop_indexing():
    """Stop system indexing"""
    try:
        indexer = SystemIndexer.get()

        # Stop the indexing process
        indexer.stop()

        return jsonify({
            "success": True,
            "message": "Indexing stopped"
        })
    except Exception as e:
        LogManager().error(f"Error stopping indexing: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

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
                        from backend.core.session_manager import SessionManager

                        monitor_name = details.get("monitor", "Unknown")
                        monitor_data = {
                            "name": monitor_name,
                            "status": details.get("status", "active"),
                            "events_processed": details.get("events_processed", 0),
                            "last_update": details.get("last_update", metadata.timestamp)
                        }

                        # Store in both places for backward compatibility
                        monitor_stats[monitor_name] = monitor_data

                        # Store in SessionManager for centralized access
                        SessionManager.get().update_monitor_status(monitor_name, monitor_data)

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

        # Send initial performance data if available
        if performance_data:
            emit('performance_update', performance_data)

    @socketio.on('disconnect')
    def handle_disconnect():
        """Handle client disconnection"""
        LogManager().trace("Client disconnected from WebSocket")

    @socketio.on('request_initial_data')
    def handle_initial_data():
        """Send initial data when client connects"""
        emit('initial_alerts', alerts_store)
        emit('initial_monitors', list(monitor_stats.values()))

        # Also send initial performance data
        if performance_data:
            emit('performance_update', performance_data)
        else:
            # Send default performance data if none available
            emit('performance_update', {
                "cpu": {"usage": 0, "cores": 0},
                "memory": {"used": 0, "total": 0, "percentage": 0},
                "disk": {"read": 0, "write": 0, "usage": 0},
                "network": {"sent": 0, "received": 0, "bandwidth": 0},
                "timestamp": datetime.now().isoformat()
            })

        LogManager().trace(f"Initial data sent: {len(alerts_store)} alerts, {len(monitor_stats)} monitors")
