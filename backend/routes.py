from datetime import datetime
import os

from flask import Blueprint, render_template, jsonify, Flask, make_response
from flask_socketio import SocketIO, emit

from backend import LogManager
from backend.core.channel import Channel
from backend.core.config_validator import ConfigValidator
from backend.core.event import EventType
from backend.core.message_broker import MessageBroker
from backend.core.task_manager import TaskManager
from backend.core.configuration_manager import ConfigurationManager
from backend.core.session_manager import SessionManager
from backend.core.system_indexer import SystemIndexer
from backend.version import get_version_info, get_credits
from backend.utils.utility import (
    load_default_config,
    build_all_monitor_status,
    apply_config_updates,
    reset_config_to_defaults,
    success_dict,
    error_dict,
)

# Create blueprint
main_bp = Blueprint("main", __name__)

alerts_store = []  # Could be updated via Redis events
monitor_stats = {}  # Store monitor statistics
performance_data = {}  # Store latest performance metrics

# Backward-compatible constant kept (not used directly anymore)
DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'default-config.yaml')

#============================================================
# /index
#============================================================

@main_bp.route("/", methods=["GET"])
def index():
    return make_response(render_template("index.html"))

#============================================================
# /api/alerts
#============================================================

@main_bp.route("/alerts", methods=["GET"])
def alerts():
    return jsonify(alerts_store)

#============================================================
# /api/browse
#============================================================

@main_bp.route("/api/browse/directory", methods=["POST"])
def browse_directory():
    try:
        from flask import request
        data = request.get_json() or {}
        current_path = data.get('path', '')
        if not current_path:
            if os.name == 'nt':
                try:
                    import winreg
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders')
                    documents_path = winreg.QueryValueEx(key, 'Personal')[0]; winreg.CloseKey(key)
                    if os.path.exists(documents_path) and os.path.isdir(documents_path):
                        current_path = documents_path
                    else: raise ValueError("Documents path from registry is invalid")
                except Exception as reg_error:
                    LogManager().trace(f"Could not read Documents path from registry: {reg_error}")
                    try:
                        user_profile = os.environ.get('USERPROFILE')
                        if user_profile:
                            docs = os.path.join(user_profile, 'Documents')
                            current_path = docs if (os.path.exists(docs) and os.path.isdir(docs)) else user_profile
                        else:
                            current_path = os.path.expanduser('~')
                    except Exception as env_error:
                        LogManager().trace(f"Could not get user profile from environment: {env_error}")
                        current_path = os.path.expanduser('~')
            else:
                docs = os.path.join(os.path.expanduser('~'), 'Documents')
                current_path = docs if os.path.exists(docs) else os.path.expanduser('~')
        else:
            current_path = os.path.expanduser(current_path)
        if not os.path.isabs(current_path):
            current_path = os.path.abspath(current_path)
        if not os.path.exists(current_path) or not os.path.isdir(current_path):
            LogManager().warning(f"Browse directory: Invalid path '{current_path}', using safe default")
            current_path = 'C:\\' if os.name == 'nt' else '/'
        if not os.path.exists(current_path):
            LogManager().error(f"Browse directory: Path does not exist: {current_path}")
            return jsonify(error_dict(f"Path does not exist: {current_path}")), 400
        if os.path.isfile(current_path):
            current_path = os.path.dirname(current_path)
        try:
            entries = []
            with os.scandir(current_path) as it:
                for entry in it:
                    try:
                        entries.append({'name': entry.name, 'path': entry.path, 'is_directory': entry.is_dir(follow_symlinks=False), 'is_file': entry.is_file(follow_symlinks=False)})
                    except (PermissionError, OSError):
                        continue
            entries.sort(key=lambda x: (not x['is_directory'], x['name'].lower()))
            parent_path = os.path.dirname(current_path) if current_path != os.path.dirname(current_path) else None
            return jsonify(success_dict(current_path=current_path, parent_path=parent_path, entries=entries))
        except PermissionError:
            LogManager().warning(f"Browse directory: Permission denied for path: {current_path}")
            return jsonify(error_dict("Permission denied")), 403
    except Exception as e:
        LogManager().error(f"Error browsing directory: {e}")
        import traceback; LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/config
#============================================================

@main_bp.route("/api/config", methods=["GET"])
def get_config():
    try:
        config = ConfigurationManager.get()
        return jsonify(success_dict(config=config.get_all()))
    except Exception as e:
        LogManager().error(f"Error fetching configuration: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/config/defaults", methods=["GET"])
def get_default_config():
    defaults = load_default_config()
    if defaults is None:
        return jsonify(error_dict("Failed to load default configuration file")), 500
    return jsonify(success_dict(defaults=defaults))

@main_bp.route("/api/config/constraints", methods=["GET"])
def get_config_constraints():
    try:
        constraints = ConfigValidator.get_parameter_constraints()
        return jsonify(success_dict(constraints=constraints))
    except Exception as e:
        LogManager().error(f"Error fetching config constraints: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/config/reset", methods=["POST"])
def reset_config():
    try:
        config = ConfigurationManager.get()
        success, err = reset_config_to_defaults(config)
        if success:
            LogManager().info("Configuration reset to defaults")
            return jsonify(success_dict(message="Configuration reset to defaults successfully"))
        return jsonify(error_dict(err or "Failed to reset configuration")), 500
    except Exception as e:
        LogManager().error(f"Error resetting configuration: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/config", methods=["PUT"])
def update_config():
    try:
        from flask import request
        data = request.get_json()
        if not data:
            return jsonify(error_dict("No data provided")), 400
        is_valid, validation_errors = ConfigValidator.validate_config(data)
        if not is_valid:
            return jsonify(error_dict("Configuration validation failed", validation_errors=validation_errors)), 400
        config = ConfigurationManager.get()
        if apply_config_updates(config, data, save=True):
            LogManager().info("Configuration updated successfully")
            return jsonify(success_dict(message="Configuration updated successfully"))
        return jsonify(error_dict("Failed to save configuration")), 500
    except Exception as e:
        LogManager().error(f"Error updating configuration: {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/indexing
#============================================================

@main_bp.route("/api/indexing/status", methods=["GET"])
def get_indexing_status():
    try:
        indexer = SystemIndexer.get()
        detailed_progress = indexer.get_detailed_progress()

        return jsonify(success_dict(
            indexing=indexer.is_indexing(),
            complete=indexer.is_complete(),
            progress=detailed_progress['progress'],
            current_operation=detailed_progress['operation'],
            step=detailed_progress['step'],
            current_file=detailed_progress['current_file'],
            stats={
                'total_executables': detailed_progress['total_executables'],
                'hashed_executables': detailed_progress['hashed_executables'],
                'total_folders': detailed_progress['total_folders']
            },
            needs_indexing=indexer.needs_indexing(),
            index_counts={
                "processes": indexer.get_indexed_count("processes"),
                "executables": indexer.get_indexed_count("executables"),
                "folders": indexer.get_indexed_count("folders")
            }
        ))
    except Exception as e:
        LogManager().error(f"Error fetching indexing status: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/indexing/start", methods=["POST"])
def start_indexing():
    try:
        indexer = SystemIndexer.get()
        from threading import Thread
        def run_indexer():
            try: indexer.run()
            except Exception as e: LogManager().error(f"Error in indexing thread: {e}")
        thread = Thread(target=run_indexer, daemon=True); thread.start()
        return jsonify(success_dict(message="Indexing started"))
    except Exception as e:
        LogManager().error(f"Error starting indexing: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/indexing/stop", methods=["POST"])
def stop_indexing():
    try:
        indexer = SystemIndexer.get(); indexer.stop()
        return jsonify(success_dict(message="Indexing stopped"))
    except Exception as e:
        LogManager().error(f"Error stopping indexing: {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/monitors
#============================================================

@main_bp.route("/api/monitors", methods=["GET"])
def get_monitors():
    return jsonify(monitor_stats)

@main_bp.route("/api/monitors/all", methods=["GET"])
def get_all_monitors():
    try:
        task_manager = TaskManager.get()
        config = ConfigurationManager.get()
        session_manager = SessionManager.get()
        return jsonify(build_all_monitor_status(session_manager, task_manager, config))
    except Exception as e:
        LogManager().error(f"Error building monitor status: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/monitors/process/top-active", methods=["GET"])
def get_top_active_processes():
    try:
        from backend.core.session_manager import SessionManager
        import psutil
        session_manager = SessionManager.get()
        detection_engine = session_manager.get_task("DetectionEngine")
        if detection_engine and hasattr(detection_engine, 'process_tree'):
            process_tree = detection_engine.process_tree
            process_stats = []
            for pid, node in process_tree._processes.items():
                try:
                    if psutil.pid_exists(pid):
                        try:
                            proc = psutil.Process(pid)
                            cpu_percent = proc.cpu_percent(interval=0.1)
                            memory_info = proc.memory_info()
                            memory_mb = memory_info.rss / (1024 * 1024)
                            status = proc.status()
                            num_threads = proc.num_threads()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            cpu_percent = 0; memory_mb = 0; status = "unknown"; num_threads = 0
                    else:
                        cpu_percent = 0; memory_mb = 0; status = "terminated"; num_threads = 0
                    process_stats.append({
                        "pid": pid,
                        "name": node.name,
                        "path": node.path or "Unknown",
                        "parent_pid": node.ppid,
                        "event_count": node.event_count,
                        "threat_level": node.threat_level.name if node.threat_level else "Low",
                        "cpu_percent": round(cpu_percent, 2),
                        "memory_mb": round(memory_mb, 2),
                        "status": status,
                        "num_threads": num_threads,
                        "creation_time": node.creation_time.isoformat() if node.creation_time else None,
                        "children_count": len(node.children)
                    })
                except Exception as e:
                    LogManager().trace(f"Error getting stats for PID {pid}: {e}")
                    continue
            top_processes = sorted(process_stats, key=lambda x: x["event_count"], reverse=True)[:10]
            return jsonify(success_dict(processes=top_processes, total_processes=len(process_stats), timestamp=datetime.now().isoformat()))
        return jsonify(error_dict("Detection engine not available", processes=[], total_processes=0, timestamp=datetime.now().isoformat()))
    except Exception as e:
        LogManager().error(f"Error fetching top active processes: {e}")
        return jsonify(error_dict(str(e), processes=[], total_processes=0, timestamp=datetime.now().isoformat()))


@main_bp.route("/api/monitors/<monitor_name>/start", methods=["POST"])
def start_monitor(monitor_name: str):
    try:
        task_manager = TaskManager.get()
        session_manager = SessionManager.get()
        if not session_manager.is_monitor_available(monitor_name):
            return jsonify(error_dict(f"Monitor '{monitor_name}' not found in available monitors")), 404
        if task_manager.is_task_running(monitor_name):
            # Idempotent success: already running
            existing_status = session_manager.get_monitor_status(monitor_name) or {
                "name": monitor_name,
                "status": "active",
                "events_processed": 0,
                "last_update": datetime.now().isoformat()
            }
            return jsonify(success_dict(message=f"Monitor '{monitor_name}' is already running", status=existing_status))
        monitor_class = session_manager.get_available_monitors().get(monitor_name)
        if not monitor_class:
            return jsonify(error_dict(f"Monitor class for '{monitor_name}' not found")), 500
        broker = session_manager._broker
        if not broker:
            return jsonify(error_dict("Message broker not available")), 500
        monitor_instance = monitor_class(broker)
        session_manager.mark_monitor_user_stopped(monitor_name, False)
        task_manager.add(monitor_instance)
        # Immediately record and emit initial status
        initial_status = {
            "name": monitor_name,
            "status": "active",
            "events_processed": 0,
            "last_update": datetime.now().isoformat()
        }
        session_manager.update_monitor_status(monitor_name, initial_status)
        monitor_stats[monitor_name] = initial_status
        try:
            from backend import SOCKETIO as _SOCKETIO
            if _SOCKETIO:
                _SOCKETIO.emit('monitor_update', initial_status, namespace='/')
        except Exception as e:
            LogManager().trace(f"Socket emit failed for monitor start {monitor_name}: {e}")
        LogManager().info(f"Monitor '{monitor_name}' started by user request")
        return jsonify(success_dict(message=f"Monitor '{monitor_name}' started successfully", status=initial_status))
    except Exception as e:
        LogManager().error(f"Error starting monitor '{monitor_name}': {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/monitors/<monitor_name>/stop", methods=["POST"])
def stop_monitor(monitor_name: str):
    try:
        task_manager = TaskManager.get()
        session_manager = SessionManager.get()
        if not task_manager.is_task_running(monitor_name):
            # Idempotent success: already stopped
            return jsonify(success_dict(message=f"Monitor '{monitor_name}' is already stopped"))
        session_manager.mark_monitor_user_stopped(monitor_name, True)
        success = task_manager.stop_sync(monitor_name)
        if success:
            LogManager().info(f"Monitor '{monitor_name}' stopped by user request")
            session_manager.clear_monitor_status(monitor_name)
            stopped_status = {"name": monitor_name, "status": "stopped", "events_processed": 0, "last_update": datetime.now().isoformat()}
            monitor_stats[monitor_name] = stopped_status
            try:
                from backend import SOCKETIO as _SOCKETIO
                if _SOCKETIO:
                    _SOCKETIO.emit('monitor_update', stopped_status, namespace='/')
            except Exception as e:
                LogManager().trace(f"Socket emit failed for monitor stop {monitor_name}: {e}")
            return jsonify(success_dict(message=f"Monitor '{monitor_name}' stopped successfully"))
        return jsonify(error_dict(f"Failed to stop monitor '{monitor_name}'")), 500
    except Exception as e:
        LogManager().error(f"Error stopping monitor '{monitor_name}': {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/performance
#============================================================

@main_bp.route("/api/performance", methods=["GET"])
def get_performance():
    return jsonify(performance_data if performance_data else {
        "cpu": {"usage": 0, "cores": 0},
        "memory": {"used": 0, "total": 0, "percentage": 0},
        "disk": {"read": 0, "write": 0, "usage": 0},
        "network": {"sent": 0, "received": 0, "bandwidth": 0},
        "timestamp": ""
    })

#============================================================
# /api/process-tree
#============================================================

@main_bp.route("/api/process-tree", methods=["GET"])
def get_process_tree():
    try:
        session_manager = SessionManager.get()
        detection_engine = session_manager.get_task("DetectionEngine")
        if detection_engine and hasattr(detection_engine, 'process_tree'):
            tree_dict = detection_engine.process_tree.to_dict(include_events=False)
            return jsonify(tree_dict)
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
            "metadata": {"total_processes": 0, "orphaned_processes": 0, "timestamp": datetime.now().isoformat()},
            "statistics": {"total_processes": 0, "root_processes": 0, "orphaned_processes": 0, "threat_distribution": {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}},
            "processes": {},
            "orphaned_pids": []
        })

#============================================================
# /api/stats
#============================================================

@main_bp.route("/api/stats", methods=["GET"])
def get_stats():
    stats = {
        "total_alerts": len(alerts_store),
        "critical_alerts": sum(1 for a in alerts_store if a.get("severity", "").lower() in ["critical", "high"]),
        "active_monitors": sum(1 for m in monitor_stats.values() if m.get("status") == "active"),
        "threats_blocked": len([a for a in alerts_store if "blocked" in str(a).lower()])
    }
    return jsonify(stats)

#============================================================
# /api/validate
#============================================================

@main_bp.route("/api/validate/whitelist", methods=["POST"])
def validate_whitelist():
    try:
        from flask import request
        data = request.get_json()
        processes = data.get('processes', [])
        directories = data.get('directories', [])
        validation_results = ConfigValidator.validate_whitelist(processes, directories)
        return jsonify(success_dict(validation=validation_results))
    except Exception as e:
        LogManager().error(f"Error validating whitelist: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/validate/path", methods=["POST"])
def validate_path():
    try:
        from flask import request
        data = request.get_json()
        path = data.get('path', '')
        path_type = data.get('type', 'file')
        if path_type == 'process':
            is_valid, message, metadata = ConfigValidator.validate_process_path(path)
        elif path_type == 'directory':
            is_valid, message, metadata = ConfigValidator.validate_directory_path(path)
        else:
            exists, normalized, metadata = ConfigValidator.validate_path(path)
            is_valid = exists; message = "Path exists" if exists else "Path not found"
        return jsonify(success_dict(valid=is_valid, message=message, metadata=metadata))
    except Exception as e:
        LogManager().error(f"Error validating path: {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/version
#============================================================

@main_bp.route("/api/version", methods=["GET"])
def get_version_endpoint():
    try:
        version_info = get_version_info(); credits = get_credits()
        return jsonify(success_dict(version=version_info, credits=credits))
    except Exception as e:
        LogManager().error(f"Error fetching version information: {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# /api/whitelist
#============================================================

@main_bp.route("/api/whitelist/processes", methods=["GET"])
def get_whitelisted_processes():
    try:
        config = ConfigurationManager.get(); processes = config.get_whitelisted_processes_details()
        return jsonify(success_dict(processes=processes))
    except Exception as e:
        LogManager().error(f"Error fetching whitelisted processes: {e}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/whitelist/process", methods=["POST"])
def add_process_to_whitelist():
    try:
        from flask import request
        data = request.get_json()
        if not data:
            return jsonify(error_dict("No data provided")), 400
        process_path = data.get('path', '')
        if not process_path:
            return jsonify(error_dict("Process path is required")), 400
        process_name = os.path.basename(process_path)
        config = ConfigurationManager.get()
        success = config.add_process_to_whitelist(process_name, process_path, save=True)
        if success:
            processes = config.get_whitelisted_processes_details()
            added_process = next((proc for proc in processes if proc.get("name") == process_name), None)
            return jsonify(success_dict(message=f"Process {process_name} added to whitelist with SHA256 hash", process=added_process))
        return jsonify(error_dict("Failed to add process to whitelist")), 500
    except Exception as e:
        LogManager().error(f"Error adding process to whitelist: {e}")
        import traceback; LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify(error_dict(str(e))), 500

@main_bp.route("/api/whitelist/process/<process_name>", methods=["DELETE"])
def remove_process_from_whitelist(process_name):
    try:
        config = ConfigurationManager.get()
        success = config.remove_process_from_whitelist(process_name, save=True)
        if success:
            return jsonify(success_dict(message=f"Process {process_name} removed from whitelist"))
        return jsonify(error_dict("Process not found in whitelist")), 404
    except Exception as e:
        LogManager().error(f"Error removing process from whitelist: {e}")
        return jsonify(error_dict(str(e))), 500

#============================================================
# WebSocket Integration
#============================================================

def register_routes(app: Flask, broker: MessageBroker, socketio: SocketIO):
    app.register_blueprint(main_bp)

    import threading
    import asyncio

    alert_counter = 0
    notification_history = {}

    # ------------------------------------------------------
    # Helper: Build notification object
    # ------------------------------------------------------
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

    # ------------------------------------------------------
    # Alert Listener
    # ------------------------------------------------------
    async def listen_alerts():
        nonlocal alert_counter

        async for event in broker.subscribe(Channel.ALERT):
            event_type = event.get_type()
            payload = event.get_payload()
            provider = event.get_provider()
            metadata = event.metadata

            if event_type != EventType.ALERT:
                continue

            alert_counter += 1
            unique_id = f"{int(datetime.now().timestamp() * 1000)}-{alert_counter}"

            severity = payload.get("severity", "Medium")
            process_id = payload.get("involved_process_id")
            process_name = payload.get("involved_process_name", "Unknown")

            alert_obj = {
                "id": unique_id,
                "alert_id": payload.get("alert_id", f"alert-{alert_counter}"),
                "type": "Security Alert",
                "severity": severity,
                "message": payload.get("description", str(event)),
                "timestamp": metadata.timestamp,
                "source": provider,
                "process_name": process_name,
                "process_id": process_id,
                "process_path": payload.get("involved_process_path"),
                "details": {
                    "related_events": payload.get("related_events", []),
                    "response_plan": payload.get("response_plan"),
                    "score": payload.get("score", 0)
                }
            }

            alerts_store.append(alert_obj)
            if len(alerts_store) > 50:
                alerts_store.pop(0)

            socketio.emit("new_alert", alert_obj)

            # ----------- Notification Logic -------------
            if severity in ("High", "Critical"):
                should_notify = False

                if process_id is None:
                    should_notify = True
                else:
                    old_entry = notification_history.get(process_id)

                    if old_entry is None:
                        should_notify = True
                        notification_history[process_id] = {"severity": severity}

                    elif old_entry["severity"] != severity:
                        should_notify = True
                        LogManager().info(
                            f"Severity changed for PID {process_id} ({process_name}): "
                            f"{old_entry['severity']} -> {severity}"
                        )
                        old_entry["severity"] = severity

                if should_notify:
                    nobj = build_notification(
                        "alert",
                        f"{severity} Severity Alert",
                        f"Ransomware activity detected: {process_name}",
                        severity=severity,
                        data=alert_obj
                    )
                    socketio.emit("notification", nobj)
                    LogManager().warning(
                        f"High-priority alert: [{severity}] {process_name} (PID={process_id})"
                    )

            LogManager().trace(f"Alert emitted: [{severity}] {alert_obj['message']}")

    # ------------------------------------------------------
    # System Listener
    # ------------------------------------------------------
    async def listen_system_events():
        async for event in broker.subscribe(Channel.SYSTEM):
            payload = event.get_payload()
            provider = event.get_provider()
            metadata = event.metadata

            event_detail = payload.get("event_type_detail") or payload.get("event_detail", "")
            details = payload.get("details", {})

            # ---- SystemIndexer Notification ----
            if payload.get("type") == SystemIndexer.PROVIDER_NAME:
                socketio.emit("notification", build_notification(
                    SystemIndexer.PROVIDER_NAME,
                    payload.get("title", "System Indexer"),
                    payload.get("message", "System indexer notification"),
                    severity=payload.get("severity", "Info"),
                    data=payload.get("data")
                ))
                continue

            # ---- Performance Metrics ----
            if event_detail == "PerformanceMetrics":
                global performance_data
                performance_data = details
                socketio.emit("performance_update", performance_data)
                continue

            # ---- Monitor Status ----
            if event_detail == "MonitorStatus":
                from backend.core.session_manager import SessionManager

                monitor_name = details.get("monitor", "Unknown")
                status = details.get("status", "active")

                monitor_data = {
                    "name": monitor_name,
                    "status": status,
                    "events_processed": details.get("events_processed", 0),
                    "last_update": details.get("last_update", metadata.timestamp)
                }

                monitor_stats[monitor_name] = monitor_data
                SessionManager.get().update_monitor_status(monitor_name, monitor_data)

                socketio.emit("monitor_update", monitor_data)

                if status in ("stopped", "error", "stale"):
                    sev = "Medium" if status == "stale" else "High"
                    socketio.emit("notification", build_notification(
                        "monitor_status",
                        "Monitor Status Change",
                        f"Monitor '{monitor_name}' changed status to: {status}",
                        severity=sev,
                        data=monitor_data
                    ))
                continue

            # ---- Generic System Event ----
            socketio.emit("notification", build_notification(
                "system_activity",
                "System Activity",
                f"{event_detail}: {details.get('message', 'System event occurred')}",
                severity="Low",
                data=details
            ))

    # ------------------------------------------------------
    # Thread Runner for Async Listeners
    # ------------------------------------------------------
    def start_asyncio_listeners():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def start():
            await asyncio.gather(
                listen_alerts(),
                listen_system_events()
            )

        loop.run_until_complete(start())

    threading.Thread(target=start_asyncio_listeners, daemon=True).start()

    # ------------------------------------------------------
    # Monitor Heartbeat Thread
    # ------------------------------------------------------
    def update_monitor_heartbeat():
        import time
        from backend.core.session_manager import SessionManager
        from backend.core.task_manager import TaskManager

        while True:
            try:
                time.sleep(20)
                session = SessionManager.get()
                tasks = TaskManager.get()

                for monitor_name in session.get_available_monitor_names():
                    if tasks.is_task_running(monitor_name):
                        data = session.get_monitor_status(monitor_name) or {}
                        data.update({
                            "name": monitor_name,
                            "status": data.get("status", "active"),
                            "events_processed": data.get("events_processed", 0),
                            "last_update": datetime.now().isoformat()
                        })

                        session.update_monitor_status(monitor_name, data)
                        monitor_stats[monitor_name] = data
                        socketio.emit("monitor_update", data)

            except Exception as e:
                LogManager().error(f"Heartbeat error: {e}")

    threading.Thread(target=update_monitor_heartbeat, daemon=True).start()

    LogManager().info("Monitor heartbeat updater started")

    # ------------------------------------------------------
    # WebSocket Events
    # ------------------------------------------------------
    @socketio.on("connect")
    def ws_connect():
        emit("connection_response", {"status": "connected"})
        if performance_data:
            emit("performance_update", performance_data)

    @socketio.on("request_initial_data")
    def ws_initial():
        emit("initial_alerts", alerts_store)
        emit("initial_monitors", list(monitor_stats.values()))
        emit("performance_update", performance_data or {
            "cpu": {"usage": 0, "cores": 0},
            "memory": {"used": 0, "total": 0, "percentage": 0},
            "disk": {"read": 0, "write": 0, "usage": 0},
            "network": {"sent": 0, "received": 0, "bandwidth": 0},
            "timestamp": datetime.now().isoformat()
        })
