from datetime import datetime

from flask import Blueprint, jsonify

from backend.core.redis_state_manager import RedisStateManager
from backend.core.task_manager import TaskManager
from backend.core.configuration_manager import ConfigurationManager
from backend.core.session_manager import SessionManager
from backend.utils.logging import LogManager
from backend.utils.utility import build_all_monitor_status, success_dict, error_dict

bp = Blueprint("monitors", __name__)


@bp.route("/api/monitors", methods=["GET"])
def get_monitors():
    return jsonify(RedisStateManager.get().get_hash("monitors:stats"))


@bp.route("/api/monitors/all", methods=["GET"])
def get_all_monitors():
    try:
        task_manager = TaskManager.get()
        config = ConfigurationManager.get()
        session_manager = SessionManager.get()
        return jsonify(build_all_monitor_status(session_manager, task_manager, config))
    except Exception as e:
        LogManager().error(f"Error building monitor status: {e}")
        return jsonify(error_dict(str(e))), 500


@bp.route("/api/monitors/process/top-active", methods=["GET"])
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


@bp.route("/api/monitors/<monitor_name>/start", methods=["POST"])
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
        RedisStateManager.get().set_hash_field("monitors:stats", monitor_name, initial_status, channel="monitors")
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


@bp.route("/api/monitors/<monitor_name>/stop", methods=["POST"])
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
            RedisStateManager.get().set_hash_field("monitors:stats", monitor_name, stopped_status, channel="monitors")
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
