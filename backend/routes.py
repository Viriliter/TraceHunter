from datetime import datetime
import os
import yaml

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
from backend.version import get_version_info, get_version, get_credits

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
    """Update configuration settings with validation"""
    try:
        from flask import request
        data = request.get_json()

        if not data:
            return jsonify({
                "success": False,
                "error": "No data provided"
            }), 400

        # Validate configuration before saving
        is_valid, validation_errors = ConfigValidator.validate_config(data)

        if not is_valid:
            return jsonify({
                "success": False,
                "error": "Configuration validation failed",
                "validation_errors": validation_errors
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

@main_bp.route("/api/monitors/process/top-active", methods=["GET"])
def get_top_active_processes():
    """Return top 10 most active processes based on event count"""
    try:
        from backend.core.session_manager import SessionManager
        import psutil

        session_manager = SessionManager.get()
        detection_engine = session_manager.get_task("DetectionEngine")

        if detection_engine and hasattr(detection_engine, 'process_tree'):
            process_tree = detection_engine.process_tree

            # Get all processes with their event counts
            process_stats = []
            for pid, node in process_tree._processes.items():
                try:
                    # Try to get live process info
                    if psutil.pid_exists(pid):
                        try:
                            proc = psutil.Process(pid)
                            cpu_percent = proc.cpu_percent(interval=0.1)
                            memory_info = proc.memory_info()
                            memory_mb = memory_info.rss / (1024 * 1024)
                            status = proc.status()
                            num_threads = proc.num_threads()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            cpu_percent = 0
                            memory_mb = 0
                            status = "unknown"
                            num_threads = 0
                    else:
                        cpu_percent = 0
                        memory_mb = 0
                        status = "terminated"
                        num_threads = 0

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

            # Sort by event count and get top 10
            top_processes = sorted(process_stats, key=lambda x: x["event_count"], reverse=True)[:10]

            return jsonify({
                "success": True,
                "processes": top_processes,
                "total_processes": len(process_stats),
                "timestamp": datetime.now().isoformat()
            })
        else:
            return jsonify({
                "success": False,
                "error": "Detection engine not available",
                "processes": [],
                "total_processes": 0,
                "timestamp": datetime.now().isoformat()
            })
    except Exception as e:
        LogManager().error(f"Error fetching top active processes: {e}")
        return jsonify({
            "success": False,
            "error": str(e),
            "processes": [],
            "total_processes": 0,
            "timestamp": datetime.now().isoformat()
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

@main_bp.route("/api/version", methods=["GET"])
def get_version_endpoint():
    """Get version and credits information"""
    try:
        version_info = get_version_info()
        credits = get_credits()

        return jsonify({
            "success": True,
            "version": version_info,
            "credits": credits
        })
    except Exception as e:
        LogManager().error(f"Error fetching version information: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/config/constraints", methods=["GET"])
def get_config_constraints():
    """Get parameter constraints for frontend validation"""
    try:
        constraints = ConfigValidator.get_parameter_constraints()
        return jsonify({
            "success": True,
            "constraints": constraints
        })
    except Exception as e:
        LogManager().error(f"Error fetching config constraints: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/validate/whitelist", methods=["POST"])
def validate_whitelist():
    """Validate whitelist paths"""
    try:
        from flask import request
        data = request.get_json()

        processes = data.get('processes', [])
        directories = data.get('directories', [])

        validation_results = ConfigValidator.validate_whitelist(processes, directories)

        return jsonify({
            "success": True,
            "validation": validation_results
        })
    except Exception as e:
        LogManager().error(f"Error validating whitelist: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/validate/path", methods=["POST"])
def validate_path():
    """Validate a single path"""
    try:
        from flask import request
        data = request.get_json()

        path = data.get('path', '')
        path_type = data.get('type', 'file')  # 'file', 'directory', or 'process'

        if path_type == 'process':
            is_valid, message, metadata = ConfigValidator.validate_process_path(path)
        elif path_type == 'directory':
            is_valid, message, metadata = ConfigValidator.validate_directory_path(path)
        else:
            exists, normalized, metadata = ConfigValidator.validate_path(path)
            is_valid = exists
            message = "Path exists" if exists else "Path not found"

        return jsonify({
            "success": True,
            "valid": is_valid,
            "message": message,
            "metadata": metadata
        })
    except Exception as e:
        LogManager().error(f"Error validating path: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/browse/directory", methods=["POST"])
def browse_directory():
    """Browse directories for selection"""
    try:
        from flask import request
        data = request.get_json() or {}  # Handle None case

        current_path = data.get('path', '')

        # If path is empty or not provided, default to user's Documents folder
        if not current_path:
            # Try to get Documents folder, fallback to home directory
            if os.name == 'nt':  # Windows
                try:
                    # Method 1: Try Windows Registry
                    import winreg
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                        r'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders')
                    documents_path = winreg.QueryValueEx(key, 'Personal')[0]
                    winreg.CloseKey(key)
                    if os.path.exists(documents_path) and os.path.isdir(documents_path):
                        current_path = documents_path
                    else:
                        raise ValueError("Documents path from registry is invalid")
                except Exception as reg_error:
                    LogManager().trace(f"Could not read Documents path from registry: {reg_error}")
                    # Method 2: Try standard Windows path
                    try:
                        user_profile = os.environ.get('USERPROFILE')
                        if user_profile:
                            docs = os.path.join(user_profile, 'Documents')
                            if os.path.exists(docs) and os.path.isdir(docs):
                                current_path = docs
                            else:
                                current_path = user_profile
                        else:
                            # Method 3: Last resort - use home directory
                            current_path = os.path.expanduser('~')
                    except Exception as env_error:
                        LogManager().trace(f"Could not get user profile from environment: {env_error}")
                        current_path = os.path.expanduser('~')
            else:
                # For Linux/Mac, use Documents if it exists
                docs = os.path.join(os.path.expanduser('~'), 'Documents')
                current_path = docs if os.path.exists(docs) else os.path.expanduser('~')
        else:
            current_path = os.path.expanduser(current_path)

        # Security check - ensure path is absolute and exists
        if not os.path.isabs(current_path):
            current_path = os.path.abspath(current_path)

        # Additional safety check: if path still doesn't exist or is not a directory, use a safe default
        if not os.path.exists(current_path) or not os.path.isdir(current_path):
            LogManager().warning(f"Browse directory: Invalid path '{current_path}', using safe default")
            # Use C:\ as absolute fallback on Windows, / on Unix
            current_path = 'C:\\' if os.name == 'nt' else '/'

        if not os.path.exists(current_path):
            LogManager().error(f"Browse directory: Path does not exist: {current_path}")
            return jsonify({
                "success": False,
                "error": f"Path does not exist: {current_path}"
            }), 400

        # If path is a file, get its parent directory
        if os.path.isfile(current_path):
            current_path = os.path.dirname(current_path)

        # List directories and files
        try:
            entries = []
            # Use os.scandir() instead of os.listdir() for better performance
            # scandir() returns DirEntry objects that cache stat() info
            with os.scandir(current_path) as it:
                for entry in it:
                    try:
                        # DirEntry.is_dir() and is_file() use cached stat info
                        # This is much faster than calling os.path.isdir/isfile
                        is_dir = entry.is_dir(follow_symlinks=False)
                        is_file = entry.is_file(follow_symlinks=False)

                        entries.append({
                            'name': entry.name,
                            'path': entry.path,
                            'is_directory': is_dir,
                            'is_file': is_file
                        })
                    except (PermissionError, OSError):
                        # Skip entries we can't access
                        continue

            # Sort: directories first, then files (case-insensitive)
            entries.sort(key=lambda x: (not x['is_directory'], x['name'].lower()))

            # Get parent directory
            parent_path = os.path.dirname(current_path) if current_path != os.path.dirname(current_path) else None

            return jsonify({
                "success": True,
                "current_path": current_path,
                "parent_path": parent_path,
                "entries": entries
            })
        except PermissionError:
            LogManager().warning(f"Browse directory: Permission denied for path: {current_path}")
            return jsonify({
                "success": False,
                "error": "Permission denied"
            }), 403
    except Exception as e:
        LogManager().error(f"Error browsing directory: {e}")
        import traceback
        LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/whitelist/process", methods=["POST"])
def add_process_to_whitelist():
    """Add a process to whitelist with hash calculation"""
    try:
        from flask import request
        data = request.get_json()

        if not data:
            return jsonify({
                "success": False,
                "error": "No data provided"
            }), 400

        process_path = data.get('path', '')
        if not process_path:
            return jsonify({
                "success": False,
                "error": "Process path is required"
            }), 400

        # Extract process name from path
        process_name = os.path.basename(process_path)

        # Use ConfigurationManager to add process with hash
        config = ConfigurationManager.get()
        success = config.add_process_to_whitelist(process_name, process_path, save=True)

        if success:
            # Get the added process details
            processes = config.get_whitelisted_processes_details()
            added_process = None
            for proc in processes:
                if proc.get("name") == process_name:
                    added_process = proc
                    break

            return jsonify({
                "success": True,
                "message": f"Process {process_name} added to whitelist with MD5 hash",
                "process": added_process
            })
        else:
            return jsonify({
                "success": False,
                "error": "Failed to add process to whitelist"
            }), 500

    except Exception as e:
        LogManager().error(f"Error adding process to whitelist: {e}")
        import traceback
        LogManager().error(f"Traceback: {traceback.format_exc()}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/whitelist/process/<process_name>", methods=["DELETE"])
def remove_process_from_whitelist(process_name):
    """Remove a process from whitelist"""
    try:
        config = ConfigurationManager.get()
        success = config.remove_process_from_whitelist(process_name, save=True)

        if success:
            return jsonify({
                "success": True,
                "message": f"Process {process_name} removed from whitelist"
            })
        else:
            return jsonify({
                "success": False,
                "error": "Process not found in whitelist"
            }), 404

    except Exception as e:
        LogManager().error(f"Error removing process from whitelist: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@main_bp.route("/api/whitelist/processes", methods=["GET"])
def get_whitelisted_processes():
    """Get all whitelisted processes with details"""
    try:
        config = ConfigurationManager.get()
        processes = config.get_whitelisted_processes_details()

        return jsonify({
            "success": True,
            "processes": processes
        })

    except Exception as e:
        LogManager().error(f"Error fetching whitelisted processes: {e}")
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
            # Listen to ALERT channel for processed alerts from AlertHandler
            async for event in broker.subscribe(Channel.ALERT):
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
                    severity = payload.get("severity", "Medium")
                    alert_obj = {
                        "id": unique_id,
                        "alert_id": payload.get("alert_id", f"alert-{alert_counter}"),
                        "type": "Security Alert",
                        "severity": severity,
                        "message": payload.get("description", str(event)),
                        "timestamp": metadata.timestamp,
                        "source": provider,
                        "process_name": payload.get("involved_process_name", "Unknown"),
                        "process_id": payload.get("involved_process_id"),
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

                    # Emit alert to all connected clients via WebSocket
                    socketio.emit('new_alert', alert_obj, namespace='/')

                    # Generate notification for High and Critical severity alerts
                    if severity in ["High", "Critical"]:
                        notification_obj = {
                            "id": f"notif-{unique_id}",
                            "type": "alert",
                            "severity": severity,
                            "title": f"{severity} Severity Alert",
                            "message": f"Ransomware activity detected: {payload.get('involved_process_name', 'Unknown')}",
                            "timestamp": datetime.now().isoformat(),
                            "data": alert_obj
                        }
                        socketio.emit('notification', notification_obj, namespace='/')
                        LogManager().warning(f"High-priority notification sent: [{severity}] {payload.get('involved_process_name', 'Unknown')}")

                    LogManager().trace(f"Alert emitted via WebSocket: [{severity}] {alert_obj['message']}")

        async def listen_system_events():
            # Listen to SYSTEM channel for monitor status and system activity
            async for event in broker.subscribe(Channel.SYSTEM):
                event_type = event.get_type()
                payload = event.get_payload()
                provider = event.get_provider()
                metadata = event.metadata

                if event_type == EventType.SYSTEM:
                    # Check if this is a SystemIndexer notification
                    notification_type = payload.get("type", "")

                    if notification_type == SystemIndexer.PROVIDER_NAME:
                        # SystemIndexer notification - send directly to frontend
                        notification_obj = {
                            "id": f"notif-indexer-{int(datetime.now().timestamp() * 1000)}",
                            "type": notification_type,
                            "severity": payload.get("severity", "Info"),
                            "title": payload.get("title", "System Indexer"),
                            "message": payload.get("message", "System indexer notification"),
                            "timestamp": payload.get("timestamp", datetime.now().isoformat()),
                            "data": payload.get("data", {})
                        }
                        socketio.emit('notification', notification_obj, namespace='/')
                        LogManager().info(f"SystemIndexer notification sent: [{notification_obj['severity']}] {notification_obj['title']}")
                        continue

                    # Handle other SYSTEM events (performance metrics, monitor status)
                    event_detail = payload.get("event_type_detail") or payload.get("event_detail", "")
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
                        status = details.get("status", "active")
                        monitor_data = {
                            "name": monitor_name,
                            "status": status,
                            "events_processed": details.get("events_processed", 0),
                            "last_update": details.get("last_update", metadata.timestamp)
                        }

                        # Store in both places for backward compatibility
                        monitor_stats[monitor_name] = monitor_data

                        # Store in SessionManager for centralized access
                        SessionManager.get().update_monitor_status(monitor_name, monitor_data)

                        # Emit monitor status update
                        socketio.emit('monitor_update', monitor_data, namespace='/')

                        # Generate notification for monitor status changes
                        if status in ["stopped", "error", "stale"]:
                            notification_obj = {
                                "id": f"notif-monitor-{monitor_name}-{int(datetime.now().timestamp() * 1000)}",
                                "type": "monitor_status",
                                "severity": "Medium" if status == "stale" else "High",
                                "title": "Monitor Status Change",
                                "message": f"Monitor '{monitor_name}' status changed to: {status}",
                                "timestamp": datetime.now().isoformat(),
                                "data": monitor_data
                            }
                            socketio.emit('notification', notification_obj, namespace='/')
                            LogManager().info(f"Monitor status notification sent: {monitor_name} -> {status}")

                        LogManager().trace(f"Monitor update emitted via WebSocket: {monitor_name} - {monitor_data['events_processed']} events")

                    else:
                        # Other system activity - generate notification
                        notification_obj = {
                            "id": f"notif-system-{int(datetime.now().timestamp() * 1000)}",
                            "type": "system_activity",
                            "severity": "Low",
                            "title": "System Activity",
                            "message": f"{event_detail}: {details.get('message', 'System event occurred')}",
                            "timestamp": datetime.now().isoformat(),
                            "data": details
                        }
                        socketio.emit('notification', notification_obj, namespace='/')

        # Run both listeners concurrently
        async def run_listeners():
            await asyncio.gather(
                listen_alerts(),
                listen_system_events()
            )

        loop.run_until_complete(run_listeners())

    thread = threading.Thread(target=update_alerts, daemon=True)
    thread.start()

    # Start periodic monitor status updater
    def update_monitor_heartbeat():
        """Periodically update monitor last_update timestamps for active monitors"""
        import time
        from backend.core.session_manager import SessionManager
        from backend.core.task_manager import TaskManager

        while True:
            try:
                time.sleep(20)  # Update every 20 seconds

                task_manager = TaskManager.get()
                session_manager = SessionManager.get()

                # Get all available monitors
                all_monitors = session_manager.get_available_monitor_names()

                for monitor_name in all_monitors:
                    # Only update if monitor is actually running
                    if task_manager.is_task_running(monitor_name):
                        # Get current monitor status
                        current_status = session_manager.get_monitor_status(monitor_name) or {}

                        # Update last_update timestamp
                        current_status['last_update'] = datetime.now().isoformat()

                        # Preserve other status fields
                        if 'name' not in current_status:
                            current_status['name'] = monitor_name
                        if 'status' not in current_status:
                            current_status['status'] = 'active'
                        if 'events_processed' not in current_status:
                            current_status['events_processed'] = 0

                        # Update in SessionManager
                        session_manager.update_monitor_status(monitor_name, current_status)

                        # Also update the global monitor_stats
                        monitor_stats[monitor_name] = current_status

                        # Emit monitor update via WebSocket
                        socketio.emit('monitor_update', current_status, namespace='/')

                        LogManager().trace(f"Monitor heartbeat: {monitor_name} updated")

            except Exception as e:
                LogManager().error(f"Error in monitor heartbeat updater: {e}")

    heartbeat_thread = threading.Thread(target=update_monitor_heartbeat, daemon=True)
    heartbeat_thread.start()
    LogManager().info("Monitor heartbeat updater started")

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
