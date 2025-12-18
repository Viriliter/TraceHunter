import sys
from concurrent.futures import ThreadPoolExecutor
import signal
from typing import Any

from flask import Flask
from flask_socketio import SocketIO
from flask_cors import CORS

from backend.version import __version__, __author__, __project_name__

from backend.core.configuration_manager import ConfigurationManager
from backend.core.session_manager import SessionManager
from backend.core.task_manager import TaskManager
from backend.core.message_broker import MessageBroker
from backend.core.redis_state_manager import RedisStateManager
from backend.core.system_indexer import SystemIndexer
from backend.core.notification_handler import NotificationHandler

from backend.controller.monitor_handler import MonitorHandler
from backend.controller.detection_engine import DetectionEngine
from backend.controller.alert_handler import AlertHandler

from backend.monitors.filesystem_monitor import FilesystemMonitor
from backend.monitors.io_monitor import IOMonitor
from backend.monitors.test_monitor import TestMonitor
from backend.monitors.performance_monitor import PerformanceMonitor
from backend.monitors.process_monitor import ProcessMonitor
from backend.monitors.registery_monitor import RegistryMonitor

from backend.routes import register_routes, register_websockets

from backend.executor.executor import Executor

from backend.utils import performance_tracker
from backend.utils.performance_tracker import performance_monitor, PerformanceTracker
from backend.utils.logging import LogManager, ConsoleHandler, FileHandler, RotatingFileHandler, LogLevel

# Load configuration
CONFIG = ConfigurationManager()

# Create a global log manager
LOG_MANAGER = LogManager()

# Initialize Redis State Manager with configuration
STATE_MANAGER = RedisStateManager()

# Global references - use configuration for Redis settings
BROKER = MessageBroker(host=ConfigurationManager.get().get_redis_host(), port=ConfigurationManager.get().get_redis_port())
THREAD_EXECUTOR = ThreadPoolExecutor(max_workers=4)
SESSION_MANAGER = SessionManager()
TASK_MANAGER = TaskManager()
SOCKETIO = None
SYSTEM_INDEXER = SystemIndexer()
NOTIFICATION_HANDLER = None

IS_SHUTDOWN_INITIATED = False

_app_initialized = False

# --------------------------
# EVENT LOOP TASK LAUNCHER
# --------------------------
def run_async_tasks():
    """Runs all async services in a single asyncio loop."""

    global BROKER, SYSTEM_INDEXER

    LogManager.get().info("Starting tasks based on configuration...", source="INIT")

    # Set broker in SessionManager for task reinitialization
    SessionManager.get().set_broker(BROKER)

    # Set broker and task manager in SystemIndexer for notifications and shutdown detection
    SYSTEM_INDEXER.set_message_broker(BROKER)
    SYSTEM_INDEXER.set_task_manager(TASK_MANAGER)

    # Check if system indexing is enabled and needed
    if ConfigurationManager.get().is_system_indexer_enabled():
        if SYSTEM_INDEXER.needs_indexing():
            LogManager.get().info("System indexing required. Starting indexing process...", source="INIT")

            # Load existing index if available, otherwise perform full indexing
            if not SYSTEM_INDEXER.load_index():
                # Perform indexing in a blocking manner (before starting monitors)
                # This ensures monitors don't start until indexing is complete

                def on_progress(progress: float, operation: str, step="", current_file="", stats: Any=None):
                    """Callback to broadcast indexing progress via SocketIO"""
                    if SOCKETIO:
                        try:
                            payload = {
                                'progress': progress,
                                'operation': operation,
                                'step': step,
                                'current_file': current_file,
                                'complete': progress >= 100.0
                            }

                            # Add statistics if provided
                            if stats:
                                payload['stats'] = stats

                            SOCKETIO.emit('indexing_progress', payload)
                        except Exception as e:
                            LogManager.get().error(f"Error broadcasting indexing progress: {e}", source="INIT")

                SYSTEM_INDEXER.add_progress_callback(on_progress)

                # Perform indexing
                success = SYSTEM_INDEXER.perform_indexing()

                if not success:
                    LogManager.get().error("System indexing failed. Continuing with startup...", source="INIT")
                else:
                    LogManager.get().info("System indexing completed successfully.", source="INIT")
        else:
            LogManager.get().info("System index already exists and is up to date.", source="INIT")
            SYSTEM_INDEXER.load_index()
    else:
        LogManager.get().info("System indexing is disabled in configuration. Skipping indexing process.", source="INIT")

    # Always-enabled core tasks (Handlers and Executors)
    core_tasks = {
        "MonitorHandler": MonitorHandler,
        "DetectionEngine": DetectionEngine,
        "AlertHandler": AlertHandler,
        "Executor": Executor,
    }

    # Monitor tasks that can be enabled/disabled via configuration
    monitor_tasks = {
        "FilesystemMonitor": FilesystemMonitor,
        "IOMonitor": IOMonitor,
        "TestMonitor": TestMonitor,
        "PerformanceMonitor": PerformanceMonitor,
        "ProcessMonitor": ProcessMonitor,
        "RegistryMonitor": RegistryMonitor,
    }

    # Register all available monitors in SessionManager
    for monitor_name, monitor_class in monitor_tasks.items():
        SessionManager.get().register_available_monitor(monitor_name, monitor_class)

    # Start core tasks (always enabled) and register them for auto-restart
    for task_name, task_class in core_tasks.items():
        try:
            task_instance = task_class(BROKER)
            TaskManager.get().add(task_instance)

            # Register core task in SessionManager for auto-restart
            SessionManager.get().register_core_task(task_name, task_instance, task_class)

            LogManager.get().info(f"Core task '{task_name}' started and registered for auto-restart.", source="INIT")
        except Exception as e:
            LogManager.get().error(f"Failed to initialize core task '{task_name}': {e}", source="INIT")

    # Start monitor tasks based on configuration (only after indexing is complete)
    LogManager.get().info("Starting monitors...", source="INIT")
    for task_name, task_class in monitor_tasks.items():
        if ConfigurationManager.get().is_task_enabled(task_name):
            try:
                task_instance = task_class(BROKER)
                TaskManager.get().add(task_instance)
                LogManager.get().info(f"Monitor task '{task_name}' enabled and started.", source="INIT")
            except Exception as e:
                LogManager.get().error(f"Failed to initialize monitor task '{task_name}': {e}", source="INIT")
        else:
            LogManager.get().debug(f"Monitor task '{task_name}' is disabled in configuration.", source="INIT")

    TaskManager.get().run_forever()

def shutdown(signum=None, frame=None):
    global IS_SHUTDOWN_INITIATED

    if IS_SHUTDOWN_INITIATED:
        return  # Prevent multiple invocations
    IS_SHUTDOWN_INITIATED = True

    """Gracefully shutdown the application."""
    print("\n")  # For a new line after Ctrl+C
    LogManager.get().info("Shutdown signal received (Ctrl+C). Stopping all tasks...", source="SYSTEM")

    try:
        # Disable auto-restart before shutting down tasks
        SessionManager.get().disable_auto_restart()
        LogManager.get().debug("Auto-restart disabled for shutdown", source="SYSTEM")
    except Exception as e:
        LogManager.get().error(f"Error disabling auto-restart: {type(e).__name__}: {str(e)}", source="SYSTEM")

    try:
        # First, stop all tasks
        TaskManager.get().shutdown()
    except Exception as e:
        LogManager.get().error(f"Error during task shutdown: {type(e).__name__}: {str(e)}", source="SYSTEM")

    try:
        # Stop the thread executor
        if THREAD_EXECUTOR:
            THREAD_EXECUTOR.shutdown(wait=True)
    except Exception as e:
        LogManager.get().error(f"Error shutting down thread executor: {type(e).__name__}: {str(e)}", source="SYSTEM")

    try:
        # Close the message broker
        if BROKER:
            BROKER.close_sync()
    except Exception as e:
        LogManager.get().error(f"Error closing message broker: {type(e).__name__}: {str(e)}", source="SYSTEM")

    # Print the performance report before exiting
    if performance_tracker.PERFORMANCE_TRACKING_ENABLED:
        try:
            LogManager.get().info("Generating performance metrics report...", source="SYSTEM")
            PerformanceTracker.get().print_report()
        except Exception as e:
            LogManager.get().error(f"Error generating performance report: {type(e).__name__}: {str(e)}", source="SYSTEM")

    # Give a moment for logs to flush
    LogManager.get().info("Exiting application...", source="SYSTEM")
    import time
    time.sleep(0.2)
    sys.exit(0)

def create_app():
    global BROKER, THREAD_EXECUTOR, SOCKETIO, _app_initialized

    # Register signal handlers FIRST (before Flask takes over)
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # Configure logging from configuration file (only once)
    if not _app_initialized:
        # Get log level from configuration
        LogManager.get().set_level(ConfigurationManager.get().get_log_level())
        LogManager.get().clear_handlers()

        # Add console handler if enabled
        if ConfigurationManager.get().get_console_log_enabled():
            LogManager.get().add_handler(ConsoleHandler())
            LogManager.get().debug("Console logging enabled.", source="INIT")

        # Add file handler if enabled
        if ConfigurationManager.get().get_file_log_enabled():
            log_file_path = ConfigurationManager.get().get_log_file_path()
            max_size_mb = ConfigurationManager.get().get_log_max_size_mb()
            backup_count = ConfigurationManager.get().get_log_backup_count()
            max_time_hours = ConfigurationManager.get().get_log_max_time_hours()

            # Use RotatingFileHandler if size or time limits are configured
            if max_size_mb or max_time_hours:
                LogManager.get().add_handler(
                    RotatingFileHandler(
                        path=log_file_path,
                        max_size_mb=max_size_mb if max_size_mb else None,
                        max_log_time_hours=max_time_hours,
                        backup_count=backup_count
                    )
                )
                LogManager.get().debug(
                    f"Rotating file logging enabled: {log_file_path} "
                    f"(max_size: {max_size_mb}MB, max_time: {max_time_hours}h, backups: {backup_count})",
                    source="INIT"
                )
            else:
                # Fallback to basic FileHandler if no rotation configured
                LogManager.get().add_handler(FileHandler(path=log_file_path))
                LogManager.get().debug(f"File logging enabled: {log_file_path}", source="INIT")

    # Ensure Flask finds templates and static assets in frontend/
    app = Flask(
        __name__,
        template_folder='../frontend/templates',
        static_folder='../frontend/static',
        static_url_path='/static',
    )

    # --- Security hardening: CORS and headers ---
    # Allow only the Angular dev server origins instead of wildcard
    allowed_origins = [
        "http://localhost:4200",
        "http://127.0.0.1:4200",
        "http://localhost:4100",  # self-origin if served directly
        "http://127.0.0.1:4100",
    ]

    CORS(
        app,
        resources={r"/api/*": {"origins": allowed_origins}},
        methods=["GET", "POST", "PUT", "DELETE"],
        supports_credentials=False,
        allow_headers=["Content-Type", "X-Requested-With", "Authorization"],
        expose_headers=["Content-Security-Policy"]
    )

    # Add security headers to all responses
    @app.after_request
    def add_security_headers(response):
        csp = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "connect-src 'self' http://localhost:4100 ws://localhost:4100 http://127.0.0.1:4100 ws://127.0.0.1:4100; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers.setdefault('Content-Security-Policy', csp)
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'no-referrer')
        response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
        return response

    # Require AJAX header and JSON for state-changing API calls
    @app.before_request
    def csrf_like_protection():
        from flask import request, abort
        if request.path.startswith('/api/') and request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            # Enforce content type and custom header to mitigate CSRF
            xr = request.headers.get('X-Requested-With', '')
            if xr.lower() != 'xmlhttprequest':
                abort(403, description='Forbidden: missing X-Requested-With header')
            # Enforce JSON payload for mutating operations
            if request.method in ('POST', 'PUT', 'PATCH') and not request.is_json:
                abort(415, description='Unsupported Media Type: JSON required')

    # Initialize SocketIO with optimized settings and restricted CORS origins
    try:
        import eventlet
        SOCKETIO = SocketIO(
            app,
            cors_allowed_origins=allowed_origins,
            async_mode='eventlet',
            logger=False,
            engineio_logger=False
        )
        LogManager.get().debug("SocketIO initialized with eventlet async mode", source="INIT")
    except ImportError:
        try:
            import gevent
            SOCKETIO = SocketIO(
                app,
                cors_allowed_origins=allowed_origins,
                async_mode='gevent',
                logger=False,
                engineio_logger=False
            )
            LogManager.get().debug("SocketIO initialized with gevent async mode", source="INIT")
        except ImportError:
            SOCKETIO = SocketIO(
                app,
                cors_allowed_origins=allowed_origins,
                async_mode='threading',
                logger=False,
                engineio_logger=False,
                ping_timeout=60,
                ping_interval=25
            )
            LogManager.get().warning(
                "SocketIO using threading mode (eventlet/gevent not installed). Install eventlet for better WebSocket performance.",
                source="INIT"
            )

    # Create and register NotificationHandler
    NOTIFICATION_SERVICE = NotificationHandler(BROKER, SOCKETIO)
    register_websockets(SOCKETIO, NOTIFICATION_SERVICE)
    register_routes(app)

    LogManager.get().info(
        f"Backend initialized and service executor is running. (Session ID: {SessionManager.get().get_session_id()})",
        source="INIT"
    )
    LogManager.get().info(
        f"Configuration loaded - Environment: {ConfigurationManager.get().get_value('application.environment')}",
        source="INIT"
    )
    _app_initialized = True

    # Submit async event loop to executor
    THREAD_EXECUTOR.submit(run_async_tasks)

    return app, SOCKETIO
