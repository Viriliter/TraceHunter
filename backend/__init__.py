import asyncio
import os
import sys
from concurrent.futures import ThreadPoolExecutor
import signal

from flask import Flask
from flask_socketio import SocketIO
from flask_cors import CORS

from backend.utils.logging import LogManager, ConsoleHandler, FileHandler, LogLevel

from backend.core.session_manager import SessionManager
from backend.core.task_manager import TaskManager
from backend.core.message_broker import MessageBroker

from backend.controller.monitor_handler import MonitorHandler

from backend.monitors.filesystem_monitor import FilesystemMonitor
from backend.monitors.io_monitor import IOMonitor
from backend.monitors.entropy_monitor import EntropyMonitor
from backend.monitors.test_monitor import TestMonitor
from backend.monitors.performance_monitor import PerformanceMonitor

from backend.routes import register_routes
from backend.executor.executor import Executor

# Global references
BROKER = MessageBroker(host="localhost", port=6379)
EXECUTOR = ThreadPoolExecutor(max_workers=4)
LOG_MANAGER = LogManager()
SESSION_MANAGER = SessionManager()
TASK_MANAGER = TaskManager()
SOCKETIO = None

_app_initialized = False

# Get log level filter from the environment variables (0=NOTSET, 10=DEBUG, 20=INFO, 30=WARNING, 40=ERROR, 50=CRITICAL)
LOG_LEVEL_FILTER = int(os.environ.get('LOG_LEVEL_FILTER', '0'))

# --------------------------
# EVENT LOOP TASK LAUNCHER
# --------------------------
def run_async_tasks():
    """Runs all async services in a single asyncio loop."""

    global BROKER, TASK_MANAGER

    # Handlers
    TASK_MANAGER.add(MonitorHandler(BROKER))
    TASK_MANAGER.add(Executor(BROKER))

    # Monitors
    TASK_MANAGER.add(FilesystemMonitor(BROKER))
    TASK_MANAGER.add(IOMonitor(BROKER))
    TASK_MANAGER.add(TestMonitor(BROKER))
    TASK_MANAGER.add(PerformanceMonitor(BROKER))
    #TASK_MANAGER.add(EntropyMonitor(BROKER))
    #TASK_MANAGER.add(RegistryMonitor(BROKER))

    TASK_MANAGER.run_forever()

def shutdown():
    """Gracefully shutdown the application."""
    global EXECUTOR, TASK_MANAGER
    TASK_MANAGER.shutdown()
    sys.exit()

def create_app():
    global BROKER, EXECUTOR, SOCKETIO, _app_initialized

    # Configure logging (only once)
    if not _app_initialized:
        LOG_MANAGER.set_level(LOG_LEVEL_FILTER)
        LOG_MANAGER.clear_handlers()
        LOG_MANAGER.add_handler(ConsoleHandler())

    # Ensure Flask finds templates and static assets in frontend/
    app = Flask(
        __name__,
        template_folder='../frontend/templates',
        static_folder='../frontend/static',
        static_url_path='/static',
    )

    # Enable CORS
    CORS(app)

    # Initialize SocketIO
    SOCKETIO = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

    # Import routes
    register_routes(app, BROKER, SOCKETIO)

    # Register signal handler only in main thread
    signal.signal(signal.SIGINT, lambda s, f: shutdown())

    LogManager.get().info(f"Backend initialized and service executor is running. (Session ID: {SESSION_MANAGER.get_session_id()})", source="INIT")
    _app_initialized = True

    # Submit async event loop to executor
    EXECUTOR.submit(run_async_tasks)

    return app, SOCKETIO
