import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
import signal

from flask import Flask
from flask_socketio import SocketIO

from backend.core.session_manager import SessionManager
from backend.utils.logging import LogManager, ConsoleHandler, FileHandler, LogLevel

from backend.core.message_broker import MessageBroker
from backend.controller.monitor_handler import MonitorHandler

from backend.monitors.filesystem_monitor import start_file_monitor
from backend.monitors.io_monitor import start_io_monitor
from backend.monitors.entropy_monitor import start_entropy_monitor

from backend.routes import register_routes
from backend.executor.executor import run_executor

# Global references
BROKER = None
EXECUTOR = None
TASKS = []
_app_initialized = False

# --------------------------
# EVENT LOOP TASK LAUNCHER
# --------------------------
def run_async_tasks(tasks: list[asyncio.Task]):
    """Runs all async services in a single asyncio loop."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    tasks.clear()

    monitor_handler = MonitorHandler(BROKER)
    tasks.append(loop.create_task(monitor_handler.run()))

    # Add executor tasks
    tasks.append(loop.create_task(run_executor(BROKER)))

    # Add monitor tasks
    #tasks.append(loop.create_task(start_file_monitor(BROKER)))
    tasks.append(loop.create_task(start_io_monitor(BROKER)))
    # tasks.append(loop.create_task(start_entropy_monitor(BROKER)))
    # tasks.append(loop.create_task(start_registry_monitor(BROKER)))

    LogManager.get().info("Background services started.", source="INIT")
    loop.run_forever()

def create_app():
    global BROKER, EXECUTOR, TASKS, _app_initialized

    # Configure logging (only once)
    if not _app_initialized:
        logger = LogManager.get()
        logger.clear_handlers()
        logger.add_handler(ConsoleHandler())

    # Initialize broker and executor
    BROKER = MessageBroker(host="localhost", port=6379)
    EXECUTOR = ThreadPoolExecutor(max_workers=4)
    TASKS = []

    # Ensure Flask finds templates and static assets in frontend/
    app = Flask(
        __name__,
        template_folder='../frontend/templates',
        static_folder='../frontend/static',
        static_url_path='/static',
    )

    socketio = SocketIO(app, cors_allowed_origins="*")

    # Import routes
    register_routes(app, BROKER)

    def shutdown():
        LogManager.get().info("Background services are shutting down...", source="INIT")
        loop = None
        # Cancel all tasks and capture the loop from the first task
        for task in list(TASKS):
            if loop is None:
                try:
                    loop = task.get_loop()
                except Exception:
                    loop = None
            try:
                task.cancel()
            except Exception:
                pass
        if loop is not None:
            # Thread-safe stop
            loop.call_soon_threadsafe(loop.stop)
        sys.exit()

    # Register signal handler only in main thread
    signal.signal(signal.SIGINT, lambda s, f: shutdown())

    # Submit async event loop to executor
    EXECUTOR.submit(run_async_tasks, TASKS)

    session_manager = SessionManager()
    LogManager.get().info(f"Backend initialized and service executor is running. (Session ID: {session_manager.get_session_id()})", source="INIT")
    _app_initialized = True
    return app
