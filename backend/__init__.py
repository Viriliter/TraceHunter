import asyncio
from asyncio import AbstractEventLoop
from concurrent.futures import ThreadPoolExecutor
import signal

from flask import Flask
from flask_socketio import SocketIO

from backend.core.message_broker import MessageBroker
from backend.analysis.engine import DecisionEngine

from backend.monitors.filesystem_monitor import start_file_monitor
from backend.monitors.io_monitor import start_io_monitor
from backend.monitors.entropy_monitor import start_entropy_monitor

from backend.app.routes import register_routes
from backend.executor.executor import run_executor

BROKER = MessageBroker(host="localhost", port=6379)

EXECUTOR = ThreadPoolExecutor(max_workers=4)

TASKS: list[asyncio.Task] = []

# --------------------------
# EVENT LOOP TASK LAUNCHER
# --------------------------
def run_async_tasks(tasks: list[asyncio.Task]):
    """Runs all async services in a single asyncio loop (thread-safe)."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    tasks.clear()

    decision_engine = DecisionEngine(BROKER)
    tasks.append(loop.create_task(decision_engine.run()))

    # Add executor tasks
    tasks.append(loop.create_task(run_executor(BROKER)))

    # Add monitor tasks
    tasks.append(loop.create_task(start_file_monitor(BROKER)))
    tasks.append(loop.create_task(start_io_monitor(BROKER)))
    #tasks.append(loop.create_task(start_entropy_monitor(broker)))
    #tasks.append(loop.create_task(start_registry_monitor(broker)))

    print("[INIT] Background services started.")
    loop.run_forever()

def create_app():
    # Ensure Flask finds templates and static assets in frontend/
    app = Flask(
        __name__,
        template_folder='../frontend/templates',
        static_folder='../frontend/static',
        static_url_path='/static',
    )

    socketio = SocketIO(app, cors_allowed_origins="*")

    # Import routes (after app creation)
    register_routes(app, BROKER)

    def shutdown():
        print("Background services are shutting down...")
        loop = None
        for task in TASKS:
            task.cancel()
            loop = task.get_loop() if loop is None else None

        loop.stop()

    signal.signal(signal.SIGINT, lambda s, f: shutdown())

    # Submit async event loop to executor (runs in background)
    EXECUTOR.submit(run_async_tasks, TASKS)

    print("[INIT] Flask app initialized and services executor running.")
    return app

if __name__ == '__main__':
    app = create_app()
    print("[SYSTEM] Launching Flask server at http://127.0.0.1:5000 ...")
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
