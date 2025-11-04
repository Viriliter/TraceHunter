import asyncio
import threading
from typing import Callable, Optional

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask

SHUTDOWN_TIMEOUT = 15.0  # seconds
TASK_STOP_TIMEOUT = 5.0  # seconds

class TaskManager:
    __instance: Optional['TaskManager'] = None
    __lock = threading.RLock()

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(TaskManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return  # prevent re-initialization

        try:
            self.__loop = asyncio.get_running_loop()
        except RuntimeError:
            self.__loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.__loop)

        self.__tasks: dict[str, asyncio.Task] = {}
        self.__shutdown = False
        self.__watchdog_task: Optional[asyncio.Task] = None  # Track watchdog task separately
        self._initialized = True

    @classmethod
    def get(cls) -> 'TaskManager':
        """
        Get the singleton instance of TaskManager.
        Returns:
            The singleton TaskManager instance
        """
        return cls()

    def add(self, task: BaseTask) -> asyncio.Task:
        """Create and store a task from a coroutine, optionally tagged with a name."""
        task_name = task.task_name

        if self.__tasks.get(task_name) is not None:
            LogManager.get().warning(f"Task '{task_name}' already exists and will be ignored.", source="TaskManager")
            return self.__tasks[task_name]

        # Store reference to task manager in the task object
        task._task_manager_ref = self
        task._async_task_ref = None

        async_task = self.__loop.create_task(task.run())
        task._async_task_ref = async_task
        self.__tasks[task_name] = async_task

        LogManager.get().trace(f"Task '{task_name}' added.", source="TaskManager")
        return async_task

    def run_forever(self) -> None:
        LogManager.get().info("Background services started.", source="TaskManager")

        # Start watchdog before running the loop and store the task reference
        try:
            self.__watchdog_task = self.__loop.create_task(self.watchdog())
        except Exception as e:
            LogManager.get().error(f"Failed to start watchdog: {e}", source="TaskManager")

        try:
            self.__loop.run_forever()
        except Exception as e:
            LogManager.get().exception(str(e), source="TaskManager")
            self.shutdown()

    def shutdown(self) -> None:
        LogManager.get().info("Shutting down background services...", source="TaskManager")

        # Set shutdown flag to stop watchdog
        self.__shutdown = True

        # Wait for watchdog to stop first before stopping other tasks
        if self.__watchdog_task and not self.__watchdog_task.done():
            LogManager.get().trace("Waiting for watchdog to stop...", source="TaskManager")
            try:
                # Wait for watchdog to finish (it should exit quickly after __shutdown is set)
                future = asyncio.run_coroutine_threadsafe(
                    asyncio.wait_for(self.__watchdog_task, timeout=3.0),
                    self.__loop
                )
                future.result(timeout=4.0)
                LogManager.get().trace("Watchdog stopped successfully", source="TaskManager")
            except asyncio.TimeoutError:
                LogManager.get().trace("Watchdog did not stop within timeout, cancelling it", source="TaskManager")
                self.__watchdog_task.cancel()
            except Exception as e:
                LogManager.get().error(f"Error waiting for watchdog: {e}", source="TaskManager")

        # Now create a future and wait for stop_all to complete
        future = asyncio.run_coroutine_threadsafe(self.stop_all(), self.__loop)

        graceful_shutdown = False
        try:
            # Wait for stop_all to complete (with timeout)
            future.result(timeout=SHUTDOWN_TIMEOUT)
            graceful_shutdown = True
            LogManager.get().info("All tasks stopped gracefully.", source="TaskManager")
        except TimeoutError:
            LogManager.get().error(f"Shutdown timeout after {SHUTDOWN_TIMEOUT} seconds. Forcing task cancellation...", source="TaskManager")
            # Force cancel all remaining tasks
            self._force_cancel_all_tasks()
        except Exception as e:
            LogManager.get().error(f"Error during shutdown: {type(e).__name__}: {e}", source="TaskManager")
            # Force cancel all remaining tasks on error
            self._force_cancel_all_tasks()
        finally:
            # Give cancelled tasks a moment to finish
            if not graceful_shutdown:
                import time
                time.sleep(0.5)

            # Now stop the loop
            self.__loop.call_soon_threadsafe(self.__loop.stop)

            # Wait for loop to stop
            timeout_counter = 0
            while self.__loop.is_running() and timeout_counter < 50:  # Max 5 seconds
                import time
                time.sleep(0.1)
                timeout_counter += 1

            if self.__loop.is_running():
                LogManager.get().warning("Event loop did not stop gracefully", source="TaskManager")

    def _force_cancel_all_tasks(self) -> None:
        """Forcefully cancel all remaining tasks (used during emergency shutdown)"""
        LogManager.get().warning(f"Force cancelling {len(self.__tasks)} remaining tasks...", source="TaskManager")

        for task_name, task in list(self.__tasks.items()):
            try:
                if not task.done():
                    task.cancel()
                    LogManager.get().debug(f"Cancelled task: {task_name}", source="TaskManager")
            except Exception as e:
                LogManager.get().error(f"Error cancelling task '{task_name}': {e}", source="TaskManager")

        # Clear the task dictionary
        self.__tasks.clear()
        LogManager.get().info("All tasks forcefully cancelled.", source="TaskManager")

    def submit_to_executor(self, executor, fn: Callable) -> None:
        executor.submit(fn, self.__tasks)

    async def stop(self, name: str, timeout: float = TASK_STOP_TIMEOUT) -> bool:
        """Gracefully stop a task by name with timeout."""
        async_task = self.__tasks.get(name)

        if not async_task:
            LogManager.get().warning(f"Task '{name}' not found.", source="TaskManager")
            return False

        # Get the task object from the async task
        task_obj = None
        for task_instance in [t for t in self.__tasks.values()]:
            if hasattr(task_instance, 'get_coro'):
                coro = task_instance.get_coro()
                if hasattr(coro, 'cr_frame') and coro.cr_frame:
                    # Try to find the BaseTask instance
                    for var in coro.cr_frame.f_locals.values():
                        if isinstance(var, BaseTask) and var.task_name == name:
                            task_obj = var
                            break
                if task_obj:
                    break

        LogManager.get().info(f"Stopping task '{name}'...", source="TaskManager")

        # Request stop if we found the task object
        if task_obj:
            task_obj.stop()

        try:
            # Wait for task to finish with timeout
            await asyncio.wait_for(async_task, timeout=timeout)
            LogManager.get().info(f"Task '{name}' stopped gracefully.", source="TaskManager")
        except asyncio.TimeoutError:
            LogManager.get().warning(f"Task '{name}' did not stop within {timeout}s, canceling...", source="TaskManager")
            async_task.cancel()
            try:
                await async_task
            except asyncio.CancelledError:
                pass
        except asyncio.CancelledError:
            LogManager.get().info(f"Task '{name}' was cancelled.", source="TaskManager")
        except Exception as e:
            LogManager.get().error(f"Error stopping task '{name}': {e}", source="TaskManager")

        # Cleanup task if we found it
        if task_obj:
            try:
                await task_obj.cleanup()
            except Exception as e:
                LogManager.get().error(f"Error during cleanup of task '{name}': {e}", source="TaskManager")

        # Remove from tracking - dict.pop() is NOT a coroutine, it's a regular method
        self.__tasks.pop(name, None)

        return True

    def stop_sync(self, name: str, timeout: float = TASK_STOP_TIMEOUT) -> bool:
        """Synchronous wrapper for stop() to be called from non-async code."""
        future = asyncio.run_coroutine_threadsafe(self.stop(name, timeout), self.__loop)
        try:
            return future.result(timeout=timeout + 1.0)
        except Exception as e:
            LogManager.get().error(f"Error in stop_sync for '{name}': {e}", source="TaskManager")
            return False

    async def restart(self, name: str, new_task: BaseTask, timeout: float = TASK_STOP_TIMEOUT) -> Optional[asyncio.Task]:
        """Stop an existing task and start a new one with the same name."""
        # Stop existing task if it exists
        if name in self.__tasks:
            await self.stop(name, timeout)

        # Reset the new task to ensure clean state
        new_task.reset()

        # Add and start the new task
        LogManager.get().info(f"Restarting task '{name}' from scratch.", source="TaskManager")
        return self.add(new_task)

    def cancel(self, name: str):
        """Cancel a task immediately without graceful shutdown."""
        task = self.__tasks.get(name)
        if task:
            task.cancel()
            self.__tasks.pop(name, None)

    def cancel_all(self):
        """Immediately cancel all tasks without graceful shutdown."""
        for task in self.__tasks.values():
            try:
                task.cancel()
            except Exception:
                pass
        self.__tasks.clear()

    def get_all_task_names(self):
        """Get list of all currently running task names."""
        return list(self.__tasks.keys())

    def is_task_running(self, task_name: str) -> bool:
        """Check if a task is currently running."""
        task = self.__tasks.get(task_name)
        if task is None:
            return False
        return not task.done()

    def get_task_status(self, task_name: str) -> dict:
        """Get detailed status of a specific task."""
        task = self.__tasks.get(task_name)
        if task is None:
            return {
                "name": task_name,
                "status": "not_running",
                "running": False,
                "done": True
            }

        return {
            "name": task_name,
            "status": "running" if not task.done() else "stopped",
            "running": not task.done(),
            "done": task.done(),
            "cancelled": task.cancelled() if task.done() else False
        }

    async def stop_all(self, timeout: float = 10.0) -> None:
        """Gracefully stop all tasks."""
        LogManager.get().info("Stopping all tasks...", source="TaskManager")

        task_names = list(self.__tasks.keys())

        if not task_names:
            LogManager.get().info("No tasks to stop.", source="TaskManager")
            return

        stop_tasks = [self.stop(name, timeout) for name in task_names]

        if stop_tasks:
            results = await asyncio.gather(*stop_tasks, return_exceptions=True)

            # Check for any exceptions
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    LogManager.get().error(
                        f"Error stopping task '{task_names[i]}': {type(result).__name__}: {result}",
                        source="TaskManager"
                    )

        LogManager.get().info("All tasks stopped.", source="TaskManager")

    async def watchdog(self):
        """Monitor tasks and automatically restart core tasks if they exit unexpectedly"""
        LogManager.get().debug("Watchdog started", source="TaskManager")

        while not self.__shutdown:
            try:
                # Use interruptible sleep by waiting for shutdown flag with timeout
                # This allows immediate exit when shutdown is requested
                try:
                    await asyncio.wait_for(
                        asyncio.Event().wait(),  # Wait forever (or until cancelled)
                        timeout=5.0  # But timeout after 5 seconds to check tasks
                    )
                except asyncio.TimeoutError:
                    pass  # Timeout is expected - time to check tasks

                # Check shutdown flag again after sleep
                if self.__shutdown:
                    break

                # Create a snapshot of tasks to avoid dictionary size change during iteration
                tasks_snapshot = list(self.__tasks.items())

                for name, task in tasks_snapshot:
                    # Skip if task was already removed from tracking (e.g., by stop() method)
                    if name not in self.__tasks:
                        continue

                    # Skip if task is still running
                    if not task.done():
                        continue

                    # Task has exited - check if it exited with an exception
                    try:
                        exception = task.exception()
                        if exception:
                            LogManager.get().error(
                                f"Task '{name}' exited with exception: {type(exception).__name__}: {exception}",
                                source="TaskManager"
                            )
                        else:
                            LogManager.get().warning(f"Task '{name}' exited unexpectedly", source="TaskManager")
                    except asyncio.CancelledError:
                        LogManager.get().info(f"Task '{name}' was cancelled", source="TaskManager")
                    except Exception as e:
                        LogManager.get().error(f"Error checking task '{name}': {e}", source="TaskManager")

                    # Double-check task still exists before processing (might have been removed by stop())
                    if name not in self.__tasks:
                        LogManager.get().trace(f"Task '{name}' already removed from tracking", source="TaskManager")
                        continue

                    # Check if it's a core task that should be restarted
                    from backend.core.session_manager import SessionManager
                    session_manager = SessionManager.get()

                    if session_manager.is_core_task(name):
                        # Remove from tracking before attempting restart
                        self.__tasks.pop(name, None)

                        LogManager.get().warning(
                            f"Task '{name}' terminated unexpectedly. Attempting to restart...",
                            source="TaskManager"
                        )

                        try:
                            # Restart the core task
                            restart_success = await session_manager.restart_core_task(name)

                            if restart_success:
                                LogManager.get().info(
                                    f"Task '{name}' successfully restarted",
                                    source="TaskManager"
                                )
                            else:
                                LogManager.get().error(
                                    f"Failed to restart task '{name}'",
                                    source="TaskManager"
                                )
                        except Exception as e:
                            LogManager.get().error(
                                f"Exception while restarting core task '{name}': {e}",
                                source="TaskManager"
                            )
                    else:
                        # Non-core task - check if it was stopped by user
                        if session_manager.is_monitor_user_stopped(name):
                            # User stopped this monitor - don't restart
                            self.__tasks.pop(name, None)
                            LogManager.get().info(
                                f"Monitor '{name}' was stopped by user and will not be restarted",
                                source="TaskManager"
                            )
                        else:
                            # Monitor exited unexpectedly - just remove from tracking
                            self.__tasks.pop(name, None)
                            LogManager.get().info(
                                f"Task '{name}' exited and will not be restarted",
                                source="TaskManager"
                            )

            except asyncio.CancelledError:
                LogManager.get().debug("Watchdog cancelled", source="TaskManager")
                break
            except Exception as e:
                LogManager.get().error(f"Error in watchdog loop: {type(e).__name__}: {e}", source="TaskManager")
                # Don't crash watchdog on errors, just log and continue
                await asyncio.sleep(0.1)  # Brief pause before retrying

        LogManager.get().debug("Watchdog stopped", source="TaskManager")

    def get_all_task_statuses(self) -> dict:
        """
        Get status of all tasks including monitors from SessionManager.
        Returns comprehensive status information for active and inactive tasks.
        """
        from backend.core.session_manager import SessionManager
        from backend.core.configuration_manager import ConfigurationManager

        session_manager = SessionManager.get()
        config = ConfigurationManager.get()

        all_statuses = {}

        # Get all available monitors from SessionManager
        available_monitors = session_manager.get_available_monitor_names()

        for monitor_name in available_monitors:
            is_running = self.is_task_running(monitor_name)
            is_enabled = config.is_task_enabled(monitor_name)

            if is_running:
                # Get detailed task status
                task_status = self.get_task_status(monitor_name)
                monitor_data = session_manager.get_monitor_status(monitor_name) or {}

                all_statuses[monitor_name] = {
                    **task_status,
                    "enabled_in_config": is_enabled,
                    "events_processed": monitor_data.get("events_processed", 0),
                    "last_update": monitor_data.get("last_update", None)
                }
            else:
                all_statuses[monitor_name] = {
                    "name": monitor_name,
                    "status": "enabled" if is_enabled else "disabled",
                    "running": False,
                    "enabled_in_config": is_enabled,
                    "events_processed": 0,
                    "last_update": None
                }

        # Also include running tasks that might not be monitors
        for task_name in self.get_all_task_names():
            if task_name not in all_statuses:
                all_statuses[task_name] = self.get_task_status(task_name)

        return all_statuses
