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

        # Start watchdog before running the loop
        try:
            self.__loop.create_task(self.watchdog())
        except Exception as e:
            LogManager.get().error(f"Failed to start watchdog: {e}", source="TaskManager")

        try:
            self.__loop.run_forever()
        except Exception as e:
            LogManager.exception(str(e), source="TaskManager")
            self.shutdown()

    def shutdown(self) -> None:
        LogManager.get().info("Shutting down background services...", source="TaskManager")

        # Create a future and wait for stop_all to complete
        future = asyncio.run_coroutine_threadsafe(self.stop_all(), self.__loop)

        try:
            # Wait for stop_all to complete (with timeout)
            future.result(timeout=SHUTDOWN_TIMEOUT)
        except TimeoutError:
            LogManager.get().error(f"Error during shutdown: Timeout after {SHUTDOWN_TIMEOUT} seconds", source="TaskManager")
        except Exception as e:
            LogManager.get().error(f"Error during shutdown: {type(e).__name__}: {e}", source="TaskManager")
        finally:
            # Now stop the loop
            self.__loop.call_soon_threadsafe(self.__loop.stop)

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
        while not self.__shutdown:
            await asyncio.sleep(5)
            exited_tasks = []

            for name, task in self.__tasks.items():
                if task.done():
                    # Check if task exited with an exception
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

                    exited_tasks.append(name)

            # Process exited tasks
            for name in exited_tasks:
                # Remove from tracking first
                self.__tasks.pop(name, None)

                # Check if it's a core task that should be restarted
                from backend.core.session_manager import SessionManager
                session_manager = SessionManager.get()

                if session_manager.is_core_task(name):
                    LogManager.get().warning(
                        f"Core task '{name}' terminated unexpectedly. Attempting to restart...",
                        source="TaskManager"
                    )

                    try:
                        # Restart the core task
                        restart_success = await session_manager.restart_core_task(name)

                        if restart_success:
                            LogManager.get().info(
                                f"Core task '{name}' successfully restarted",
                                source="TaskManager"
                            )
                        else:
                            LogManager.get().error(
                                f"Failed to restart core task '{name}'",
                                source="TaskManager"
                            )
                    except Exception as e:
                        LogManager.get().error(
                            f"Exception while restarting core task '{name}': {e}",
                            source="TaskManager"
                        )
                else:
                    LogManager.get().info(
                        f"Non-core task '{name}' exited and will not be restarted",
                        source="TaskManager"
                    )

        LogManager.get().debug("Watchdog stopped", source="TaskManager")
