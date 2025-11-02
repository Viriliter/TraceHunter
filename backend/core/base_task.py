import asyncio
from abc import abstractmethod
from typing import final, Callable, Optional, Any
from functools import wraps

from backend.core.message_broker import MessageBroker

def handle_errors(max_errors: int = 100, log_interval: int = 50, log_first_n: int = 10):
    """
    Decorator to handle consecutive errors in a method.
    Stops the task if too many consecutive errors occur.
    Resets error counter on successful execution.

    Args:
        max_errors: Maximum number of consecutive errors before stopping task
        log_interval: Log every N-th error after log_first_n
        log_first_n: Log first N errors individually

    Usage:
        @handle_errors(max_errors=100)
        def resolve_event(self, event):
            # Your code that might fail
            pass
    """
    def decorator(func: Callable) -> Callable:
        func_name = func.__name__

        @wraps(func)
        def wrapper(self, *args, **kwargs) -> Optional[Any]:
            # Initialize error counter for this function if needed
            if not hasattr(self, '_error_counters'):
                self._error_counters = {}
            if func_name not in self._error_counters:
                self._error_counters[func_name] = 0

            try:
                result = func(self, *args, **kwargs)
                # Success - reset error counter
                if self._error_counters[func_name] > 0:
                    from backend.utils.logging import LogManager
                    LogManager.get().debug(
                        f"{func_name}: Recovered from errors. Error counter reset.",
                        source=self.task_name
                    )
                self._error_counters[func_name] = 0
                return result
            except Exception as err:
                self._error_counters[func_name] += 1
                error_count = self._error_counters[func_name]

                # Log error based on configuration
                from backend.utils.logging import LogManager
                if error_count <= log_first_n or error_count % log_interval == 0:
                    LogManager.get().error(
                        f"{func_name} failed (error #{error_count}): {type(err).__name__}: {str(err)}",
                        source=self.task_name
                    )

                # Check if we should stop the task
                if not hasattr(self, '_stopped_by_errors'):
                    self._stopped_by_errors = False

                if error_count >= max_errors and not self._stopped_by_errors:
                    self._stopped_by_errors = True
                    LogManager.get().error(
                        f"Too many consecutive errors in {func_name} ({error_count}). Stopping {self.task_name} task.",
                        source=self.task_name
                    )
                    self.stop()

                return None

        return wrapper
    return decorator


class BaseTask():
    task_name = "BaseTask"

    def __init__(self, broker: MessageBroker):
        super().__init__()
        self._broker = broker
        self._stop_flag = asyncio.Event()
        self._running = False
        self._task_manager_ref = None
        self._async_task_ref = None
        # Error tracking for decorator
        self._error_counters = {}  # {function_name: error_count}
        self._stopped_by_errors = False

    @final
    async def run(self) -> None:
        """Main task loop - calls pre_run before executing the task"""
        self._running = True
        try:
            # Call pre_run and check result
            try:
                pre_run_result = await self.pre_run()
                if pre_run_result != 0:
                    from backend.utils.logging import LogManager
                    LogManager.get().error(
                        f"The task failed during startup with code {pre_run_result}. Task will not start.",
                        source=self.task_name
                    )
                    return
            except Exception as e:
                from backend.utils.logging import LogManager
                LogManager.get().error(
                    f"The task encountered an exception during startup: {e}. Task will not start.",
                    source=self.task_name
                )
                return

            # If pre_run succeeded, execute the main task
            await self._run_impl()
        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(f"The task encountered an exception: {e}", source=self.task_name)
        finally:
            self._running = False
            await self.cleanup()

    async def pre_run(self) -> int:
        """
        Override this method to implement pre-run checks.
        Return 0 to continue, non-zero to stop the task.
        If this method throws an exception, the task will not start.
        """
        return 0

    @abstractmethod
    async def _run_impl(self) -> None:
        """Override this method in subclasses instead of run()"""
        ...

    @final
    def stop(self) -> None:
        """Request the task to stop gracefully"""
        if self._running:
            self._stop_flag.set()

    @final
    def is_stopped(self) -> bool:
        """Check if stop has been requested"""
        return self._stop_flag.is_set()

    def should_continue(self) -> bool:
        """
        Helper function to check if task should continue running.
        Use in while loops: while self.should_continue():
        Returns True if task should continue, False if it should exit.
        """
        return not self._stop_flag.is_set()

    async def wait(self) -> None:
        """
        Wait indefinitely until the task is stopped externally.
        This blocks without consuming CPU until stop() is called.
        Use this in _run_impl when you need to wait for external termination.

        Example:
            async def _run_impl(self):
                self.etw_job.start()
                await self.wait()  # Wait until task is stopped
        """
        await self._stop_flag.wait()

    async def sleep(self, seconds: float) -> bool:
        """
        Interruptible sleep that can be cancelled when task is stopped.

        Args:
            seconds: Duration to sleep in seconds

        Returns:
            True if sleep completed normally, False if interrupted by stop()

        Example:
            async def _run_impl(self):
                while self.should_continue():
                    # Do work...
                    if not await self.sleep(5):
                        break  # Task was stopped during sleep
        """
        try:
            await asyncio.wait_for(self._stop_flag.wait(), timeout=seconds)
            # If we get here, stop was requested
            return False
        except asyncio.TimeoutError:
            # Timeout means sleep completed normally
            return True

    @abstractmethod
    async def cleanup(self) -> None:
        """Override this method to implement cleanup logic when task stops"""
        pass

    @final
    def reset(self) -> None:
        """Reset task state for restart"""
        self._stop_flag.clear()
        self._running = False
        self._task_manager_ref = None
        self._async_task_ref = None

    @property
    def is_running(self) -> bool:
        """Check if the task is currently running"""
        return self._running
