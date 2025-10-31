import asyncio
from abc import abstractmethod
from typing import final

from backend.core.message_broker import MessageBroker

class BaseTask():
    task_name = "BaseTask"

    def __init__(self, broker: MessageBroker):
        super().__init__()
        self._broker = broker
        self._stop_flag = asyncio.Event()
        self._running = False
        self._task_manager_ref = None
        self._async_task_ref = None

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
