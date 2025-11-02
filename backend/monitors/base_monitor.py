from abc import abstractmethod
from datetime import datetime
import asyncio

from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import create_system_event
from backend.utils.logging import LogManager

class BaseMonitor(BaseTask):
    task_name = "BaseMonitor"

    def __init__(self, broker):
        super().__init__(broker)
        self._events_processed = 0
        self._last_status_report = None
        self._status_report_interval = 10  # Report status every 10 seconds
        self._status_reporter_task = None

    async def pre_run(self) -> int:
        """Pre-run hook that starts the status reporter"""
        # Start status reporter in background
        self._status_reporter_task = asyncio.create_task(self._status_reporter())

        # Call parent pre_run if exists
        result = await super().pre_run() if hasattr(super(), 'pre_run') else 0
        return result

    async def cleanup(self) -> None:
        """Cleanup that stops the status reporter"""
        # Cleanup status reporter when task stops
        if self._status_reporter_task:
            self._status_reporter_task.cancel()
            try:
                await self._status_reporter_task
            except asyncio.CancelledError:
                pass

        # Call parent cleanup
        await super().cleanup() if hasattr(super(), 'cleanup') else None

    async def _status_reporter(self):
        """Background task that periodically reports monitor status"""
        # Wait a bit before first report to let monitor initialize
        await asyncio.sleep(2)

        # Send initial status report
        await self._report_status()

        while self.should_continue():
            try:
                await asyncio.sleep(self._status_report_interval)
                if self.should_continue():
                    await self._report_status()
            except asyncio.CancelledError:
                break
            except Exception as e:
                LogManager.get().error(
                    f"Error in status reporter: {e}",
                    source=self.task_name
                )

    async def _report_status(self):
        """Report current monitor status to the broker"""
        try:
            status_event = create_system_event(
                provider=self.task_name,
                event_type_detail="MonitorStatus",
                details={
                    "monitor": self.task_name,
                    "status": "active" if self._running else "stopped",
                    "events_processed": self._events_processed,
                    "last_update": datetime.now().isoformat()
                }
            )

            await self._broker.publish(Channel.MONITOR, status_event)
            self._last_status_report = datetime.now()

            LogManager.get().trace(
                f"Status reported: {self._events_processed} events processed",
                source=self.task_name
            )
        except Exception as e:
            LogManager.get().error(
                f"Failed to report status: {e}",
                source=self.task_name
            )

    def increment_event_counter(self):
        """Increment the events processed counter"""
        self._events_processed += 1

    @abstractmethod
    async def _run_impl(self) -> None:
        """Override this method in subclasses to implement monitor logic"""
        pass
