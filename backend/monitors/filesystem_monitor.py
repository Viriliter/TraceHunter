import asyncio
import random

from backend.utils.logging import LogManager
from backend.utils.utility import ENSURE_ADMIN_PRIVILEGES
from backend.core.task_manager import TaskManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType
from backend.monitors.base_monitor import BaseMonitor


class FilesystemMonitor(BaseMonitor):
    task_name = "FilesystemMonitor"

    async def run(self) -> None:

        try:
            ENSURE_ADMIN_PRIVILEGES()
        except Exception:
            LogManager.get().error("Failed to start: Filesystem monitor requires administrative privileges.", source=self.task_name)
            TaskManager.get().cancel(self.task_name)
            return

        LogManager.get().info("Started", source=self.task_name)

        while True:
            await asyncio.sleep(0.1)
            if random.random() < 0.3:
                await self._broker.publish(Channel.MONITOR,
                                           Event(EventType.ALERT,
                                                 MessageType.SUSPICIOUS_FILE_ENCRYPTION,
                                                 Payload("High file encryption activity detected")))
