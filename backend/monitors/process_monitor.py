import asyncio
import random

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType
from backend.monitors.base_monitor import BaseMonitor


class ProcessMonitor(BaseMonitor):
    task_name = "ProcessMonitor"

    async def run(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        while True:
            await asyncio.sleep(0.1)
            if random.random() < 0.3:
                await self._broker.publish(Channel.MONITOR,
                                     Event(EventType.ALERT,
                                           MessageType.SUSPICIOUS_FILE_ENCRYPTION,
                                           Payload("High file encryption activity detected")))