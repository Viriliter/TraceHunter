# monitors/io_monitor.py
import asyncio
import random

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType
from backend.monitors.base_monitor import BaseMonitor

class IOMonitor(BaseMonitor):
    task_name = "IOMonitor"

    async def run(self) -> None:
        LogManager.get().info("Started", source=self.task_name)
        while True:
            io_rate = random.randint(20, 200)
            if (io_rate > 20):
                await self._broker.publish(Channel.MONITOR,
                                     Event(EventType.ALERT,
                                           MessageType.HIGH_IO_USAGE,
                                           Payload(f"High I/O usage detected: {io_rate} MB/s")))
            await asyncio.sleep(0.5)
