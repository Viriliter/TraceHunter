# monitors/io_monitor.py
import asyncio
import random

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType
from backend.core.message_broker import MessageBroker

async def start_io_monitor(broker: MessageBroker):
    LogManager.get().info("Started", source="IOMonitor")
    while True:
        io_rate = random.randint(20, 200)
        if (io_rate > 150):
            await broker.publish(Channel.MONITOR,
                                 Event(EventType.ALERT,
                                       MessageType.HIGH_IO_USAGE,
                                       Payload(f"High I/O usage detected: {io_rate} MB/s")))
        await asyncio.sleep(3)
