import asyncio
import random

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.message_broker import MessageBroker
from backend.core.messages import MessageType


async def start_file_monitor(broker: MessageBroker):
    LogManager.get().info("Started", source="FileMonitor")

    while True:
        await asyncio.sleep(3)
        if random.random() < 0.3:
            await broker.publish(Channel.MONITOR,
                                 Event(EventType.ALERT,
                                       MessageType.SUSPICIOUS_FILE_ENCRYPTION,
                                       Payload("High file encryption activity detected")))
