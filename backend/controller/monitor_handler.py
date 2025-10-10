import asyncio

from backend import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.message_broker import MessageBroker
from backend.core.messages import MessageType


class MonitorHandler:
    def __init__(self, broker: MessageBroker):
        self.broker = broker

    async def run(self):
        LogManager.get().info("Listening monitor events...", source="DecisionEngine")

        async for event in self.broker.subscribe(Channel.MONITOR):
            LogManager.get().info(f"Received monitor event: {event}", source="DecisionEngine")

            if isinstance(event, Event) and event.get_type() == EventType.ALERT:
                if event.get_message() == MessageType.SUSPICIOUS_FILE_ENCRYPTION:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self.broker.publish(Channel.ANALYSIS,
                                         Event(EventType.SYSTEM_ACTION,
                                               MessageType.TERMINATE_PROCESS,
                                               Payload("Terminate suspicious process due to file encryption")))
                elif event.get_message() == MessageType.HIGH_IO_USAGE:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self.broker.publish(Channel.ANALYSIS,
                                         Event(EventType.SYSTEM_ACTION,
                                               MessageType.TERMINATE_PROCESS,
                                               Payload("Terminate suspicious process due to high I/O usage")))
                elif event.get_message() == MessageType.HIGH_FILE_ENTROPY:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self.broker.publish(Channel.ANALYSIS,
                                         Event(EventType.SYSTEM_ACTION,
                                               MessageType.TERMINATE_PROCESS,
                                               Payload("Terminate suspicious process due to high file entropy")))

        async for event in self.broker.subscribe(Channel.EXECUTOR):
            LogManager.get().info(f"Received executor event: {event}", source="DecisionEngine")

            pass