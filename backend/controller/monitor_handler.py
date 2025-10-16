import asyncio

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType


class MonitorHandler(BaseTask):
    task_name = "MonitorHandler"

    async def run(self) -> None:
        LogManager.get().info("Listening monitor events...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.MONITOR):
            LogManager.get().info(f"Received monitor event: {event}", source=self.task_name)

            if isinstance(event, Event) and event.get_type() == EventType.ALERT:
                if event.get_message() == MessageType.SUSPICIOUS_FILE_ENCRYPTION:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self._broker.publish(Channel.ANALYSIS,
                                               Event(EventType.SYSTEM_ACTION,
                                                     MessageType.TERMINATE_PROCESS,
                                                     Payload("Terminate suspicious process due to file encryption")))
                elif event.get_message() == MessageType.HIGH_IO_USAGE:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self._broker.publish(Channel.ANALYSIS,
                                               Event(EventType.SYSTEM_ACTION,
                                                     MessageType.TERMINATE_PROCESS,
                                                     Payload("Terminate suspicious process due to high I/O usage")))
                elif event.get_message() == MessageType.HIGH_FILE_ENTROPY:
                    # TODO Analyze the activity

                    # Execute a response according to the controller results
                    await self._broker.publish(Channel.ANALYSIS,
                                               Event(EventType.SYSTEM_ACTION,
                                                     MessageType.TERMINATE_PROCESS,
                                                     Payload("Terminate suspicious process due to high file entropy")))

        async for event in self._broker.subscribe(Channel.EXECUTOR):
            LogManager.get().info(f"Received executor event: {event}", source=self.task_name)

            pass