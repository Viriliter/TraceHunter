# response_executor/executor.py
import asyncio

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType
from backend.core.messages import MessageType


class Executor(BaseTask):
    task_name = "Executor"

    async def run(self) -> None:
        LogManager.get().info(f"Waiting for actions...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.ANALYSIS):
            if not isinstance(event, Event):
                # Skip unknown payloads
                LogManager.get().error(f"Skipping non-Event payload: {event}", source=self.task_name)
                continue

            evt_type = event.get_type()
            if evt_type != EventType.SYSTEM_ACTION:
                # Only handle system actions here
                LogManager.get().error(f"Ignored event type {evt_type}: {event}", source=self.task_name)
                continue

            action = event.get_message()
            details = event.get_details()
            LogManager.get().info(f"🔧 Execute action: {action} | Details: {details}", source=self.task_name)

            if action == MessageType.TERMINATE_PROCESS:
                # In a real implementation, parse details (e.g., PID) and terminate via psutil
                # For now, simulate the action asynchronously
                await asyncio.sleep(0)  # yield control
                LogManager.get().info(f"✅ Simulated process termination.", source=self.task_name)
            else:
                LogManager.get().error(f"ℹ️  No handler for action: {action}", source=self.task_name)
