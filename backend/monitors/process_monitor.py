import asyncio
import random
import os

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import create_monitor_event
from backend.monitors.base_monitor import BaseMonitor


class ProcessMonitor(BaseMonitor):
    task_name = "ProcessMonitor"

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        while self.should_continue():
            await asyncio.sleep(1)

            if not self.should_continue():
                break

            if random.random() < 0.3:
                # Example: ProcessCreation activity
                event = create_monitor_event(
                    provider="ProcessMonitor",
                    process_id=4567,
                    process_name="suspicious.exe",
                    activity="ProcessCreation",
                    details={
                        "process_name": "suspicious.exe",
                        "process_id_": 4567,
                        "parent_process_name": "explorer.exe",
                        "parent_process_id_": 1234
                    },
                    process_path="C:\\Temp\\suspicious.exe",
                    thread_id=2000,
                    subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
                )
                await self._broker.publish(Channel.MONITOR, event)

    async def cleanup(self) -> None:
        pass
