import asyncio
import random
import os

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import create_monitor_event
from backend.monitors.base_monitor import BaseMonitor


class RegistryMonitor(BaseMonitor):
    task_name = "RegistryMonitor"

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        while self.should_continue():
            await asyncio.sleep(10)

            if not self.should_continue():
                break

            if random.random() < 0.2:
                # Example: RegistryModification activity
                event = create_monitor_event(
                    provider="RegistryMonitor",
                    process_id=3456,
                    process_name="regedit.exe",
                    activity="RegistryModification",
                    details={
                        "registry_key": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "registry_value": "SuspiciousApp",
                        "operation": "SetValue",
                        "value_data": "C:\\Temp\\malware.exe"
                    },
                    process_path="C:\\Windows\\regedit.exe",
                    thread_id=1500,
                    subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
                )
                await self._broker.publish(Channel.MONITOR, event)

    async def cleanup(self) -> None:
        pass
