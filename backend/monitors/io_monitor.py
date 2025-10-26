# monitors/io_monitor.py
import asyncio
import random
import os

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import create_monitor_event
from backend.monitors.base_monitor import BaseMonitor

class IOMonitor(BaseMonitor):
    task_name = "IOMonitor"

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        while self.should_continue():
            cpu_usage = random.uniform(50.0, 100.0)
            disk_read = random.randint(1000000, 20000000)
            disk_write = random.randint(1000000, 30000000)

            if cpu_usage > 90.0:
                # Example: HighCPUUtilization activity
                event = create_monitor_event(
                    provider="IOMonitor",
                    process_id=5555,
                    process_name="heavy_process.exe",
                    activity="HighCPUUtilization",
                    details={
                        "cpu_usage_percent": round(cpu_usage, 2)
                    },
                    process_path="C:\\Program Files\\HeavyApp\\heavy_process.exe",
                    subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
                )
                await self._broker.publish(Channel.MONITOR, event)

            if disk_write > 20000000:
                # Example: HighDiskIO activity
                event = create_monitor_event(
                    provider="IOMonitor",
                    process_id=5555,
                    process_name="heavy_process.exe",
                    activity="HighDiskIO",
                    details={
                        "disk_read_bytes_per_sec": disk_read,
                        "disk_write_bytes_per_sec": disk_write
                    },
                    process_path="C:\\Program Files\\HeavyApp\\heavy_process.exe",
                    subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
                )
                await self._broker.publish(Channel.MONITOR, event)

            await asyncio.sleep(5)

    async def cleanup(self) -> None:
        pass

