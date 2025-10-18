import asyncio
import math
import random
import os

from backend.utils.logging import LogManager
from backend.utils.utility import ENSURE_ADMIN_PRIVILEGES
from backend.core.task_manager import TaskManager
from backend.core.channel import Channel
from backend.core.event import create_monitor_event
from backend.monitors.base_monitor import BaseMonitor


class FilesystemMonitor(BaseMonitor):
    task_name = "FilesystemMonitor"

    class ActivityTypes:
        FILE_CREATION = "FileCreation"
        FILE_DELETION = "FileDeletion"
        FILE_MODIFICATION = "FileModification"
        HIGH_ENTROPY_FILE = "HighEntropyFile"

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        entropy = 0.0
        length = len(data)
        for c in freq:
            if c:
                p = c / length
                entropy -= p * math.log2(p)
        return entropy

    async def run(self) -> None:

        try:
            ENSURE_ADMIN_PRIVILEGES()
        except Exception:
            LogManager.get().error("Failed to start: Filesystem monitor requires administrative privileges.", source=self.task_name)
            TaskManager.get().cancel(self.task_name)
            return

        LogManager.get().info("Started", source=self.task_name)

        while True:
            await asyncio.sleep(0.1)
            if random.random() < 0.3:
                # Example: FileCreation activity
                event = create_monitor_event(
                    provider="FilesystemMonitor",
                    process_id=1384,
                    process_name="test_process.exe",
                    activity="FileCreation",
                    details={
                        "file_path": "C:\\Users\\User\\Documents\\test_file.txt",
                        "file_size": 2048,
                        "entropy": 7.5
                    },
                    process_path="C:\\Windows\\System32\\test_process.exe",
                    thread_id=1508,
                    subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
                )
                await self._broker.publish(Channel.MONITOR, event)
