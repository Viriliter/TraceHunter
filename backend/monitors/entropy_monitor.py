import asyncio
import random
import math

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType
from backend.monitors.base_monitor import BaseMonitor


class EntropyMonitor(BaseMonitor):
    task_name = "EntropyMonitor"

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
        """Simulated entropy monitor.

        In a real implementation, read file samples and compute entropy.
        Here we simulate by generating random buffers and flagging high entropy.
        """
        LogManager.get().info("Started", source=EntropyMonitor.task_name)
        while True:
            # Simulate a random buffer; high entropy ~ random bytes
            size = random.randint(256, 4096)
            data = bytes(random.getrandbits(8) for _ in range(size))
            entropy = EntropyMonitor.shannon_entropy(data)
            if entropy > 7.5:  # near max for 8-bit data
                await self._broker.publish(
                    Channel.MONITOR,
                    Event(
                        EventType.ALERT,
                        MessageType.HIGH_FILE_ENTROPY,
                        Payload(f"Detected high-entropy content (H={entropy:.2f})")
                    ),
                )
            await asyncio.sleep(0.4)

