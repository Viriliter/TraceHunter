# monitors/performance_monitor.py
import psutil
from datetime import datetime, timezone

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import create_system_event
from backend.monitors.base_monitor import BaseMonitor


class PerformanceMonitor(BaseMonitor):
    task_name = "PerformanceMonitor"

    # Increased interval to reduce CPU load
    COLLECTION_INTERVAL = 10  # Collect metrics every 10 seconds (was 5)

    def __init__(self, broker):
        super().__init__(broker)
        self._last_net_io = None
        self._last_disk_io = None

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        # Initialize baseline readings
        self._last_net_io = psutil.net_io_counters()
        self._last_disk_io = psutil.disk_io_counters()

        while self.should_continue():
            try:
                performance_data = await self._collect_performance_data()

                # Publish performance data as SYSTEM event
                event = create_system_event(
                    provider=self.task_name,
                    event_type_detail="PerformanceMetrics",
                    details=performance_data
                )

                await self._broker.publish(Channel.MONITOR, event)

                # Increment event counter for status reporting
                self.increment_event_counter()

                LogManager.get().trace(
                    f"Performance metrics published - CPU: {performance_data['cpu']['usage']:.1f}%, "
                    f"Memory: {performance_data['memory']['percentage']:.1f}%",
                    source=self.task_name
                )

            except Exception as e:
                if self.should_continue():
                    LogManager.get().error(f"Error collecting performance data: {e}", source=self.task_name)

            # Use interruptible sleep - exits immediately when task is stopped
            await self.sleep(self.COLLECTION_INTERVAL)

    async def cleanup(self) -> None:
        pass

    async def _collect_performance_data(self) -> dict:
        """Collect system performance metrics"""

        # Use interval=0 for non-blocking CPU check (uses cached value)
        cpu_percent = psutil.cpu_percent(interval=0)
        cpu_count = psutil.cpu_count(logical=True)
        cpu_count_physical = psutil.cpu_count(logical=False)

        # Memory metrics - real-time usage
        memory = psutil.virtual_memory()
        memory_used_gb = memory.used / (1024 ** 3)
        memory_total_gb = memory.total / (1024 ** 3)

        # Disk I/O metrics - calculate delta for speed
        disk_io = psutil.disk_io_counters()
        disk_read_speed = 0
        disk_write_speed = 0

        if self._last_disk_io:
            # Calculate speed in MB/s based on bytes difference
            read_diff = disk_io.read_bytes - self._last_disk_io.read_bytes
            write_diff = disk_io.write_bytes - self._last_disk_io.write_bytes
            # Use COLLECTION_INTERVAL for accurate speed calculation
            disk_read_speed = (read_diff / self.COLLECTION_INTERVAL) / (1024 * 1024)  # MB/s
            disk_write_speed = (write_diff / self.COLLECTION_INTERVAL) / (1024 * 1024)  # MB/s

        self._last_disk_io = disk_io

        # Disk usage percentage - handle Windows/Linux differences
        try:
            if psutil.WINDOWS:
                # On Windows, use C: drive
                disk_usage = psutil.disk_usage('C:\\').percent
            else:
                # On Linux/Mac, use root
                disk_usage = psutil.disk_usage('/').percent
        except Exception as e:
            LogManager.get().warning(f"Could not get disk usage: {e}", source=self.task_name)
            disk_usage = 0

        # Network metrics - calculate delta for speed
        net_io = psutil.net_io_counters()
        net_sent_speed = 0
        net_recv_speed = 0

        if self._last_net_io:
            # Calculate network speed in MB/s
            sent_diff = net_io.bytes_sent - self._last_net_io.bytes_sent
            recv_diff = net_io.bytes_recv - self._last_net_io.bytes_recv
            # Use COLLECTION_INTERVAL for accurate speed calculation
            net_sent_speed = (sent_diff / self.COLLECTION_INTERVAL) / (1024 * 1024)  # MB/s
            net_recv_speed = (recv_diff / self.COLLECTION_INTERVAL) / (1024 * 1024)  # MB/s

        self._last_net_io = net_io

        # Build performance data dictionary
        performance_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cpu": {
                "usage": round(cpu_percent, 1),
                "logical_cores": cpu_count,
                "physical_cores": cpu_count_physical
            },
            "memory": {
                "used_gb": round(memory_used_gb, 2),
                "total_gb": round(memory_total_gb, 2),
                "percentage": round(memory.percent, 1),
                "available_gb": round(memory.available / (1024 ** 3), 2)
            },
            "disk": {
                "usage_percent": round(disk_usage, 1),
                "read_speed_mbps": round(disk_read_speed, 2),
                "write_speed_mbps": round(disk_write_speed, 2)
            },
            "network": {
                "sent_speed_mbps": round(net_sent_speed, 2),
                "recv_speed_mbps": round(net_recv_speed, 2)
            }
        }

        return performance_data
