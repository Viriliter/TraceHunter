# monitors/io_monitor.py
import asyncio
import os
from typing import Optional, Tuple, Any, List, Dict
from collections import defaultdict
from datetime import datetime

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.configuration_manager import ConfigurationManager
from backend.core.event import create_monitor_event
from backend.core.task_manager import TaskManager
from backend.utils.logging import LogManager
from backend.utils.utility import (
    ENSURE_ADMIN_PRIVILEGES,
    resolve_process_name,
    resolve_process_path,
    create_provider
)
from backend.utils.performance_tracker import trace_calls, LOG_CHECKPOINT
from backend.monitors.base_monitor import BaseMonitor
from backend.core.base_task import handle_errors

class IOMonitor(BaseMonitor):
    task_name = "IOMonitor"

    class ActivityTypes:
        DISK_READ = "DiskRead"
        DISK_WRITE = "DiskWrite"
        HIGH_IO_ACTIVITY = "HighIOActivity"
        SUSPICIOUS_IO_PATTERN = "SuspiciousIOPattern"

    # Thresholds for detecting suspicious I/O patterns (increased to reduce false positives)
    HIGH_IO_THRESHOLD_BYTES = 100 * 1024 * 1024  # 100 MB (increased from 50 MB)
    HIGH_IO_THRESHOLD_OPS = 200  # 200 operations (increased from 100)
    TRACKING_WINDOW_SECONDS = 10  # Track I/O over 10 second windows

    # Event sampling to reduce CPU load
    EVENT_SAMPLING_RATE = 10  # Process 1 in 10 events
    SAMPLING_FLUSH_INTERVAL_SECONDS = 0.5  # Force process all events after this many seconds

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None

        # Track I/O statistics per process
        self.__process_io_stats: Dict[int, Dict] = defaultdict(lambda: {
            'read_bytes': 0,
            'write_bytes': 0,
            'read_ops': 0,
            'write_ops': 0,
            'last_reset': datetime.now(),
            'process_name': None,
            'process_path': None
        })

        # Track recent events to avoid spam
        self.__recent_alerts = set()
        self.__alert_cache_max_size = 1000

        # Process name cache to avoid repeated lookups
        self.__process_name_cache = {}
        self.__cache_max_size = 500

        # Event counter for sampling
        self.__event_counter = 0

        # Time-based flush for sampling
        self.__last_io_flush_time = datetime.now()
        self.__pending_io_events = []  # Queue for sampled I/O events

    def _get_cached_process_info(self, pid: int) -> Tuple[Optional[str], Optional[str]]:
        """Get process name and path from cache or resolve"""
        if pid in self.__process_name_cache:
            return self.__process_name_cache[pid]

        proc_name = resolve_process_name(pid)
        proc_path = resolve_process_path(pid)

        # Cache the result with size limit
        if len(self.__process_name_cache) < self.__cache_max_size:
            self.__process_name_cache[pid] = (proc_name, proc_path)

        return proc_name, proc_path

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_disk_read_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve disk read event data"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Extract process ID from header
        pid = header.get("ProcessId", -1)
        if pid == -1 or pid == 0:
            return None

        # Extract disk I/O information
        bytes_transferred = event_data.get("BytesCount", 0)
        irp_flags = event_data.get("IrpFlags", 0)
        disk_number = event_data.get("DiskNumber", -1)

        # Use cached process information
        proc_name, proc_path = self._get_cached_process_info(pid)

        if proc_name is None:
            return None

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "activity_type": self.ActivityTypes.DISK_READ,
            "process_id": pid,
            "process_name": proc_name,
            "process_path": proc_path,
            "bytes_transferred": bytes_transferred,
            "irp_flags": irp_flags,
            "disk_number": disk_number
        }

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_disk_write_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve disk write event data"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Extract process ID from header
        pid = header.get("ProcessId", -1)
        if pid == -1 or pid == 0:
            return None

        # Extract disk I/O information
        bytes_transferred = event_data.get("BytesCount", 0)
        irp_flags = event_data.get("IrpFlags", 0)
        disk_number = event_data.get("DiskNumber", -1)

        # Use cached process information
        proc_name, proc_path = self._get_cached_process_info(pid)

        if proc_name is None:
            return None

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "activity_type": self.ActivityTypes.DISK_WRITE,
            "process_id": pid,
            "process_name": proc_name,
            "process_path": proc_path,
            "bytes_transferred": bytes_transferred,
            "irp_flags": irp_flags,
            "disk_number": disk_number
        }

    def _callback(self, event: Tuple[int, Any]) -> None:
        """Callback for ETW disk I/O events"""
        # Event sampling to reduce CPU load with time-based flush
        self.__event_counter += 1
        current_time = datetime.now()

        # Check if we should flush based on time
        time_since_flush = (current_time - self.__last_io_flush_time).total_seconds()
        should_flush = time_since_flush >= self.SAMPLING_FLUSH_INTERVAL_SECONDS

        # Check if we should process based on sampling rate
        should_process_now = self.__event_counter % self.EVENT_SAMPLING_RATE == 0

        if should_process_now or should_flush:
            # Process current event
            self._process_io_event(event)

            # If flushing, also process any pending events
            if should_flush and self.__pending_io_events:
                for pending_event in self.__pending_io_events:
                    self._process_io_event(pending_event)
                self.__pending_io_events.clear()
                self.__last_io_flush_time = current_time

                LogManager.get().trace(
                    f"Flushed I/O events (time-based after {time_since_flush:.1f}s)",
                    source=self.task_name
                )
        else:
            # Queue event for later processing (up to a limit)
            if len(self.__pending_io_events) < 100:  # Prevent unbounded growth
                self.__pending_io_events.append(event)

    def _process_io_event(self, event: Tuple[int, Any]) -> None:
        """Process a disk I/O event"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})
        opcode = descriptor.get("Opcode", 0)

        # Disk I/O opcodes:
        # 10 = Read
        # 11 = Write
        if opcode == 10:
            self._handle_disk_read_event(event)
        elif opcode == 11:
            self._handle_disk_write_event(event)

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def _handle_disk_read_event(self, event: Tuple[int, Any]) -> None:
        """Handle disk read events"""
        resolved_event = self.resolve_disk_read_event(event)
        if resolved_event is None:
            return

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")

        # Skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        bytes_transferred = resolved_event.get("bytes_transferred", 0)

        # Update process I/O statistics
        self._update_io_stats(process_id, process_name, resolved_event.get("process_path"),
                             bytes_transferred, 0, 1, 0)

        # Check for high I/O activity
        self._check_high_io_activity(process_id)

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def _handle_disk_write_event(self, event: Tuple[int, Any]) -> None:
        """Handle disk write events"""
        resolved_event = self.resolve_disk_write_event(event)
        if resolved_event is None:
            return

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")

        # Skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        bytes_transferred = resolved_event.get("bytes_transferred", 0)

        # Update process I/O statistics
        self._update_io_stats(process_id, process_name, resolved_event.get("process_path"),
                             0, bytes_transferred, 0, 1)

        # Check for high I/O activity (especially writes - common in ransomware)
        self._check_high_io_activity(process_id)

    def _update_io_stats(self, pid: int, proc_name: str, proc_path: str,
                        read_bytes: int, write_bytes: int, read_ops: int, write_ops: int) -> None:
        """Update I/O statistics for a process"""
        stats = self.__process_io_stats[pid]

        # Check if we need to reset the tracking window
        now = datetime.now()
        time_diff = (now - stats['last_reset']).total_seconds()

        if time_diff >= self.TRACKING_WINDOW_SECONDS:
            # Reset statistics for new window
            stats['read_bytes'] = 0
            stats['write_bytes'] = 0
            stats['read_ops'] = 0
            stats['write_ops'] = 0
            stats['last_reset'] = now

        # Update statistics
        stats['read_bytes'] += read_bytes
        stats['write_bytes'] += write_bytes
        stats['read_ops'] += read_ops
        stats['write_ops'] += write_ops
        stats['process_name'] = proc_name
        stats['process_path'] = proc_path

    def _check_high_io_activity(self, pid: int) -> None:
        """Check if process has high I/O activity and alert if needed"""
        stats = self.__process_io_stats.get(pid)
        if not stats:
            return

        process_name = stats.get('process_name')
        process_path = stats.get('process_path')
        total_bytes = stats['read_bytes'] + stats['write_bytes']
        total_ops = stats['read_ops'] + stats['write_ops']

        # Check if exceeds thresholds
        high_bytes = total_bytes > self.HIGH_IO_THRESHOLD_BYTES
        high_ops = total_ops > self.HIGH_IO_THRESHOLD_OPS

        if not (high_bytes or high_ops):
            return

        # Check if we already alerted for this process recently
        alert_key = f"{pid}:{process_name}"
        if alert_key in self.__recent_alerts:
            return

        # Add to alert cache
        if len(self.__recent_alerts) < self.__alert_cache_max_size:
            self.__recent_alerts.add(alert_key)

        # Determine if pattern is suspicious
        # Ransomware typically has high write activity
        write_ratio = stats['write_bytes'] / total_bytes if total_bytes > 0 else 0
        is_suspicious = write_ratio > 0.7 and high_bytes  # More than 70% writes

        activity_type = self.ActivityTypes.SUSPICIOUS_IO_PATTERN if is_suspicious else self.ActivityTypes.HIGH_IO_ACTIVITY

        # Log the event
        if is_suspicious:
            LogManager.get().warning(
                f"Suspicious I/O pattern detected - {process_name} (PID: {pid}) "
                f"- Total: {self._format_bytes(total_bytes)}, "
                f"Write ratio: {write_ratio:.1%}, Ops: {total_ops}",
                source=self.task_name
            )
        else:
            LogManager.get().debug(
                f"High I/O activity - {process_name} (PID: {pid}) "
                f"- Total: {self._format_bytes(total_bytes)}, Ops: {total_ops}",
                source=self.task_name
            )

        # Create and publish monitor event
        details = {
            "total_bytes": total_bytes,
            "total_bytes_formatted": self._format_bytes(total_bytes),
            "read_bytes": stats['read_bytes'],
            "write_bytes": stats['write_bytes'],
            "read_ops": stats['read_ops'],
            "write_ops": stats['write_ops'],
            "write_ratio": round(write_ratio, 3),
            "tracking_window_seconds": self.TRACKING_WINDOW_SECONDS,
            "is_suspicious": is_suspicious
        }

        monitor_event = create_monitor_event(
            provider="IOMonitor",
            process_id=pid,
            process_name=process_name,
            activity=activity_type,
            details=details,
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)
        self.increment_event_counter()

    def _format_bytes(self, bytes_value: int) -> str:
        """Format bytes to human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_value < 1024.0:
                return f"{bytes_value:.2f} {unit}"
            bytes_value /= 1024.0
        return f"{bytes_value:.2f} PB"

    async def pre_run(self) -> int:
        """Pre-run check for IOMonitor"""
        try:
            ENSURE_ADMIN_PRIVILEGES()
            return 0
        except Exception as e:
            LogManager.get().error(
                f"Failed to start: I/O monitor requires administrative privileges. {e}",
                source=self.task_name
            )
            return 1

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        # Set event loop for sync publish operations
        self._broker.set_event_loop(asyncio.get_event_loop())

        providers: List[pywintrace.ProviderInfo] = []
        try:
            # Use Kernel-Disk provider to capture disk I/O events
            # This captures read/write operations at the disk level
            providers.append(create_provider("Microsoft-Windows-Kernel-Disk"))
            LogManager.get().debug(
                f"Configured Kernel-Disk provider: {providers[0].name} ({providers[0].guid})",
                source=self.task_name
            )
        except Exception as e:
            LogManager.get().error(
                "Failed to start: I/O monitor could not resolve Kernel-Disk provider.",
                source=self.task_name
            )
            LogManager.get().trace(f"{self.task_name} error: {e}", source=self.task_name)
            TaskManager.get().cancel(self.task_name)
            return None

        # Start ETW monitoring job
        self.__etw_job = pywintrace.ETW(providers=providers, event_callback=self._callback)
        self.__etw_job.start()

        # Wait until task is stopped externally
        await self.wait()

    async def cleanup(self) -> None:
        # Process any remaining pending events before cleanup
        if self.__pending_io_events:
            LogManager.get().debug(
                f"Processing {len(self.__pending_io_events)} pending I/O events during cleanup",
                source=self.task_name
            )
            for pending_event in self.__pending_io_events:
                self._process_io_event(pending_event)
            self.__pending_io_events.clear()

        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup - session might already be closed
                pass
            finally:
                self.__etw_job = None

        # Clear statistics
        self.__process_io_stats.clear()
        self.__recent_alerts.clear()
        self.__process_name_cache.clear()
