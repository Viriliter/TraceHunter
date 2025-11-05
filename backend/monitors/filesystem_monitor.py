import asyncio
import math
import os
import mmap
from collections import Counter
from typing import List, Optional, Tuple, Any
from datetime import datetime

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.configuration_manager import ConfigurationManager
from backend.core.event import create_monitor_event
from backend.utils.logging import LogManager
from backend.utils.utility import (
    ENSURE_ADMIN_PRIVILEGES, resolve_process_name, resolve_process_path,
    nt_to_dos_path, create_provider, get_file_size, timed
)
from backend.utils.performance_tracker import PerformanceTimer, trace_calls, LOG_CHECKPOINT
from backend.core.task_manager import TaskManager
from backend.monitors.base_monitor import BaseMonitor
from backend.core.base_task import handle_errors


class FilesystemMonitor(BaseMonitor):
    task_name = "FilesystemMonitor"

    class ActivityTypes:
        FILE_CREATION = "FileCreation"
        FILE_DELETION = "FileDeletion"
        FILE_MODIFICATION = "FileModification"

    # File extensions that warrant entropy checking (crypto-suspicious extensions)
    SUSPICIOUS_EXTENSIONS = {
        '.encrypted', '.locked', '.crypto', '.crypt', '.enc', '.locky',
        '.cerber', '.zepto', '.odin', '.aesir', '.thor', '.zzzzz'
    }

    # Common file extensions - only check entropy for these if they're modified
    COMMON_EXTENSIONS = {
        '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf',
        '.txt', '.jpg', '.jpeg', '.png', '.gif', '.zip', '.rar'
    }

    # Event sampling rate (process 1 in N events for low-risk operations)
    EVENT_SAMPLING_RATE = 5  # Process every 5th event for creation
    SAMPLING_FLUSH_INTERVAL_SECONDS = 0.1  # Force process all events after this many seconds

    # Short-lived file tracking configuration - PROCESS-BASED
    SHORT_LIVED_FILE_THRESHOLD_SECONDS = 2.0  # Files deleted within this time are considered short-lived
    SHORT_LIVED_BEHAVIOR_THRESHOLD = 5  # Number of short-lived file cycles to mark process as safe
    SAFE_PROCESS_VIOLATION_THRESHOLD = 3  # Number of violations before removing from safe list
    PROCESS_TRACKER_CACHE_SIZE = 500  # Max tracked processes
    TRACKER_CLEANUP_INTERVAL = 60  # Cleanup old entries every N seconds

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None
        self.__event_counter = 0
        self.__process_name_cache = {}  # Cache for process names to avoid repeated lookups
        self.__cache_max_size = 500

        # Time-based flush for sampling
        self.__last_creation_flush_time = datetime.now()
        self.__pending_creation_events = []  # Queue for sampled file creation events
        self.__flush_task: Optional[asyncio.Task] = None  # Background flush task

        # Process-based short-lived file tracking
        # Track file creations: (file_path, pid) -> creation_timestamp
        self.__file_creation_tracker = {}

        # Track process behavior: pid -> {"short_lived_count": int, "violation_count": int, "last_activity": timestamp}
        self.__process_behavior = {}

        # Set of PIDs that consistently create short-lived files (safe processes)
        self.__safe_processes = set()

        self.__last_cleanup_time = datetime.now()

    @staticmethod
    def calculate_entropy(block):
        if not block:
            return 0.0
        counter = Counter(block)
        total = len(block)
        return -sum((count / total) * math.log2(count / total) for count in counter.values())

    @staticmethod
    @timed
    def scan_entropy_mmap(file_path, block_size=4096, max_blocks=10):
        """Optimized entropy scan - only scan first N blocks for performance"""
        entropies = []
        try:
            file_size = os.path.getsize(file_path)
            if file_size == 0:
                return 0

            with open(file_path, 'rb') as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                blocks_scanned = 0

                # Only scan first max_blocks for performance
                for i in range(0, min(len(mm), max_blocks * block_size), block_size):
                    if blocks_scanned >= max_blocks:
                        break
                    block = mm[i:i + block_size]
                    entropy = FilesystemMonitor.calculate_entropy(block)
                    entropies.append((i, entropy))
                    blocks_scanned += 1

                mm.close()

            # Return average entropy
            if entropies:
                avg_entropy = sum(e[1] for e in entropies) / len(entropies)
                return round(avg_entropy, 2)
            return 0
        except PermissionError:
            return -1
        except FileNotFoundError:
            return -1
        except Exception as e:
            LogManager.get().trace(f"Could not calculate entropy of file {file_path}: {e}", source="FilesystemMonitor")
            return -1

    def _should_calculate_entropy(self, file_path: str, activity: str) -> bool:
        """Determine if entropy calculation is needed for this file"""
        try:
            _, ext = os.path.splitext(file_path.lower())

            # Always check suspicious extensions
            if ext in self.SUSPICIOUS_EXTENSIONS:
                return True

            # Check common extensions only on modification (possible encryption)
            if activity == "FileModification" and ext in self.COMMON_EXTENSIONS:
                return True

            # For other cases, skip entropy check
            return False
        except:
            return False

    def _cleanup_old_trackers(self) -> None:
        """Periodically cleanup old entries from tracking dictionaries"""
        current_time = datetime.now()

        # Only cleanup every N seconds
        if (current_time - self.__last_cleanup_time).total_seconds() < self.TRACKER_CLEANUP_INTERVAL:
            return

        self.__last_cleanup_time = current_time

        # Remove old file creation entries (older than threshold * 10)
        cutoff_time = current_time.timestamp() - (self.SHORT_LIVED_FILE_THRESHOLD_SECONDS * 10)
        keys_to_remove = [
            key for key, timestamp in self.__file_creation_tracker.items()
            if timestamp < cutoff_time
        ]

        for key in keys_to_remove:
            del self.__file_creation_tracker[key]

        # Limit the size of tracking dictionaries
        if len(self.__file_creation_tracker) > self.PROCESS_TRACKER_CACHE_SIZE:
            # Remove oldest 20% entries
            sorted_entries = sorted(self.__file_creation_tracker.items(), key=lambda x: x[1])
            remove_count = int(self.PROCESS_TRACKER_CACHE_SIZE * 0.2)
            for key, _ in sorted_entries[:remove_count]:
                del self.__file_creation_tracker[key]

        # Cleanup process behavior tracking - remove stale entries
        if len(self.__process_behavior) > self.PROCESS_TRACKER_CACHE_SIZE:
            # Remove least recently active processes
            sorted_processes = sorted(
                self.__process_behavior.items(),
                key=lambda x: x[1].get("last_activity", 0)
            )
            remove_count = int(self.PROCESS_TRACKER_CACHE_SIZE * 0.2)
            for pid, _ in sorted_processes[:remove_count]:
                del self.__process_behavior[pid]
                self.__safe_processes.discard(pid)

        if keys_to_remove:
            LogManager.get().trace(
                f"Cleaned up {len(keys_to_remove)} old file tracking entries. "
                f"Current tracker size: {len(self.__file_creation_tracker)}, "
                f"process behaviors: {len(self.__process_behavior)}, "
                f"safe processes: {len(self.__safe_processes)}",
                source=self.task_name
            )

    def _is_safe_process(self, pid: int) -> bool:
        """Check if a process is marked as safe (consistently creates short-lived files)"""
        return pid in self.__safe_processes

    def _update_process_behavior(self, pid: int, is_short_lived: bool, proc_name: str = "Unknown") -> None:
        """Update process behavior tracking based on file lifecycle"""
        current_time = datetime.now().timestamp()

        # Initialize process behavior if not exists
        if pid not in self.__process_behavior:
            self.__process_behavior[pid] = {
                "short_lived_count": 0,
                "violation_count": 0,
                "last_activity": current_time,
                "process_name": proc_name
            }

        behavior = self.__process_behavior[pid]
        behavior["last_activity"] = current_time
        behavior["process_name"] = proc_name

        if is_short_lived:
            # Increment short-lived count
            behavior["short_lived_count"] += 1

            # Check if process should be marked as safe
            if behavior["short_lived_count"] >= self.SHORT_LIVED_BEHAVIOR_THRESHOLD:
                if pid not in self.__safe_processes:
                    self.__safe_processes.add(pid)
                    LogManager.get().debug(
                        f"Process {proc_name} (PID: {pid}) marked as SAFE after {behavior['short_lived_count']} "
                        f"short-lived file cycles",
                        source=self.task_name
                    )
        else:
            # This is a violation - file was NOT short-lived or suspicious activity detected
            if pid in self.__safe_processes:
                behavior["violation_count"] += 1
                LogManager.get().debug(
                    f"Process {proc_name} (PID: {pid}) violated safe pattern "
                    f"(violation {behavior['violation_count']}/{self.SAFE_PROCESS_VIOLATION_THRESHOLD})",
                    source=self.task_name
                )

                # Remove from safe list if violations exceed threshold
                if behavior["violation_count"] >= self.SAFE_PROCESS_VIOLATION_THRESHOLD:
                    self.__safe_processes.remove(pid)
                    LogManager.get().debug(
                        f"Process {proc_name} (PID: {pid}) REMOVED from safe list after "
                        f"{behavior['violation_count']} violations",
                        source=self.task_name
                    )
                    # Reset counters for potential re-learning
                    behavior["short_lived_count"] = 0
                    behavior["violation_count"] = 0

    def _cleanup_process_trackers(self) -> None:
        """Alias for _cleanup_old_trackers for backward compatibility"""
        self._cleanup_old_trackers()

    def _flush_pending_events(self) -> None:
        """Flush all pending file creation events (called from background task or event handler)"""
        if not self.__pending_creation_events:
            return

        current_time = datetime.now()
        time_since_flush = (current_time - self.__last_creation_flush_time).total_seconds()

        # Only flush if the interval has actually passed
        if time_since_flush < self.SAMPLING_FLUSH_INTERVAL_SECONDS:
            return

        pending_count = len(self.__pending_creation_events)
        for pending_event in self.__pending_creation_events:
            self._process_file_event(pending_event, self.ActivityTypes.FILE_CREATION)
        self.__pending_creation_events.clear()
        self.__last_creation_flush_time = current_time

        LogManager.get().trace(
            f"Flushed {pending_count} file creation events (periodic after {time_since_flush:.1f}s)",
            source=self.task_name
        )

    async def _periodic_flush_task(self) -> None:
        """Background task that periodically flushes pending events"""
        LogManager.get().debug("Periodic flush task started", source=self.task_name)

        try:
            while not self.is_stopped():
                # Sleep for the flush interval
                await asyncio.sleep(self.SAMPLING_FLUSH_INTERVAL_SECONDS)

                # Flush any pending events
                if self.__pending_creation_events:
                    self._flush_pending_events()
        except asyncio.CancelledError:
            LogManager.get().debug("Periodic flush task cancelled", source=self.task_name)
            raise
        except Exception as e:
            LogManager.get().error(f"Error in periodic flush task: {e}", source=self.task_name)

    #@trace_calls(source="FilesystemMonitor")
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

    #@trace_calls(source="FilesystemMonitor")
    #@handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_etw_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        event_id, event_data = event  # Unpack the tuple
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})
        task_name = event_data.get("Task Name", "Unknown")
        file_name = event_data.get("FileName", "Unknown")
        pid = header.get("ProcessId", "Unknown")
        tid = header.get("ThreadId", "Unknown")

        # Use cached process info
        proc_name, proc_path = self._get_cached_process_info(pid)

        # Normalize file path
        file_name = nt_to_dos_path(file_name)
        normal_path = os.path.normpath(file_name)
        abs_path: str = os.path.abspath(normal_path)

        # Special case for System process (PID 4). No need to resolve further since it should be filtered out.
        if pid == 4:  # System process
            proc_name = "System"
            proc_path = None
            return None

        return {
            "event_id": event_id,
            "header": header,
            "descriptor": descriptor,
            "task_name": task_name,
            "file_path": abs_path,
            "pid": pid,
            "tid": tid,
            "process_name": proc_name,
            "process_path": proc_path
        }

    #@trace_calls(source="FilesystemMonitor")
    @timed
    def _callback(self, event: Tuple[int, Any]) -> None:
        resolved_event = self.resolve_etw_event(event)

        # Early exit if event could not be resolved
        if resolved_event is None:
            return

        # TODO Malicious programs may use common names, so this is not very effective
        # Early filtering - skip if process in white list
        #if resolved_event.get("process_name") in ConfigurationManager.get().WHITE_LIST_PROCESSES:
        #    LogManager.get().trace(f"Skipped event from whitelisted processes for {resolved_event.get("process_name")}", source=self.task_name)
        #    return

        # Early filtering - skip if in white list directory
        file_path = resolved_event.get("file_path")
        for prefix in ConfigurationManager.get().WHITE_LIST_DIRS:
            if file_path.startswith(prefix):
                LogManager.get().trace(f"Skipped event from whitelisted directory for {file_path}", source=self.task_name)
                return

        # Process based on event ID or task name
        if ((resolved_event.get("descriptor").get("Id") == 10 or resolved_event.get("task_name").upper() == "NAMECREATE") or
            (resolved_event.get("descriptor").get("Id") == 11 or resolved_event.get("task_name").upper() == "NAMEDELETE") or
            (resolved_event.get("descriptor").get("Id") == 12 or resolved_event.get("task_name").upper() == "NAMEMODIFY")):

            # Determine activity type
            if resolved_event.get("descriptor").get("Id") == 10 or resolved_event.get("task_name").upper() == "NAMECREATE":
                # File creation - track for short-lived detection
                self._handle_file_creation_sampled(resolved_event)
            elif resolved_event.get("descriptor").get("Id") == 11 or resolved_event.get("task_name").upper() == "NAMEDELETE":
                # File deletion - check for short-lived patterns
                self._handle_file_deletion(resolved_event)
            elif resolved_event.get("descriptor").get("Id") == 12 or resolved_event.get("task_name").upper() == "NAMEMODIFY":
                # File modification - always process (critical for encryption detection)
                self._process_file_event(resolved_event, self.ActivityTypes.FILE_MODIFICATION)

    #@trace_calls(source="FilesystemMonitor")
    def _handle_file_creation_sampled(self, resolved_event: dict) -> None:
        """Handle file creation events with process-based filtering"""
        file_path = resolved_event.get("file_path")
        pid = resolved_event.get("pid")
        proc_name = resolved_event.get("process_name", "Unknown")
        _, ext = os.path.splitext(file_path.lower())

        # Periodic cleanup of old tracking data
        self._cleanup_process_trackers()

        # Check if this process is marked as safe (consistently creates short-lived files)
        if self._is_safe_process(pid):
            # Still track the creation for deletion matching, but don't process the event
            file_key = (file_path, pid)
            self.__file_creation_tracker[file_key] = datetime.now().timestamp()
            LogManager.get().trace(
                f"Skipped file creation from safe process {proc_name} (PID: {pid}): {file_path}",
                source=self.task_name
            )
            return  # Skip processing FILE_CREATION event for safe processes

        # Track this file creation for short-lived detection
        file_key = (file_path, pid)
        self.__file_creation_tracker[file_key] = datetime.now().timestamp()

        # Always process suspicious extensions immediately (even from safe processes)
        if ext in self.SUSPICIOUS_EXTENSIONS:
            self._process_file_event(resolved_event, self.ActivityTypes.FILE_CREATION)
            # Record as violation if from safe process
            if self._is_safe_process(pid):
                self._update_process_behavior(pid, is_short_lived=False, proc_name=proc_name)
            return

        current_time = datetime.now()

        # Check if we should flush based on time - do this FIRST to avoid congestion
        time_since_flush = (current_time - self.__last_creation_flush_time).total_seconds()
        should_flush = time_since_flush >= self.SAMPLING_FLUSH_INTERVAL_SECONDS

        # If flush interval passed, process ALL pending events immediately
        if should_flush and self.__pending_creation_events:
            pending_count = len(self.__pending_creation_events)
            for pending_event in self.__pending_creation_events:
                self._process_file_event(pending_event, self.ActivityTypes.FILE_CREATION)
            self.__pending_creation_events.clear()
            self.__last_creation_flush_time = current_time

            LogManager.get().trace(
                f"Flushed {pending_count} file creation events (time-based after {time_since_flush:.1f}s)",
                source=self.task_name
            )

            # After flushing, also process current event and return
            self._process_file_event(resolved_event, self.ActivityTypes.FILE_CREATION)
            return

        # Normal sampling logic
        self.__event_counter += 1
        should_process_now = self.__event_counter % self.EVENT_SAMPLING_RATE == 0

        if should_process_now:
            # Process current event based on sampling rate
            self._process_file_event(resolved_event, self.ActivityTypes.FILE_CREATION)
        else:
            # Queue event for later processing (up to a limit)
            if len(self.__pending_creation_events) < 200:  # Prevent unbounded growth
                self.__pending_creation_events.append(resolved_event)
            else:
                LogManager.get().warning(
                    f"Dropped file creation event for {file_path} due to pending queue limit",
                    source=self.task_name
                )

    def _handle_file_deletion(self, resolved_event: dict) -> None:
        """Handle file deletion events - update process behavior based on file lifecycle"""
        file_path = resolved_event.get("file_path")
        pid = resolved_event.get("pid")
        proc_name = resolved_event.get("process_name", "Unknown")
        file_key = (file_path, pid)

        # Check if this file was recently created by the SAME process
        if file_key in self.__file_creation_tracker:
            creation_time = self.__file_creation_tracker[file_key]
            deletion_time = datetime.now().timestamp()
            lifetime = deletion_time - creation_time

            # Remove from tracker
            del self.__file_creation_tracker[file_key]

            # Update process behavior based on file lifetime
            is_short_lived = lifetime <= self.SHORT_LIVED_FILE_THRESHOLD_SECONDS
            self._update_process_behavior(pid, is_short_lived, proc_name)

            # If process is safe and file was short-lived, skip processing deletion event
            if is_short_lived and self._is_safe_process(pid):
                LogManager.get().trace(
                    f"Skipped deletion from safe process {proc_name} (PID: {pid}): {file_path}",
                    source=self.task_name
                )
                return

        # Process the deletion event normally
        # This includes:
        # 1. Files deleted without recent creation tracking (potential ransomware deleting originals)
        # 2. Files with longer lifetimes (not temp files)
        # 3. Files from processes not yet marked as safe (learning phase)
        # 4. Files from safe processes that violated the pattern
        self._process_file_event(resolved_event, self.ActivityTypes.FILE_DELETION)

    #@trace_calls(source="FilesystemMonitor")
    @timed
    def _process_file_event(self, resolved_event: dict, activity_name: str) -> None:
        """Process a file system event"""
        file_path = resolved_event.get("file_path")

        # Calculate entropy only if needed
        entropy = -1
        if self._should_calculate_entropy(file_path, activity_name):
            entropy = FilesystemMonitor.scan_entropy_mmap(file_path, max_blocks=5)

        # Get file size (light operation)
        file_size = get_file_size(file_path) or -1

        LogManager.get().trace(f"{activity_name} - {file_path} by {resolved_event.get('process_name')} (PID: {resolved_event.get('pid')})", source=self.task_name)

        monitor_event = create_monitor_event(
            provider="FilesystemMonitor",
            process_id=resolved_event.get("pid"),
            process_name=resolved_event.get("process_name"),
            activity=activity_name,
            details={
                "file_path": file_path,
                "file_size": file_size,
                "entropy": entropy
            },
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        # Use sync publish for callback context
        self._broker.publish_sync(Channel.MONITOR, monitor_event)

        # Increment event counter for status reporting
        self.increment_event_counter()

    async def pre_run(self) -> int:
        """Pre-run check for FilesystemMonitor"""
        try:
            ENSURE_ADMIN_PRIVILEGES()
            return 0
        except Exception as e:
            LogManager.get().error(f"Failed to start: Filesystem monitor requires administrative privileges. {e}", source=self.task_name)
            return 1

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        # Set event loop for sync publish operations
        self._broker.set_event_loop(asyncio.get_event_loop())

        providers: List[pywintrace.ProviderInfo]  = []
        try:
            providers.append(create_provider("Microsoft-Windows-Kernel-File", any_keywords=0x10, level=5))
        except Exception as e:
            LogManager.get().error("Failed to start: Filesystem monitor could not resolve provider.", source=self.task_name)
            LogManager.get().trace(f"{self.task_name} error: {e}", source=self.task_name)
            TaskManager.get().cancel(self.task_name)
            return

        # Start ETW monitoring job
        self.__etw_job = pywintrace.ETW(providers=providers, event_callback=self._callback)
        self.__etw_job.start()

        # Start the periodic flush task
        self.__flush_task = asyncio.create_task(self._periodic_flush_task())

        # Wait until task is stopped externally
        await self.wait()

    async def cleanup(self) -> None:
        # Cancel the periodic flush task if running
        if self.__flush_task and not self.__flush_task.done():
            self.__flush_task.cancel()
            try:
                await self.__flush_task
            except asyncio.CancelledError:
                pass

        # Process any remaining pending events before cleanup
        if self.__pending_creation_events:
            LogManager.get().trace(
                f"Processing {len(self.__pending_creation_events)} pending file creation events during cleanup",
                source=self.task_name
            )
            for pending_event in self.__pending_creation_events:
                self._process_file_event(pending_event, self.ActivityTypes.FILE_CREATION)
            self.__pending_creation_events.clear()

        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup - session might already be closed
                pass
            finally:
                self.__etw_job = None

        # Clear all tracking caches
        self.__process_name_cache.clear()
        self.__file_creation_tracker.clear()
        self.__process_behavior.clear()
        self.__safe_processes.clear()
