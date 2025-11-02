import asyncio
import math
import os
import mmap
from collections import Counter
from typing import List, Optional, Tuple, Any

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.configuration_manager import ConfigurationManager
from backend.core.event import create_monitor_event
from backend.utils.logging import LogManager
from backend.utils.utility import ENSURE_ADMIN_PRIVILEGES, resolve_process_name, resolve_process_path, nt_to_dos_path, \
    create_provider, get_file_size
from backend.core.task_manager import TaskManager
from backend.monitors.base_monitor import BaseMonitor


class FilesystemMonitor(BaseMonitor):
    task_name = "FilesystemMonitor"

    class ActivityTypes:
        FILE_CREATION = "FileCreation"
        FILE_DELETION = "FileDeletion"
        FILE_MODIFICATION = "FileModification"

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None
        self.__error_count = 0
        self.__max_errors = 100  # Stop task if we get too many errors
        self.__stopped = False  # Track if we already stopped the task

    @staticmethod
    def calculate_entropy(block):
        if not block:
            return 0.0
        counter = Counter(block)
        total = len(block)
        return -sum((count / total) * math.log2(count / total) for count in counter.values())

    @staticmethod
    def scan_entropy_mmap(file_path, block_size=4096):
        entropies = []
        try:
            with open(file_path, 'rb') as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                for i in range(0, len(mm), block_size):
                    block = mm[i:i + block_size]
                    entropy = FilesystemMonitor.calculate_entropy(block)
                    entropies.append((i, entropy))
                mm.close()
            return entropies
        except PermissionError as e:
            LogManager.get().trace(f"Could not calculate entropy of file {file_path} (Permission denied): {e}", source="Utility")
        except FileNotFoundError as e:
            LogManager.get().trace(f"Could not calculate entropy of file {file_path}: (File not found): {e}", source="Utility")
        except Exception as e:
            LogManager.get().trace(f"Could not calculate entropy of file {file_path} (Other error): {e}", source="Utility")
        finally:
            return -1

    def resolve_etw_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        try:
            event_id, event_data = event  # Unpack the tuple
            header = event_data.get("EventHeader", {})
            descriptor = header.get("EventDescriptor", {})
            task_name = event_data.get("Task Name", "Unknown")
            file_name = event_data.get("FileName", "Unknown")
            pid = header.get("ProcessId", "Unknown")
            tid = header.get("ThreadId", "Unknown")  # FIXME thread id not used
            proc_name = resolve_process_name(pid)
            proc_path = resolve_process_path(pid)

            # Normalize file path
            file_name = nt_to_dos_path(file_name)
            normal_path = os.path.normpath(file_name)
            abs_path: str = os.path.abspath(normal_path)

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
        except Exception as err:
            print("err:", err)
            self.__error_count += 1

            # Log error only occasionally to avoid spam
            if self.__error_count <= 10 or self.__error_count % 50 == 0:
                LogManager.get().error(
                    f"Failed to resolve ETW event (error #{self.__error_count}): {type(err).__name__}: {str(err)}",
                    source=self.task_name
                )

            # Stop task if too many errors (only once)
            if self.__error_count >= self.__max_errors and not self.__stopped:
                self.__stopped = True
                LogManager.get().error(
                    f"Too many errors ({self.__error_count}). Stopping {self.task_name} task.",
                    source=self.task_name
                )
                # Stop the task gracefully
                self.stop()

            return None

    def _callback(self, event: Tuple[int, Any]) -> None:
        resolved_event = self.resolve_etw_event(event)
        if resolved_event is None:
            return

        # Skip if in white list
        for prefix in ConfigurationManager.get().WHITE_LIST_DIRS:
            if resolved_event.get("file_path").startswith(prefix):
                return

        # Skip if process in white list
        if resolved_event.get("process_name") in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Print based on event ID or task name
        if ((resolved_event.get("descriptor").get("Id") == 10 or resolved_event.get("task_name").upper() == "NAMECREATE") or
            (resolved_event.get("descriptor").get("Id") == 11 or resolved_event.get("task_name").upper() == "NAMEDELETE") or
            (resolved_event.get("descriptor").get("Id") == 12 or resolved_event.get("task_name").upper() == "NAMEMODIFY")):

            # Calculate entropy
            entropy = FilesystemMonitor.scan_entropy_mmap(resolved_event.get("file_path"))
            # Try to get file size
            file_size = get_file_size(resolved_event.get("file_path")) or -1

            # Skip if process name could not be resolved (possible system process)
            if (resolved_event.get('process_name')) is None:
                LogManager.get().trace(f"Process name could not be resolved for PID {resolved_event.get('pid')} "
                                       f"(Possible kernel process). Skipping event.", source=self.task_name)
                return

            if resolved_event.get("descriptor").get("Id") == 10 or resolved_event.get("task_name").upper() == "NAMECREATE":
                activity_name = self.ActivityTypes.FILE_CREATION
                LogManager.get().trace(f"File created - {resolved_event.get("file_path")} by {resolved_event.get('process_name')} (PID: {resolved_event.get('pid')})", source=self.task_name)
            elif resolved_event.get("descriptor").get("Id") == 11 or resolved_event.get("task_name").upper() == "NAMEDELETE":
                activity_name = self.ActivityTypes.FILE_DELETION
            elif resolved_event.get("descriptor").get("Id") == 12 or resolved_event.get("task_name").upper() == "NAMEMODIFY":
                activity_name = self.ActivityTypes.FILE_MODIFICATION
            else:
                # Unknown event, skip
                return

            monitor_event = create_monitor_event(
                provider="FilesystemMonitor",
                process_id=resolved_event.get("pid"),
                process_name=resolved_event.get("process_name"),
                activity=activity_name,
                details={
                    "file_path":resolved_event.get("file_path"),
                    "file_size": file_size,
                    "entropy": entropy
                },
                process_path=resolved_event.get("process_path"),
                subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
            )

            # Use sync publish for callback context
            self._broker.publish_sync(Channel.MONITOR, monitor_event)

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
            providers.append(create_provider("Microsoft-Windows-Kernel-File"))
        except Exception as e:
            LogManager.get().error("Failed to start: Filesystem monitor could not resolve provider.", source=self.task_name)
            LogManager.get().trace(f"{self.task_name} error: {e}", source=self.task_name)
            TaskManager.get().cancel(self.task_name)
            return

        # Start ETW monitoring job
        self.__etw_job = pywintrace.ETW(providers=providers, event_callback=self._callback)
        self.__etw_job.start()

        # Wait until task is stopped externally
        await self.wait()

    async def cleanup(self) -> None:
        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup - session might already be closed
                pass
            finally:
                self.__etw_job = None
