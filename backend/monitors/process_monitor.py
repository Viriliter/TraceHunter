import asyncio
import os
from typing import Optional, Tuple, Any, List

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.configuration_manager import ConfigurationManager
from backend.core.event import create_monitor_event
from backend.core.task_manager import TaskManager
from backend.utils.logging import LogManager
from backend.utils.utility import ENSURE_ADMIN_PRIVILEGES, resolve_process_name, resolve_process_path, create_provider, nt_to_dos_path
from backend.monitors.base_monitor import BaseMonitor


class ProcessMonitor(BaseMonitor):
    task_name = "ProcessMonitor"

    class ActivityTypes:
        PROCESS_CREATION = "ProcessCreation"
        PROCESS_TERMINATION = "ProcessTermination"

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None
        self.__error_count = 0
        self.__max_errors = 100  # Stop task if we get too many errors
        self.__stopped = False  # Track if we already stopped the task

    def resolve_etw_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve ETW process event data"""
        try:
            event_id, event_data = event  # Unpack the tuple
            header = event_data.get("EventHeader", {})
            descriptor = header.get("EventDescriptor", {})

            # Process-specific fields from ETW event structure
            # PIDs come as strings in the event data, need conversion
            process_id_raw = event_data.get("ProcessID", header.get("ProcessId", 0))
            parent_process_id_raw = event_data.get("ParentProcessID", 0)

            # Convert to integers safely
            try:
                process_id = int(process_id_raw) if process_id_raw not in [None, "Unknown", ""] else 0
            except (ValueError, TypeError):
                LogManager.get().trace(f"Invalid ProcessID format: {process_id_raw}", source=self.task_name)
                process_id = 0

            try:
                parent_process_id = int(parent_process_id_raw) if parent_process_id_raw not in [None, "Unknown", ""] else 0
            except (ValueError, TypeError):
                LogManager.get().trace(f"Invalid ParentProcessID format: {parent_process_id_raw}", source=self.task_name)
                parent_process_id = 0

            # Skip invalid PIDs
            if process_id == 0:
                return None

            # Extract image name (comes in NT path format like \Device\HarddiskVolume4\Windows\System32\dllhost.exe)
            image_name_nt = event_data.get("ImageName", "Unknown")

            # Convert NT path to DOS path (e.g., C:\Windows\System32\dllhost.exe)
            image_name = nt_to_dos_path(image_name_nt) if image_name_nt != "Unknown" else "Unknown"

            # Extract process name from ImageName (last part of the path)
            # ImageName format: \Device\HarddiskVolume4\Windows\System32\dllhost.exe
            proc_name = "Unknown"
            if image_name and image_name != "Unknown":
                # Split by backslash and get the last part (filename)
                proc_name = image_name.split("\\")[-1] if "\\" in image_name else image_name

            # If still unknown, try to resolve via psutil as fallback
            if proc_name == "Unknown":
                proc_name = resolve_process_name(process_id)

            # Extract other fields
            command_line = event_data.get("CommandLine", "")
            etw_task_name = event_data.get("Task Name", None)  # Renamed to avoid confusion with self.task_name
            session_id = event_data.get("SessionID", "Unknown")
            create_time = event_data.get("CreateTime", "Unknown")

            # If Task Name is not available or is a GUID (provider ID), try to determine from event descriptor
            if not etw_task_name or etw_task_name.startswith('{'):
                # Use descriptor ID to determine task type
                desc_id = descriptor.get("Id", 0)
                if desc_id == 1:
                    etw_task_name = "PROCESSSTART"
                elif desc_id == 2:
                    etw_task_name = "PROCESSSTOP"
                else:
                    # Unknown event type, will be filtered out later
                    etw_task_name = f"Unknown-{desc_id}"

            # Try to resolve process path via psutil (optional, may fail for terminated processes)
            proc_path = None
            try:
                proc_path = resolve_process_path(process_id)
            except Exception:
                # If psutil fails, use the converted DOS path from ImageName
                proc_path = image_name if image_name != "Unknown" else None

            # Resolve parent process name - try psutil
            parent_proc_name = None
            if parent_process_id > 0:
                try:
                    parent_proc_name = resolve_process_name(parent_process_id)
                except Exception:
                    parent_proc_name = None

            return {
                "event_id": event_id,
                "descriptor": descriptor,
                "etw_task_name": etw_task_name,
                "process_id": process_id,
                "parent_process_id": parent_process_id,
                "image_name": image_name,  # Now in DOS format (C:\Windows\...)
                "command_line": command_line,
                "session_id": session_id,
                "create_time": create_time,
                "process_name": proc_name,
                "process_path": proc_path,
                "parent_process_name": parent_proc_name
            }
        except Exception as err:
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
                self.stop()

            return None

    def _callback(self, event: Tuple[int, Any]) -> None:
        """Callback for ETW process events"""
        resolved_event = self.resolve_etw_event(event)
        if resolved_event is None:
            return

        # Skip if process name could not be resolved (possible system process)
        if resolved_event.get('process_name') is None or resolved_event.get('process_name') == "Unknown":
            LogManager.get().trace(
                f"Process name could not be resolved for PID {resolved_event.get('process_id')} "
                f"(Possible kernel process). Skipping event.",
                source=self.task_name
            )
            return

        # Skip if process in whitelist
        if resolved_event.get("process_name") in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Check task name from ETW event (using the renamed field)
        etw_task = resolved_event.get("etw_task_name", "").upper()

        # Process Start Event (Task Name: PROCESSSTART)
        if etw_task == "PROCESSSTART":
            activity_name = self.ActivityTypes.PROCESS_CREATION
            LogManager.get().debug(
                f"Process created - {resolved_event.get('process_name')} "
                f"(PID: {resolved_event.get('process_id')}, "
                f"PPID: {resolved_event.get('parent_process_id')})",
                source=self.task_name
            )

        # Process Stop Event (Task Name: PROCESSSTOP)
        elif etw_task == "PROCESSSTOP":
            activity_name = self.ActivityTypes.PROCESS_TERMINATION
            LogManager.get().debug(
                f"Process terminated - {resolved_event.get('process_name')} "
                f"(PID: {resolved_event.get('process_id')})",
                source=self.task_name
            )
        else:
            print("Unknown event type: ", event)
            # Unknown event type, skip silently (could be other kernel events)
            return

        # Create and publish monitor event
        monitor_event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=resolved_event.get("process_id"),
            process_name=resolved_event.get("process_name"),
            activity=activity_name,
            details={
                "parent_process_id": resolved_event.get("parent_process_id"),
                "parent_process_name": resolved_event.get("parent_process_name"),
                "image_name": resolved_event.get("image_name"),
                "command_line": resolved_event.get("command_line"),
                "session_id": resolved_event.get("session_id"),
                "create_time": resolved_event.get("create_time")
            },
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        # Use sync publish for callback context
        self._broker.publish_sync(Channel.MONITOR, monitor_event)

    async def pre_run(self) -> int:
        """Pre-run check for ProcessMonitor"""
        try:
            ENSURE_ADMIN_PRIVILEGES()
            return 0
        except Exception as e:
            LogManager.get().error(
                f"Failed to start: Process monitor requires administrative privileges. {e}",
                source=self.task_name
            )
            return 1

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        # Set event loop for sync publish operations
        self._broker.set_event_loop(asyncio.get_event_loop())

        providers: List[pywintrace.ProviderInfo] = []
        try:
            # Microsoft-Windows-Kernel-Process provider for process events
            providers.append(create_provider("Microsoft-Windows-Kernel-Process"))
        except Exception as e:
            LogManager.get().error(
                "Failed to start: Process monitor could not resolve provider.",
                source=self.task_name
            )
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
