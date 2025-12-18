import asyncio
import os
from typing import Optional, Tuple, Any, List
from datetime import datetime

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.configuration_manager import ConfigurationManager
from backend.core.event import create_monitor_event
from backend.core.task_manager import TaskManager
from backend.utils.logging import LogManager
from backend.utils.utility import (
    ENSURE_ADMIN_PRIVILEGES, create_provider
)
from backend.utils.performance_tracker import trace_calls, LOG_CHECKPOINT
from backend.monitors.base_monitor import BaseMonitor
from backend.core.base_task import handle_errors


class ProcessMonitor(BaseMonitor):
    task_name = "ProcessMonitor"

    class ActivityTypes:
        PROCESS_CREATION = "ProcessCreation"
        PROCESS_TERMINATION = "ProcessTermination"
        MODULE_LOAD = "ModuleLoad"
        REMOTE_THREAD_CREATION = "RemoteThreadCreation"

    # Event sampling for module loads to reduce CPU load
    MODULE_LOAD_SAMPLING_RATE = 5  # Process 1 in 5 module load events
    SAMPLING_FLUSH_INTERVAL_SECONDS = 0.1  # Force process all events after this many seconds

    # Windows native cryptographic libraries (legitimate, used for tracking only)
    # Import centralized patterns from detection_thresholds
    # All crypto libraries and whitelists are now centrally managed
    @staticmethod
    def _get_patterns():
        """Get centralized patterns from detection_thresholds"""
        from backend.core.detection_thresholds import PATTERNS
        return PATTERNS

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None

        # Track loaded modules per process to avoid spam (cache recent loads)
        self.__recent_module_loads = {}  # {pid: set(module_paths)}
        self.__module_cache_max_size = 500  # Reduced from 1000

        # Event counter for sampling
        self.__module_load_counter = 0

        # Time-based flush for sampling
        self.__last_module_flush_time = datetime.now()
        self.__pending_module_events = []  # Queue for sampled events

        # Periodic cleanup of stale process entries
        self.__cleanup_counter = 0
        self.__cleanup_interval = 1000  # Clean up every 1000 events

    #@trace_calls(source="ProcessMonitor")
    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_process_creation_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon process creation event data (Event ID 1: ProcessCreate)"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Convert ProcessId and ParentProcessId to integers safely
        try:
            process_id = int(event_data.get("ProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid ProcessId format", source=self.task_name)
            return None

        try:
            parent_process_id = int(event_data.get("ParentProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid ParentProcessId format", source=self.task_name)
            return None

        if process_id == -1 or parent_process_id == -1:
            return None

        # Sysmon provides Image (process path) directly in the DOS format
        proc_path = event_data.get("Image", "Unknown")
        proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path

        # Extract Sysmon-specific fields for process creation
        command_line = event_data.get("CommandLine", "")
        parent_proc_path = event_data.get("ParentImage", "")
        parent_command_line = event_data.get("ParentCommandLine", "")
        user = event_data.get("User", "")
        integrity_level = event_data.get("IntegrityLevel", "")
        hashes = event_data.get("Hashes", "")
        current_directory = event_data.get("CurrentDirectory", "")

        # Extract parent process name directly from ParentImage
        parent_proc_name = parent_proc_path.split("\\")[-1] if "\\" in parent_proc_path else parent_proc_path

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.PROCESS_CREATION,
            "process_id": process_id,
            "parent_process_id": parent_process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "command_line": command_line,
            "parent_process_name": parent_proc_name,
            "parent_path": parent_proc_path,
            "parent_command_line": parent_command_line,
            "user": user,
            "integrity_level": integrity_level,
            "hashes": hashes,
            "current_directory": current_directory
        }

    #@trace_calls(source="ProcessMonitor")
    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_process_termination_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon process termination event data (Event ID 5: ProcessTerminate)"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Convert ProcessId to integer safely
        try:
            process_id = int(event_data.get("ProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid ProcessId format", source=self.task_name)
            return None

        if process_id == -1:
            return None

        # Sysmon provides Image (process path) directly in DOS format
        proc_path = event_data.get("Image", "Unknown")
        proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path

        # Process termination event only has these fields
        user = event_data.get("User", "")
        utc_time = event_data.get("UtcTime", "")

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.PROCESS_TERMINATION,
            "process_id": process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "user": user,
            "utc_time": utc_time
        }

    #@trace_calls(source="ProcessMonitor")
    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_image_load_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon image load event data (Event ID 7: ImageLoad)"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Process ID from Sysmon event
        process_id = -1
        try:
            process_id = int(event_data.get("ProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid ProcessId format in image load", source=self.task_name)

        if process_id == -1:
            return None

        # Sysmon Event ID 7 fields
        proc_path = event_data.get("Image", "")  # Process executable path
        module_path = event_data.get("ImageLoaded", "Unknown")  # Loaded DLL/module path

        # Extract module name from ImageLoaded path
        module_name = module_path.split("\\")[-1] if isinstance(module_path, str) and "\\" in module_path else module_path

        # Extract process name from Image path (no need for psutil)
        proc_name = "Unknown"
        if proc_path and proc_path != "Unknown":
            proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path

        # Metadata from Sysmon
        file_version = event_data.get("FileVersion")
        product = event_data.get("Product")
        company = event_data.get("Company")
        original_file_name = event_data.get("OriginalFileName")
        description = event_data.get("Description")
        hashes = event_data.get("Hashes")

        # Signature info - Sysmon returns 'Signed' as 'true'/'false' string
        signed_raw = event_data.get("Signed", None)
        is_signed = False
        if signed_raw is not None:
            try:
                is_signed = str(signed_raw).strip().lower() in ("1", "true", "yes")
            except Exception:
                is_signed = False

        signature = event_data.get("Signature", "-")
        signature_status = event_data.get("SignatureStatus", "Unknown")


        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.MODULE_LOAD,
            "process_id": process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "module_name": module_name,
            "module_path": module_path,
            "file_version": file_version,
            "product": product,
            "company": company,
            "original_file_name": original_file_name,
            "description": description,
            "hashes": hashes,
            "is_signed": is_signed,
            "signature": signature,
            "signature_status": signature_status
        }

    #@trace_calls(source="ProcessMonitor")
    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_remote_thread_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon remote thread creation event data (Event ID 8: CreateRemoteThread)"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})

        # Source Process ID (the process creating the thread)
        source_process_id = -1
        try:
            source_process_id = int(event_data.get("SourceProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid SourceProcessId format in remote thread: {source_process_id}", source=self.task_name)

        # Target Process ID (the process where the thread is created)
        target_process_id = -1
        try:
            target_process_id = int(event_data.get("TargetProcessId", ""))
        except (ValueError, TypeError):
            LogManager.get().trace(f"Invalid TargetProcessId format in remote thread: {target_process_id}", source=self.task_name)

        if source_process_id == -1 or target_process_id == -1:
            return None

        # Extract paths and names
        source_image = event_data.get("SourceImage", "Unknown")
        target_image = event_data.get("TargetImage", "Unknown")

        source_proc_name = source_image.split("\\")[-1] if source_image and "\\" in source_image else source_image
        target_proc_name = target_image.split("\\")[-1] if target_image and "\\" in target_image else target_image

        # Other fields
        new_thread_id = event_data.get("NewThreadId", "")
        start_address = event_data.get("StartAddress", "")
        start_module = event_data.get("StartModule", "")
        start_function = event_data.get("StartFunction", "")

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.REMOTE_THREAD_CREATION,
            "source_process_id": source_process_id,
            "source_process_name": source_proc_name,
            "source_image": source_image,
            "target_process_id": target_process_id,
            "target_process_name": target_proc_name,
            "target_image": target_image,
            "new_thread_id": new_thread_id,
            "start_address": start_address,
            "start_module": start_module,
            "start_function": start_function
        }

    #@trace_calls(source="ProcessMonitor")
    def _callback(self, event: Tuple[int, Any]) -> None:
        """Callback for ETW process events"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})
        desc_id = descriptor.get("Id", 0)

        # Dispatch based on descriptor ID
        if desc_id in [1, 5]:
            # Handle Process Creation/Termination (ID 1, 5) - always process
            self._handle_process_event(event)
        elif desc_id == 7:
            # Handle Image Load Event (ID 7) - apply sampling with time-based flush
            self._handle_image_load_event_sampled(event)
        elif desc_id == 8:
            # Handle Remote Thread Creation (ID 8) - always process (suspicious)
            self._handle_remote_thread_event(event)
        else:
            # Unknown event type, skip silently
            return None

    #@trace_calls(source="ProcessMonitor")
    def _handle_process_event(self, event: Tuple[int, Any]) -> None:
        """Handle process creation/termination events"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})
        desc_id = descriptor.get("Id", 0)

        # Route to appropriate resolver based on event ID
        if desc_id == 1:
            # Process Creation
            resolved_event = self.resolve_process_creation_event(event)
        elif desc_id == 5:
            # Process Termination
            resolved_event = self.resolve_process_termination_event(event)
        else:
            return

        if resolved_event is None:
            return

        # Skip if process name could not be resolved
        if resolved_event.get('process_name') is None or resolved_event.get('process_name') == "Unknown":
            LogManager.get().trace(
                f"Process name could not be resolved for PID {resolved_event.get('process_id')}. Skipping event.",
                source=self.task_name
            )
            return

        # Skip if process in whitelist
        if resolved_event.get("process_name") in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Get activity type from resolved event
        activity_name = resolved_event.get("etw_task_name")

        # Log the event
        if activity_name == self.ActivityTypes.PROCESS_CREATION:
            LogManager.get().debug(
                f"Process created - {resolved_event.get('process_name')} "
                f"(PID: {resolved_event.get('process_id')}, "
                f"PPID: {resolved_event.get('parent_process_id')})",
                source=self.task_name
            )
        elif activity_name == self.ActivityTypes.PROCESS_TERMINATION:
            LogManager.get().debug(
                f"Process terminated - {resolved_event.get('process_name')} "
                f"(PID: {resolved_event.get('process_id')})",
                source=self.task_name
            )

        # Create and publish monitor event
        details = {
            "command_line": resolved_event.get("command_line"),
            "user": resolved_event.get("user"),
        }

        # Add creation-specific fields if available
        if activity_name == self.ActivityTypes.PROCESS_CREATION:
            details.update({
                "parent_process_id": resolved_event.get("parent_process_id"),
                "parent_process_name": resolved_event.get("parent_process_name"),
                "parent_path": resolved_event.get("parent_path"),
                "parent_command_line": resolved_event.get("parent_command_line"),
                "integrity_level": resolved_event.get("integrity_level"),
                "hashes": resolved_event.get("hashes"),
                "current_directory": resolved_event.get("current_directory"),
            })
        elif activity_name == self.ActivityTypes.PROCESS_TERMINATION:
            details.update({
                "utc_time": resolved_event.get("utc_time"),
            })

        monitor_event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=resolved_event.get("process_id"),
            process_name=resolved_event.get("process_name"),
            activity=activity_name,
            details=details,
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        # Use sync publish for callback context
        self._broker.publish_sync(Channel.MONITOR, monitor_event)

        # Increment event counter for status reporting
        self.increment_event_counter()

    #@trace_calls(source="ProcessMonitor")
    def _handle_image_load_event_sampled(self, event: Tuple[int, Any]) -> None:
        """Handle image load events with time-based sampling"""
        self.__module_load_counter += 1
        current_time = datetime.now()

        # Check if we should flush based on time
        time_since_flush = (current_time - self.__last_module_flush_time).total_seconds()
        should_flush = time_since_flush >= self.SAMPLING_FLUSH_INTERVAL_SECONDS

        # Check if we should process based on sampling rate
        should_process_now = self.__module_load_counter % self.MODULE_LOAD_SAMPLING_RATE == 0

        if should_process_now or should_flush:
            # Process current event
            self._handle_image_load_event(event)

            # If flushing, also process any pending events
            if should_flush and self.__pending_module_events:
                LOG_CHECKPOINT("time_based_module_flush",
                              source="ProcessMonitor",
                              pending_events=len(self.__pending_module_events),
                              time_since_flush=time_since_flush)

                for pending_event in self.__pending_module_events:
                    self._handle_image_load_event(pending_event)
                self.__pending_module_events.clear()
                self.__last_module_flush_time = current_time

                LogManager.get().trace(
                    f"Flushed module load events (time-based after {time_since_flush:.1f}s)",
                    source=self.task_name
                )
        else:
            # Queue event for later processing (up to a limit)
            if len(self.__pending_module_events) < 100:  # Prevent unbounded growth
                self.__pending_module_events.append(event)

    #@trace_calls(source="ProcessMonitor")
    def _handle_image_load_event(self, event: Tuple[int, Any]) -> None:
        """Handle image (DLL/EXE) load events"""
        resolved_event = self.resolve_image_load_event(event)
        if resolved_event is None:
            return None

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")
        module_name = resolved_event.get("module_name", "").lower()
        module_path = resolved_event.get("module_path", "").lower()

        # Early filtering - skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return None

        # Early filtering - skip if process name is unknown
        if process_name is None or process_name == "Unknown":
            return None

        # Check if this module was already tracked for this process (avoid spam)
        if process_id not in self.__recent_module_loads:
            self.__recent_module_loads[process_id] = set()

        # If we've seen this module for this process recently, skip
        if module_path in self.__recent_module_loads[process_id]:
            return None

        # Add to cache (with size limit)
        if len(self.__recent_module_loads[process_id]) < self.__module_cache_max_size:
            self.__recent_module_loads[process_id].add(module_path)

        # Periodic cleanup of stale entries to prevent memory growth
        self.__cleanup_counter += 1
        if self.__cleanup_counter >= self.__cleanup_interval:
            self._cleanup_stale_module_cache()
            self.__cleanup_counter = 0

        # Get centralized patterns
        patterns = ProcessMonitor._get_patterns()

        # Check if the module is a whitelisted .NET/system DLL (skip these to reduce noise)
        if module_name in patterns.whitelisted_dotnet_dlls:
            return None  # Skip whitelisted DLLs completely

        # Check if the module is loaded from a whitelisted .NET path (NativeImages, GAC, etc.)
        module_path_lower = resolved_event.get("module_path", "").lower()
        for whitelisted_path in patterns.whitelisted_dotnet_paths:
            if module_path_lower.startswith(whitelisted_path):
                return None  # Skip modules from trusted .NET paths

        # Check for crypto libraries (both Windows native and .NET)
        is_windows_crypto_lib = module_name in patterns.windows_crypto_libraries
        is_dotnet_crypto_lib = module_name in patterns.dotnet_crypto_libraries
        is_crypto_library = is_windows_crypto_lib or is_dotnet_crypto_lib

        # Only publish events for crypto libraries or unsigned modules
        # This significantly reduces event volume
        if not is_crypto_library and resolved_event.get("is_signed"):
            # Skip signed non-crypto modules to reduce noise
            return None

        # Mark crypto library usage for DetectionEngine correlation
        # DetectionEngine will perform intelligent analysis of crypto library usage patterns
        details = {
            "module_name": module_name,
            "module_path": resolved_event.get("module_path"),
            "is_signed": resolved_event.get("is_signed"),
            "signature_status": resolved_event.get("signature_status"),
            "is_crypto_library": is_crypto_library,
            "is_dotnet_crypto": is_dotnet_crypto_lib,  # Track .NET crypto specifically
        }

        # Log crypto library loads for tracking
        if is_crypto_library:
            crypto_type = "Windows native" if is_windows_crypto_lib else ".NET"
            LogManager.get().debug(
                f"{crypto_type} crypto library loaded - {module_name} by {process_name} (PID: {process_id})",
                source=self.task_name
            )

        # Create and publish monitor event for all interesting module loads
        # DetectionEngine will intelligently determine if it's suspicious
        monitor_event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=process_id,
            process_name=process_name,
            activity=self.ActivityTypes.MODULE_LOAD,
            details=details,
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)

        # Increment event counter for status reporting
        self.increment_event_counter()

    #@trace_calls(source="ProcessMonitor")
    def _cleanup_stale_module_cache(self) -> None:
        """Periodically clean up module cache for terminated processes"""
        try:
            import psutil
            active_pids = set(psutil.pids())

            # Remove entries for PIDs that no longer exist
            stale_pids = [pid for pid in self.__recent_module_loads.keys() if pid not in active_pids]
            for pid in stale_pids:
                del self.__recent_module_loads[pid]

            if stale_pids:
                LogManager.get().trace(
                    f"Cleaned up module cache for {len(stale_pids)} terminated processes",
                    source=self.task_name
                )
        except Exception as e:
            LogManager.get().trace(f"Error cleaning module cache: {e}", source=self.task_name)

    #@trace_calls(source="ProcessMonitor")
    def _handle_remote_thread_event(self, event: Tuple[int, Any]) -> None:
        """Handle remote thread creation events (Process Injection detection)"""
        resolved_event = self.resolve_remote_thread_event(event)
        if resolved_event is None:
            return

        source_process_id = resolved_event.get("source_process_id")
        source_process_name = resolved_event.get("source_process_name")
        target_process_id = resolved_event.get("target_process_id")
        target_process_name = resolved_event.get("target_process_name")

        # Skip if source process in whitelist
        if source_process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Skip if source or target process name is unknown
        if source_process_name == "Unknown" or target_process_name == "Unknown":
            return

        # Log suspicious remote thread creation with checkpoint
        LOG_CHECKPOINT("remote_thread_detected",
                      source="ProcessMonitor",
                      source_process=source_process_name,
                      source_pid=source_process_id,
                      target_process=target_process_name,
                      target_pid=target_process_id)

        LogManager.get().warning(
            f"Remote thread created - Source: {source_process_name} (PID: {source_process_id}) -> "
            f"Target: {target_process_name} (PID: {target_process_id})",
            source=self.task_name
        )

        # Create and publish monitor event
        # Use source process as the primary actor for the event
        monitor_event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=source_process_id,
            process_name=source_process_name,
            activity=self.ActivityTypes.REMOTE_THREAD_CREATION,
            details={
                "target_process_id": target_process_id,
                "target_process_name": target_process_name,
                "target_image": resolved_event.get("target_image"),
                "new_thread_id": resolved_event.get("new_thread_id"),
                "start_address": resolved_event.get("start_address"),
                "start_module": resolved_event.get("start_module"),
                "start_function": resolved_event.get("start_function")
            },
            process_path=resolved_event.get("source_image"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)

        # Increment event counter for status reporting
        self.increment_event_counter()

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
            # Use Sysmon provider instead of Kernel providers
            # This captures:
            # - Event ID 1: Process Create
            # - Event ID 5: Process Terminate
            # - Event ID 7: Image Load
            providers.append(create_provider("Microsoft-Windows-Sysmon/Operational"))
        except Exception as e:
            LogManager.get().error(
                "Failed to start: Process monitor could not resolve Sysmon provider. Make sure Sysmon is installed.",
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
        if self.__pending_module_events:
            LogManager.get().debug(
                f"Processing {len(self.__pending_module_events)} pending module load events during cleanup",
                source=self.task_name
            )
            for pending_event in self.__pending_module_events:
                self._handle_image_load_event(pending_event)
            self.__pending_module_events.clear()

        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup - session might already be closed
                pass
            finally:
                self.__etw_job = None

        # Clear caches
        self.__recent_module_loads.clear()
