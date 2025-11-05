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
from backend.utils.utility import (
    ENSURE_ADMIN_PRIVILEGES, create_provider
)
from backend.utils.performance_tracker import trace_calls, LOG_CHECKPOINT
from backend.monitors.base_monitor import BaseMonitor
from backend.core.base_task import handle_errors


class RegistryMonitor(BaseMonitor):
    task_name = "RegistryMonitor"

    class ActivityTypes:
        REGISTRY_OBJECT_CREATE_DELETE = "RegistryObjectCreateDelete"  # Event ID 12
        REGISTRY_VALUE_SET = "RegistryValueSet"                       # Event ID 13
        REGISTRY_KEY_RENAME = "RegistryKeyRename"                     # Event ID 14

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None

        # Track recent registry modifications to avoid spam
        self.__recent_registry_mods = set()
        self.__registry_cache_max_size = 5000

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_registry_object_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon registry object create/delete event data (Event ID 12)"""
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

        # Sysmon Event ID 12 fields
        event_type = event_data.get("EventType", "")  # CreateKey or DeleteKey
        target_object = event_data.get("TargetObject", "")  # Registry key path
        proc_path = event_data.get("Image", "Unknown")
        proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path
        user = event_data.get("User", "")
        utc_time = event_data.get("UtcTime", "")

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.REGISTRY_OBJECT_CREATE_DELETE,
            "process_id": process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "event_type": event_type,
            "target_object": target_object,
            "user": user,
            "utc_time": utc_time
        }

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_registry_value_set_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon registry value set event data (Event ID 13)"""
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

        # Sysmon Event ID 13 fields
        event_type = event_data.get("EventType", "")  # SetValue
        target_object = event_data.get("TargetObject", "")  # Registry value path
        details_raw = event_data.get("Details", "")  # Value data
        proc_path = event_data.get("Image", "Unknown")
        proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path
        user = event_data.get("User", "")
        utc_time = event_data.get("UtcTime", "")

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.REGISTRY_VALUE_SET,
            "process_id": process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "event_type": event_type,
            "target_object": target_object,
            "details": details_raw,
            "user": user,
            "utc_time": utc_time
        }

    @handle_errors(max_errors=100, log_interval=50, log_first_n=10)
    def resolve_registry_rename_event(self, event: Tuple[int, Any]) -> Optional[dict]:
        """Resolve Sysmon registry key rename event data (Event ID 14)"""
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

        # Sysmon Event ID 14 fields
        event_type = event_data.get("EventType", "")  # RenameKey
        target_object = event_data.get("TargetObject", "")  # New registry key path
        new_name = event_data.get("NewName", "")  # New key name
        proc_path = event_data.get("Image", "Unknown")
        proc_name = proc_path.split("\\")[-1] if "\\" in proc_path else proc_path
        user = event_data.get("User", "")
        utc_time = event_data.get("UtcTime", "")

        return {
            "event_id": event_id,
            "descriptor": descriptor,
            "etw_task_name": self.ActivityTypes.REGISTRY_KEY_RENAME,
            "process_id": process_id,
            "process_name": proc_name,
            "process_path": proc_path,
            "event_type": event_type,
            "target_object": target_object,
            "new_name": new_name,
            "user": user,
            "utc_time": utc_time
        }

    def _callback(self, event: Tuple[int, Any]) -> None:
        """Callback for ETW registry events"""
        event_id, event_data = event
        header = event_data.get("EventHeader", {})
        descriptor = header.get("EventDescriptor", {})
        desc_id = descriptor.get("Id", 0)

        # Dispatch based on descriptor ID (Sysmon Event IDs)
        if desc_id == 12:
            # Registry object added or deleted
            self._handle_registry_object_event(event)
        elif desc_id == 13:
            # Registry value set
            self._handle_registry_value_set_event(event)
        elif desc_id == 14:
            # Registry key renamed
            self._handle_registry_rename_event(event)
        else:
            # Unknown event type, skip silently
            return None

    def _handle_registry_object_event(self, event: Tuple[int, Any]) -> None:
        """Handle registry object create/delete events (Event ID 12)"""
        resolved_event = self.resolve_registry_object_event(event)
        if resolved_event is None:
            return

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")
        target_object = resolved_event.get("target_object", "")
        event_type = resolved_event.get("event_type", "")

        # Skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Skip if process name is unknown
        if process_name is None or process_name == "Unknown":
            return

        # Check if this registry modification was already tracked (avoid spam)
        cache_key = f"{process_id}:{target_object}:{event_type}"
        if cache_key in self.__recent_registry_mods:
            return

        # Add to cache (with size limit)
        if len(self.__recent_registry_mods) < self.__registry_cache_max_size:
            self.__recent_registry_mods.add(cache_key)

        # Check for suspicious registry keys
        is_suspicious = self._is_suspicious_registry_key(target_object)

        # Log the event
        log_level = "warning" if is_suspicious else "debug"
        log_msg = (
            f"Registry object {event_type.lower()} - {process_name} (PID: {process_id}) "
            f"modified: {target_object}"
        )

        if log_level == "warning":
            LogManager.get().warning(log_msg, source=self.task_name)
        else:
            LogManager.get().debug(log_msg, source=self.task_name)

        # Create and publish monitor event
        details = {
            "event_type": event_type,
            "target_object": target_object,
            "user": resolved_event.get("user"),
            "utc_time": resolved_event.get("utc_time"),
            "is_suspicious_key": is_suspicious
        }

        monitor_event = create_monitor_event(
            provider="RegistryMonitor",
            process_id=process_id,
            process_name=process_name,
            activity=self.ActivityTypes.REGISTRY_OBJECT_CREATE_DELETE,
            details=details,
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)

    def _handle_registry_value_set_event(self, event: Tuple[int, Any]) -> None:
        """Handle registry value set events (Event ID 13)"""
        resolved_event = self.resolve_registry_value_set_event(event)
        if resolved_event is None:
            return

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")
        target_object = resolved_event.get("target_object", "")
        value_data = resolved_event.get("details", "")

        # Skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Skip if process name is unknown
        if process_name is None or process_name == "Unknown":
            return

        # Check if this registry modification was already tracked (avoid spam)
        cache_key = f"{process_id}:{target_object}:SetValue"
        if cache_key in self.__recent_registry_mods:
            return

        # Add to cache (with size limit)
        if len(self.__recent_registry_mods) < self.__registry_cache_max_size:
            self.__recent_registry_mods.add(cache_key)

        # Check for suspicious registry keys
        is_suspicious = self._is_suspicious_registry_key(target_object)

        # Log the event
        log_level = "warning" if is_suspicious else "debug"
        log_msg = (
            f"Registry value set - {process_name} (PID: {process_id}) "
            f"modified: {target_object}"
        )

        if log_level == "warning":
            LogManager.get().warning(log_msg, source=self.task_name)
        else:
            LogManager.get().debug(log_msg, source=self.task_name)

        # Create and publish monitor event
        details = {
            "event_type": resolved_event.get("event_type"),
            "target_object": target_object,
            "value_data": value_data,
            "user": resolved_event.get("user"),
            "utc_time": resolved_event.get("utc_time"),
            "is_suspicious_key": is_suspicious
        }

        monitor_event = create_monitor_event(
            provider="RegistryMonitor",
            process_id=process_id,
            process_name=process_name,
            activity=self.ActivityTypes.REGISTRY_VALUE_SET,
            details=details,
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)

    def _handle_registry_rename_event(self, event: Tuple[int, Any]) -> None:
        """Handle registry key rename events (Event ID 14)"""
        resolved_event = self.resolve_registry_rename_event(event)
        if resolved_event is None:
            return

        process_id = resolved_event.get("process_id")
        process_name = resolved_event.get("process_name")
        target_object = resolved_event.get("target_object", "")
        new_name = resolved_event.get("new_name", "")

        # Skip if process in whitelist
        if process_name in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            return

        # Skip if process name is unknown
        if process_name is None or process_name == "Unknown":
            return

        # Check if this registry modification was already tracked (avoid spam)
        cache_key = f"{process_id}:{target_object}:RenameKey"
        if cache_key in self.__recent_registry_mods:
            return

        # Add to cache (with size limit)
        if len(self.__recent_registry_mods) < self.__registry_cache_max_size:
            self.__recent_registry_mods.add(cache_key)

        # Check for suspicious registry keys
        is_suspicious = self._is_suspicious_registry_key(target_object) or self._is_suspicious_registry_key(new_name)

        # Log the event (rename is often suspicious)
        LogManager.get().warning(
            f"Registry key renamed - {process_name} (PID: {process_id}) "
            f"renamed: {target_object} -> {new_name}",
            source=self.task_name
        )

        # Create and publish monitor event
        details = {
            "event_type": resolved_event.get("event_type"),
            "target_object": target_object,
            "new_name": new_name,
            "user": resolved_event.get("user"),
            "utc_time": resolved_event.get("utc_time"),
            "is_suspicious_key": is_suspicious
        }

        monitor_event = create_monitor_event(
            provider="RegistryMonitor",
            process_id=process_id,
            process_name=process_name,
            activity=self.ActivityTypes.REGISTRY_KEY_RENAME,
            details=details,
            process_path=resolved_event.get("process_path"),
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        self._broker.publish_sync(Channel.MONITOR, monitor_event)

    def _is_suspicious_registry_key(self, key_path: str) -> bool:
        """Check if a registry key is commonly targeted for persistence or malicious activity"""
        if not key_path:
            return False

        key_lower = key_path.lower()

        # Common persistence locations
        suspicious_patterns = [
            # Run keys (autostart)
            r"\\software\\microsoft\\windows\\currentversion\\run",
            r"\\software\\microsoft\\windows\\currentversion\\runonce",
            r"\\software\\wow6432node\\microsoft\\windows\\currentversion\\run",

            # Service keys
            r"\\system\\currentcontrolset\\services\\",
            r"\\system\\controlset001\\services\\",

            # Windows Defender exclusions
            r"\\software\\microsoft\\windows defender\\exclusions",

            # Safe boot keys (used for persistence)
            r"\\system\\currentcontrolset\\control\\safeboot",

            # Image File Execution Options (debugger hijacking)
            r"\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\",

            # Winlogon keys (persistence)
            r"\\software\\microsoft\\windows nt\\currentversion\\winlogon",

            # AppInit_DLLs (DLL injection)
            r"\\software\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls",

            # Shell extensions
            r"\\software\\classes\\*\\shellex\\",

            # Scheduled tasks
            r"\\software\\microsoft\\windows nt\\currentversion\\schedule\\",

            # System policies
            r"\\software\\microsoft\\windows\\currentversion\\policies\\",
        ]

        for pattern in suspicious_patterns:
            if pattern in key_lower:
                return True

        return False

    async def pre_run(self) -> int:
        """Pre-run check for RegistryMonitor"""
        try:
            ENSURE_ADMIN_PRIVILEGES()
            return 0
        except Exception as e:
            LogManager.get().error(
                f"Failed to start: Registry monitor requires administrative privileges. {e}",
                source=self.task_name
            )
            return 1

    async def _run_impl(self) -> None:
        LogManager.get().info("Started", source=self.task_name)

        # Set event loop for sync publish operations
        self._broker.set_event_loop(asyncio.get_event_loop())

        providers: List[pywintrace.ProviderInfo] = []
        try:
            # Use Sysmon provider to capture registry events:
            # - Event ID 12: Registry object added or deleted
            # - Event ID 13: Registry value set
            # - Event ID 14: Registry object renamed
            providers.append(create_provider("Microsoft-Windows-Sysmon/Operational"))
            LogManager.get().debug(
                f"Configured Sysmon provider: {providers[0].name} ({providers[0].guid})",
                source=self.task_name
            )
        except Exception as e:
            LogManager.get().error(
                "Failed to start: Registry monitor could not resolve Sysmon provider. Make sure Sysmon is installed.",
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
        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup - session might already be closed
                pass
            finally:
                self.__etw_job = None
