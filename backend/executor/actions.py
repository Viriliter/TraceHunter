"""
Response Actions Module
Implements automated response actions for ransomware detection system.
All actions are currently in LOGGING MODE for testing purposes.
"""

import os
# import shutil  # Will be used when uncommenting quarantine logic
# import time  # Will be used when uncommenting termination logic
# import signal  # Will be used when uncommenting termination logic
# import platform  # Will be used when uncommenting network isolation logic
# import subprocess  # Will be used when uncommenting network/system commands
from pathlib import Path
from typing import List, Optional
from datetime import datetime

import psutil

from backend.core.redis_state_manager import RedisStateManager
from backend.utils.logging import LogManager
from backend.core.process_whitelist import ProcessWhitelist


class QuarantineManager:
    """Manages quarantine operations for suspicious files."""

    # suspend_process and quarantine_file only log what they would do. Set this to False
    # together with enabling the commented-out code in both.
    TEST_MODE = True

    def __init__(self, quarantine_base_path: Optional[str] = None):
        """
        Initialize quarantine manager.

        Args:
            quarantine_base_path: Base directory for quarantine storage
        """
        if quarantine_base_path is None:
            # Default to a quarantine folder in the project directory
            quarantine_base_path = os.path.join(os.getcwd(), "quarantine")

        self.quarantine_path = Path(quarantine_base_path)
        self.metadata_file = self.quarantine_path / "quarantine_metadata.json"
        self._ensure_quarantine_directory()

    def _ensure_quarantine_directory(self):
        """Create quarantine directory if it doesn't exist."""
        try:
            self.quarantine_path.mkdir(parents=True, exist_ok=True)
            LogManager.get().info(f"Quarantine directory ready: {self.quarantine_path}", source="QuarantineManager")
        except Exception as e:
            LogManager.get().error(f"Failed to create quarantine directory: {e}", source="QuarantineManager")

    def quarantine_file(self, file_path: str, process_id: int, reason: str) -> bool:
        """
        Quarantine a suspicious file.

        Args:
            file_path: Path to the file to quarantine
            process_id: PID of the process that created/modified the file
            reason: Reason for quarantine

        Returns:
            True if successful, False otherwise
        """
        try:
            source_path = Path(file_path)

            if not source_path.exists():
                LogManager.get().warning(f"File not found for quarantine: {file_path}", source="QuarantineManager")
                return False

            # Create a unique quarantine folder for this incident
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            incident_folder = self.quarantine_path / f"pid_{process_id}_{timestamp}"
            incident_folder.mkdir(parents=True, exist_ok=True)

            # Preserve original path structure in metadata
            destination = incident_folder / source_path.name
            metadata = {
                "original_path": str(source_path.absolute()),
                "quarantined_at": timestamp,
                "process_id": process_id,
                "reason": reason,
                "file_size": source_path.stat().st_size if source_path.exists() else 0,
                "quarantine_location": str(destination)
            }

            # COMMENTED OUT FOR TESTING - Log the action instead
            # shutil.move(str(source_path), str(destination))
            LogManager.get().warning(
                f"[TEST MODE] Would quarantine file: {file_path} -> {destination}",
                source="QuarantineManager"
            )

            # Save metadata
            metadata_path = incident_folder / "metadata.json"
            # COMMENTED OUT FOR TESTING
            # import json
            # with open(metadata_path, 'w') as f:
            #     json.dump(metadata, f, indent=2)

            LogManager.get().info(
                f"[TEST MODE] Quarantine metadata: {metadata}",
                source="QuarantineManager"
            )

            return True

        except Exception as e:
            LogManager.get().error(f"Quarantine operation failed for {file_path}: {e}", source="QuarantineManager")
            return False

    def restore_file(self, quarantine_id: str) -> bool:
        """
        Restore a quarantined file to its original location.

        Args:
            quarantine_id: Identifier of the quarantined file

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            LogManager.get().info(
                f"[TEST MODE] Would restore quarantined file: {quarantine_id}",
                source="QuarantineManager"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Restore operation failed: {e}", source="QuarantineManager")
            return False

    def quarantine_process(
        self,
        pid: Optional[int] = None,
        path: Optional[str] = None,
        process_name: Optional[str] = None
    ) -> tuple[dict, int]:
        """
        High-level quarantine workflow for a process by PID and/or executable path.

        This method encapsulates all logic needed by the API route:
        - Resolve process metadata (name, path) using psutil when PID is provided
        - Best-effort suspends the process to limit harm
        - Quarantine the executable file (test mode unless quarantine_file is enabled)
        - Dismiss future events for the pid/path, but only if both steps succeeded

        In test mode nothing is done to the process or file, and the result says so.

        Returns:
            (result_dict, http_status_code)
        """
        try:
            resolved_pid: Optional[int] = None
            resolved_path: Optional[str] = path
            resolved_name: Optional[str] = process_name

            # Normalize PID
            if pid is not None:
                try:
                    resolved_pid = int(pid)
                except Exception:
                    return ({"success": False, "error": "Invalid pid provided"}, 400)

            # Try to resolve missing metadata via psutil when PID is known
            if resolved_pid is not None:
                try:
                    proc = psutil.Process(resolved_pid)
                    if not resolved_name:
                        resolved_name = proc.name()
                    if not resolved_path:
                        resolved_path = proc.exe()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    LogManager.get().trace(
                        f"Process {resolved_pid} not accessible during quarantine",
                        source="QuarantineManager"
                    )

            # Require an executable path to quarantine
            if not resolved_path:
                return {"success": False, "error": "Executable path is required (provide path or a live pid)"}, 400

            if self.TEST_MODE:
                LogManager.get().warning(
                    f"[TEST MODE] Would quarantine PID={resolved_pid}, path={resolved_path}",
                    source="QuarantineManager"
                )
                return {
                    "success": False,
                    "test_mode": True,
                    "message": "Quarantine is in test mode, so nothing was done. The process was not "
                               "stopped, its file was not moved, and it is still being monitored.",
                    "pid": resolved_pid,
                    "process_name": resolved_name,
                    "path": resolved_path,
                    "suspended": False,
                    "quarantined": False,
                }, 200

            mitigator = ProcessMitigator()

            # Best-effort suspends first
            suspended = False
            if resolved_pid is not None:
                try:
                    suspended = mitigator.suspend_process(resolved_pid)
                except Exception as e:
                    LogManager.get().trace(
                        f"Suspend failed for PID {resolved_pid}: {e}",
                        source="QuarantineManager"
                    )

            # Quarantine the executable file
            quarantined = self.quarantine_file(resolved_path, resolved_pid or 0, "Quarantine malicious executable")

            success = suspended and quarantined

            # Dismiss future events for this pid/path. If a step failed, the threat is still
            # active and must stay visible.
            if success:
                try:
                    RedisStateManager.get().add_to_set("dismissed:pids", resolved_pid, channel="dismissed")
                    RedisStateManager.get().add_to_set(
                        "dismissed:paths", str(resolved_path).lower(), channel="dismissed")
                except Exception as e:
                    LogManager.get().error(f"Failed to dismiss process: {e}", source="QuarantineManager")

            result = {
                "success": success,
                "pid": resolved_pid,
                "process_name": resolved_name,
                "path": resolved_path,
                "suspended": bool(suspended),
                "quarantined": bool(quarantined),
            }

            LogManager.get().warning(
                f"Quarantine executed for PID={resolved_pid}, path={resolved_path}: "
                f"suspended={result['suspended']}, quarantined={result['quarantined']}",
                source="QuarantineManager"
            )

            return result, 200

        except Exception as e:
            LogManager.get().exception(f"Quarantine process workflow failed: {e}", source="QuarantineManager")
            return {"success": False, "error": str(e)}, 500


class ProcessMitigator:
    """Handles process-level mitigation actions."""

    def __init__(self):
        # No longer need to maintain separate whitelist - use centralized one
        pass

    def is_whitelisted(self, process_name: str, process_path: Optional[str] = None) -> bool:
        """
        Check if a process is whitelisted using centralized whitelist manager.

        Args:
            process_name: Name of the process
            process_path: Full path of the process executable

        Returns:
            True if whitelisted, False otherwise
        """
        is_whitelisted = ProcessWhitelist.is_whitelisted(process_name, process_path)

        if is_whitelisted:
            entry = ProcessWhitelist.get_entry(process_name)
            if entry:
                LogManager.get().debug(
                    f"Process {process_name} is whitelisted: {entry.description}",
                    source="ProcessMitigator"
                )
        else:
            # Check if name matches but path is suspicious
            if ProcessWhitelist.get_entry(process_name) and process_path:
                is_valid, reason = ProcessWhitelist.validate_process(process_name, process_path)
                if not is_valid:
                    LogManager.get().warning(
                        f"{reason}",
                        source="ProcessMitigator"
                    )

        return is_whitelisted

    def get_child_processes(self, pid: int) -> List[int]:
        """
        Get all child process IDs recursively.

        Args:
            pid: Parent process ID

        Returns:
            List of child process IDs
        """
        children = []
        try:
            parent = psutil.Process(pid)
            for child in parent.children(recursive=True):
                children.append(child.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            LogManager.get().warning(f"Could not get children for PID {pid}: {e}", source="ProcessMitigator")
        return children

    def terminate_process(self, pid: int, force: bool = False) -> bool:
        """
        Terminate a single process.

        Args:
            pid: Process ID to terminate
            force: Whether to force kill immediately

        Returns:
            True if successful, False otherwise
        """
        try:
            process = psutil.Process(pid)
            process_name = process.name()
            process_path = process.exe()

            # Safety check
            if self.is_whitelisted(process_name, process_path):
                LogManager.get().warning(
                    f"[SAFETY] Blocked termination of whitelisted process: {process_name} (PID: {pid})",
                    source="ProcessMitigator"
                )
                return False

            # COMMENTED OUT FOR TESTING - Log the action instead
            # if force:
            #     process.kill()  # SIGKILL
            # else:
            #     process.terminate()  # SIGTERM
            #     time.sleep(2)
            #     if process.is_running():
            #         process.kill()

            LogManager.get().warning(
                f"[TEST MODE] Would terminate process: {process_name} (PID: {pid}, Path: {process_path}, Force: {force})",
                source="ProcessMitigator"
            )

            return True

        except psutil.NoSuchProcess:
            LogManager.get().info(f"Process {pid} already terminated", source="ProcessMitigator")
            return True
        except psutil.AccessDenied:
            LogManager.get().error(f"Access denied when terminating PID {pid}", source="ProcessMitigator")
            return False
        except Exception as e:
            LogManager.get().error(f"Failed to terminate process {pid}: {e}", source="ProcessMitigator")
            return False

    def terminate_process_tree(self, pid: int) -> bool:
        """
        Terminate a process and all its children recursively.

        Args:
            pid: Root process ID

        Returns:
            True if successful, False otherwise
        """
        try:
            # Get all child processes first
            child_pids = self.get_child_processes(pid)

            LogManager.get().info(
                f"[TEST MODE] Would terminate process tree rooted at PID {pid} with {len(child_pids)} children",
                source="ProcessMitigator"
            )

            # Terminate children first (bottom-up approach)
            for child_pid in reversed(child_pids):
                self.terminate_process(child_pid)

            # Finally terminate the root process
            return self.terminate_process(pid)

        except Exception as e:
            LogManager.get().error(f"Failed to terminate process tree {pid}: {e}", source="ProcessMitigator")
            return False

    def suspend_process(self, pid: int) -> bool:
        """
        Suspend a process (pause execution).

        Args:
            pid: Process ID to suspend

        Returns:
            True if successful, False otherwise
        """
        try:
            process = psutil.Process(pid)
            # COMMENTED OUT FOR TESTING
            # process.suspend()

            LogManager.get().warning(
                f"[TEST MODE] Would suspend process: {process.name()} (PID: {pid})",
                source="ProcessMitigator"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Failed to suspend process {pid}: {e}", source="ProcessMitigator")
            return False

    def capture_process_memory(self, pid: int) -> Optional[str]:
        """
        Capture process memory for forensic analysis.

        Args:
            pid: Process ID

        Returns:
            Path to memory dump file or None
        """
        try:
            process = psutil.Process(pid)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            dump_path = f"memory_dump_pid_{pid}_{timestamp}.dmp"

            # COMMENTED OUT FOR TESTING
            # Platform-specific memory dump implementation would go here

            LogManager.get().info(
                f"[TEST MODE] Would capture memory dump for PID {pid} to {dump_path}",
                source="ProcessMitigator"
            )

            return dump_path
        except Exception as e:
            LogManager.get().error(f"Failed to capture memory for PID {pid}: {e}", source="ProcessMitigator")
            return None


class NetworkMitigator:
    """Handles network-level mitigation actions."""

    def block_process_network(self, pid: int, process_name: str) -> bool:
        """
        Block all network access for a specific process.

        Args:
            pid: Process ID
            process_name: Name of the process

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            # Platform-specific firewall rules would be added here
            # Windows: netsh advfirewall firewall add rule ...
            # Linux: iptables -A OUTPUT -m owner --pid-owner {pid} -j DROP

            LogManager.get().warning(
                f"[TEST MODE] Would block network access for process: {process_name} (PID: {pid})",
                source="NetworkMitigator"
            )

            return True
        except Exception as e:
            LogManager.get().error(f"Failed to block network for PID {pid}: {e}", source="NetworkMitigator")
            return False

    def block_ip_address(self, ip_address: str) -> bool:
        """
        Block connections to a specific IP address.

        Args:
            ip_address: IP address to block

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            LogManager.get().warning(
                f"[TEST MODE] Would block IP address: {ip_address}",
                source="NetworkMitigator"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Failed to block IP {ip_address}: {e}", source="NetworkMitigator")
            return False

    def isolate_host_network(self) -> bool:
        """
        Completely disconnect host from network.

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            # if platform.system() == "Windows":
            #     subprocess.run(["netsh", "interface", "set", "interface", "Ethernet", "admin=disable"], check=True)
            # elif platform.system() == "Linux":
            #     subprocess.run(["ip", "link", "set", "eth0", "down"], check=True)

            LogManager.get().critical(
                "[TEST MODE] Would perform FULL HOST NETWORK ISOLATION",
                source="NetworkMitigator"
            )

            return True
        except Exception as e:
            LogManager.get().error(f"Failed to isolate host network: {e}", source="NetworkMitigator")
            return False

    def block_network_shares(self, username: str) -> bool:
        """
        Block access to network shares for a specific user.

        Args:
            username: Username to block

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            LogManager.get().warning(
                f"[TEST MODE] Would block network shares for user: {username}",
                source="NetworkMitigator"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Failed to block shares for {username}: {e}", source="NetworkMitigator")
            return False


class SystemMitigator:
    """Handles system-level mitigation actions."""

    def lock_user_session(self) -> bool:
        """
        Lock the current user session.

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            # if platform.system() == "Windows":
            #     subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"], check=True)
            # elif platform.system() == "Linux":
            #     subprocess.run(["loginctl", "lock-session"], check=True)

            LogManager.get().warning(
                "[TEST MODE] Would lock user session",
                source="SystemMitigator"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Failed to lock session: {e}", source="SystemMitigator")
            return False

    def disable_autorun_registry(self, process_name: str) -> bool:
        """
        Remove autorun entries for a malicious process.

        Args:
            process_name: Name of the process

        Returns:
            True if successful, False otherwise
        """
        try:
            # COMMENTED OUT FOR TESTING
            LogManager.get().info(
                f"[TEST MODE] Would remove autorun entries for: {process_name}",
                source="SystemMitigator"
            )
            return True
        except Exception as e:
            LogManager.get().error(f"Failed to disable autorun for {process_name}: {e}", source="SystemMitigator")
            return False

    def create_system_snapshot(self) -> Optional[str]:
        """
        Create a system snapshot/restore point.

        Returns:
            Snapshot ID or None
        """
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            snapshot_id = f"ransomware_detection_{timestamp}"

            # COMMENTED OUT FOR TESTING
            LogManager.get().info(
                f"[TEST MODE] Would create system snapshot: {snapshot_id}",
                source="SystemMitigator"
            )
            return snapshot_id
        except Exception as e:
            LogManager.get().error(f"Failed to create snapshot: {e}", source="SystemMitigator")
            return None

