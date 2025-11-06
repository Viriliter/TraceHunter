"""
Process Whitelist Manager
Centralized whitelist management for legitimate system processes.
Prevents malware from abusing common system process names by validating both name and path.
"""

from typing import Set, Dict, List, Optional
from dataclasses import dataclass


@dataclass
class ProcessWhitelistEntry:
    """Represents a whitelisted process with expected legitimate paths."""
    name: str
    legitimate_paths: List[str]
    description: str


class ProcessWhitelist:
    """
    Centralized whitelist manager for system processes.

    This class maintains a comprehensive list of legitimate system processes
    and their expected execution paths. It prevents malware from hiding by
    using common system process names, as it validates both the process name
    AND the path from which it's executing.
    """

    # Critical system processes that should NEVER be terminated
    CRITICAL_SYSTEM_PROCESSES: Dict[str, ProcessWhitelistEntry] = {
        "System": ProcessWhitelistEntry(
            name="System",
            legitimate_paths=[
                r"C:\Windows\System32",
                "System"  # Special case - kernel process
            ],
            description="Windows NT Kernel & System process"
        ),
        "smss.exe": ProcessWhitelistEntry(
            name="smss.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Session Manager Subsystem"
        ),
        "csrss.exe": ProcessWhitelistEntry(
            name="csrss.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Client/Server Runtime Subsystem"
        ),
        "wininit.exe": ProcessWhitelistEntry(
            name="wininit.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Windows Initialization Process"
        ),
        "services.exe": ProcessWhitelistEntry(
            name="services.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Services Control Manager"
        ),
        "lsass.exe": ProcessWhitelistEntry(
            name="lsass.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Local Security Authority Subsystem Service"
        ),
        "winlogon.exe": ProcessWhitelistEntry(
            name="winlogon.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Windows Logon Process"
        ),
        "svchost.exe": ProcessWhitelistEntry(
            name="svchost.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
                r"C:\Windows\SysWOW64",
            ],
            description="Service Host Process"
        ),
    }

    # Important system processes (can be terminated in extreme cases but with caution)
    IMPORTANT_SYSTEM_PROCESSES: Dict[str, ProcessWhitelistEntry] = {
        "explorer.exe": ProcessWhitelistEntry(
            name="explorer.exe",
            legitimate_paths=[
                r"C:\Windows",
            ],
            description="Windows Explorer"
        ),
        "dwm.exe": ProcessWhitelistEntry(
            name="dwm.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Desktop Window Manager"
        ),
        "RuntimeBroker.exe": ProcessWhitelistEntry(
            name="RuntimeBroker.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Runtime Broker"
        ),
        "taskhostw.exe": ProcessWhitelistEntry(
            name="taskhostw.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Task Host Window"
        ),
        "conhost.exe": ProcessWhitelistEntry(
            name="conhost.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Console Window Host"
        ),
        "openconsole.exe": ProcessWhitelistEntry(
            name="openconsole.exe",
            legitimate_paths=[
                r"C:\Windows\System32",
            ],
            description="Windows Console Host"
        ),
    }

    # System helper processes
    SYSTEM_HELPER_PROCESSES: Dict[str, ProcessWhitelistEntry] = {
        "registry": ProcessWhitelistEntry(
            name="registry",
            legitimate_paths=[
                "System"  # Registry is part of the kernel
            ],
            description="Registry process"
        ),
    }

    # Legitimate security and system tools
    LEGITIMATE_SYSTEM_TOOLS: Dict[str, ProcessWhitelistEntry] = {
        "MsMpEng.exe": ProcessWhitelistEntry(
            name="MsMpEng.exe",
            legitimate_paths=[
                r"C:\Program Files\Windows Defender",
                r"C:\ProgramData\Microsoft\Windows Defender",
            ],
            description="Windows Defender Antimalware Service"
        ),
        "MpCmdRun.exe": ProcessWhitelistEntry(
            name="MpCmdRun.exe",
            legitimate_paths=[
                r"C:\Program Files\Windows Defender",
                r"C:\ProgramData\Microsoft\Windows Defender",
            ],
            description="Windows Defender Command Line Utility"
        ),
    }

    # Standard legitimate paths for Windows system files
    LEGITIMATE_SYSTEM_PATHS: List[str] = [
        r"C:\Windows\System32",
        r"C:\Windows\SysWOW64",
        r"C:\Windows",
        r"C:\Program Files\Windows Defender",
        r"C:\ProgramData\Microsoft\Windows Defender",
    ]

    @classmethod
    def get_all_whitelisted_processes(cls) -> Dict[str, ProcessWhitelistEntry]:
        """Get all whitelisted processes (critical + important + helpers + tools)."""
        all_processes = {}
        all_processes.update(cls.CRITICAL_SYSTEM_PROCESSES)
        all_processes.update(cls.IMPORTANT_SYSTEM_PROCESSES)
        all_processes.update(cls.SYSTEM_HELPER_PROCESSES)
        all_processes.update(cls.LEGITIMATE_SYSTEM_TOOLS)
        return all_processes

    @classmethod
    def get_all_process_names(cls) -> Set[str]:
        """Get set of all whitelisted process names (case-insensitive)."""
        all_processes = cls.get_all_whitelisted_processes()
        return {name.lower() for name in all_processes.keys()}

    @classmethod
    def is_whitelisted(cls, process_name: str, process_path: Optional[str] = None) -> bool:
        """
        Check if a process is whitelisted based on name AND path.

        Args:
            process_name: Name of the process (e.g., "svchost.exe")
            process_path: Full path of the process executable (e.g., "C:\\Windows\\System32\\svchost.exe")

        Returns:
            True if process is whitelisted AND running from a legitimate path, False otherwise

        Note:
            This method requires BOTH name and path validation to prevent malware from
            abusing common system process names. A process named "svchost.exe" running
            from C:\\Temp would NOT be whitelisted.
        """
        if not process_name:
            return False

        process_name_lower = process_name.lower()
        all_processes = cls.get_all_whitelisted_processes()

        # Check if process name is in whitelist
        matching_entry = None
        for name, entry in all_processes.items():
            if name.lower() == process_name_lower:
                matching_entry = entry
                break

        if not matching_entry:
            return False

        # If no path provided, only return True for name match (less secure, log warning)
        if not process_path:
            # Allow processes without path validation only if they're special cases
            if process_name_lower in ["system", "registry"]:
                return True
            return False

        # Validate path - ensure process is running from legitimate location
        process_path_lower = process_path.lower()
        for legitimate_path in matching_entry.legitimate_paths:
            if legitimate_path.lower() == "system":
                # Special case for kernel processes
                continue
            if process_path_lower.startswith(legitimate_path.lower()):
                return True

        # Process name matches but path is suspicious
        return False

    @classmethod
    def is_critical_system_process(cls, process_name: str, process_path: Optional[str] = None) -> bool:
        """
        Check if a process is a critical system process that should NEVER be terminated.

        Args:
            process_name: Name of the process
            process_path: Full path of the process executable

        Returns:
            True if process is critical AND running from legitimate path
        """
        if not process_name:
            return False

        process_name_lower = process_name.lower()

        # Check if in critical list
        for name in cls.CRITICAL_SYSTEM_PROCESSES.keys():
            if name.lower() == process_name_lower:
                # Validate path if provided
                if process_path:
                    return cls.is_whitelisted(process_name, process_path)
                return True

        return False

    @classmethod
    def is_legitimate_path(cls, path: str) -> bool:
        """
        Check if a path is a legitimate system directory.

        Args:
            path: Full path to check

        Returns:
            True if path is in legitimate system directories
        """
        if not path:
            return False

        path_lower = path.lower()
        for legitimate_path in cls.LEGITIMATE_SYSTEM_PATHS:
            if path_lower.startswith(legitimate_path.lower()):
                return True

        return False

    @classmethod
    def get_entry(cls, process_name: str) -> Optional[ProcessWhitelistEntry]:
        """
        Get the whitelist entry for a specific process.

        Args:
            process_name: Name of the process

        Returns:
            ProcessWhitelistEntry if found, None otherwise
        """
        if not process_name:
            return None

        process_name_lower = process_name.lower()
        all_processes = cls.get_all_whitelisted_processes()

        for name, entry in all_processes.items():
            if name.lower() == process_name_lower:
                return entry

        return None

    @classmethod
    def validate_process(cls, process_name: str, process_path: str) -> tuple[bool, str]:
        """
        Validate a process and return detailed result.

        Args:
            process_name: Name of the process
            process_path: Full path of the process

        Returns:
            Tuple of (is_valid, reason)
            - is_valid: True if process is legitimate
            - reason: Description of why validation passed or failed
        """
        if not process_name:
            return False, "No process name provided"

        if not process_path:
            return False, "No process path provided for validation"

        entry = cls.get_entry(process_name)

        if not entry:
            return False, f"Process '{process_name}' is not in whitelist"

        # Validate path
        process_path_lower = process_path.lower()
        for legitimate_path in entry.legitimate_paths:
            if legitimate_path.lower() == "system":
                continue
            if process_path_lower.startswith(legitimate_path.lower()):
                return True, f"Valid: {entry.description} running from legitimate path"

        # Name matches but path is suspicious
        return False, (
            f"SUSPICIOUS: Process '{process_name}' is a known system process but running from "
            f"non-standard location '{process_path}'. Expected paths: {', '.join(entry.legitimate_paths)}"
        )
