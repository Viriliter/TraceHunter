import ctypes
import sys
from enum import Enum
import time
import functools
from pathlib import Path
from typing import Dict, Optional, Any, List, Tuple
import psutil
import subprocess
import re
import hashlib
import os
import yaml
from datetime import datetime

import pywintrace
from etw import evntrace as et

from backend.core.exceptions import *

__DRIVE_MAP_CACHE = None

class OS_PLATFORM(Enum):
    WINDOWS = 'Windows'
    LINUX = 'Linux'
    MACOS = 'MacOS'
    UNKNOWN = 'Unknown'

class HashAlgorithm(Enum):
    """Enum for supported hash algorithms."""
    MD5 = 'md5'
    SHA1 = 'sha1'
    SHA256 = 'sha256'
    SHA512 = 'sha512'

    def __str__(self):
        return self.value

def timed(func):
    """
    Simple timing decorator (kept for backward compatibility).
    Consider using @performance_monitor for new code.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        start = time.perf_counter()
        result = func(*args, **kwargs)
        end = time.perf_counter()
        duration_ms = (end - start) * 1000
        print(f"[TIMED-{end}] {func.__name__} executed in {duration_ms:.2f} ms")
        return result
    return wrapper

def CHECK_OS_PLATFORM() -> Optional[OS_PLATFORM]:
    """
    Check the current operating system platform.
    """
    platform = sys.platform
    if platform.startswith('win'):
        return OS_PLATFORM.WINDOWS
    elif platform.startswith('linux'):
        return OS_PLATFORM.LINUX
    elif platform.startswith('darwin'):
        return OS_PLATFORM.MACOS
    else:
        THROW_EXCEPTION(UnknownOSPlatformError("Unsupported operating system platform"))

def ENSURE_ADMIN_PRIVILEGES() -> None:
    """
    Ensures the current process has administrative privileges.
    """
    if ctypes.windll.shell32.IsUserAnAdmin() != 0:
        return
    else:
        THROW_EXCEPTION(PrivilegeElevationError("Process is not running with admin privileges"))

# Allowed pattern for external tool arguments (defense-in-depth)
_SAFE_ARG_PATTERN = re.compile(r'^[A-Za-z0-9_.\-]{1,128}$')

def _sanitize_arg(value: str, field_name: str) -> str:
    """Ensure argument contains only a safe subset of characters to mitigate injection via tool arguments."""
    if not _SAFE_ARG_PATTERN.match(value):
        raise ValueError(f"Unsafe characters in {field_name}: '{value}'")
    return value

def _safe_subprocess_run(args: list[str], *, timeout: int | float = 10, text: bool = True, capture_output: bool = True) -> subprocess.CompletedProcess:
    """Centralized wrapper for subprocess.run enforcing shell=False, arg validation for first variable args."""
    if not isinstance(args, list) or len(args) == 0:
        raise ValueError("args must be a non-empty list")
    # Validate only dynamic parts (skip first program name)
    for a in args[1:]:
        # Allow file paths separately (contain backslashes / colons) – skip strict check for those
        if re.search(r'[\\/:]', a):
            continue
        _sanitize_arg(a, 'argument')
    return subprocess.run(args, shell=False, timeout=timeout, text=text, capture_output=capture_output)

def resolve_provider(provider_name: str) -> pywintrace.GUID:
    # Remove any suffix after '/' in provider name (e.g., "Microsoft-Windows-Sysmon/Operational")
    if provider_name.__contains__('/'):
        provider_name = provider_name.split('/')[0]
    # Sanitize provider name
    provider_name = _sanitize_arg(provider_name, 'provider_name')
    result = _safe_subprocess_run([
        "logman", "query", "providers", provider_name
    ])
    match = re.search(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}}", result.stdout, re.IGNORECASE)
    return pywintrace.GUID(f"{match.group(0).upper()}") if match else None

def create_provider(provider_name: str, any_keywords=None, level=et.TRACE_LEVEL_INFORMATION) -> Optional[pywintrace.ProviderInfo]:
    guid = resolve_provider(provider_name)
    if guid is None:
        THROW_EXCEPTION(ProviderResolutionError(f"ETW provider '{provider_name}' not found"))
    return pywintrace.ProviderInfo(name=provider_name, guid=guid, any_keywords=any_keywords, level=level)

def query_dos_devices() -> dict[str, str]:
    """
    Return a mapping like {'C': '\\Device\\HarddiskVolume3', 'D': '\\Device\\CdRom0'}.
    """
    drive_map = {}
    buffer = ctypes.create_unicode_buffer(1024)
    for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        res = ctypes.windll.kernel32.QueryDosDeviceW(f"{drive}:", buffer, 1024)
        if res != 0:
            drive_map[drive] = buffer.value
    return drive_map

def nt_to_dos_path(nt_path: str) -> str:
    """
    Convert NT path like '\\Device\\HarddiskVolume3\\Windows' to 'C:\\Windows'.
    """
    global __DRIVE_MAP_CACHE
    if __DRIVE_MAP_CACHE is None:
        __DRIVE_MAP_CACHE = query_dos_devices()

    for drive, device_path in __DRIVE_MAP_CACHE.items():
        if nt_path.startswith(device_path):
            return nt_path.replace(device_path, f"{drive}:", 1)
    return nt_path

def resolve_process_name(pid: int) -> str:
    try:
        return psutil.Process(pid).name()
    except Exception as e:
        LogManager.get().trace(f"Could not resolve process name for PID {pid}: {e}", source="Utility")
        return "Unknown"

def resolve_process_path(pid: int) -> Optional[str]:
    try:
        # Do not try to resolve if it is kernel process
        if (is_kernel_process(pid)):
            return None
        p = psutil.Process(pid)
        path = p.exe()
        if not path:
            LogManager.get().trace(f"Could not resolve path for PID {pid}: Empty Path", source="Utility")
        return path
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        LogManager.get().trace(f"Could not resolve path for PID {pid}: {e}", source="Utility")
        return None

def is_user_folder(path: str) -> bool:
    return path.lower().startswith("c:\\users\\")

def get_file_size(path: str) -> Optional[int]:
    try:
        p = Path(path).expanduser()
        if not p.exists():
            LogManager.get().trace(f"Could not resolve file size {path}: Not Exist", source="Utility")
            return None

        # stat() reads file metadata (size) without reading the file contents
        stat = p.stat()
        return stat.st_size

    except PermissionError:
        LogManager.get().trace(f"Could not resolve file size {path}: PermissionError", source="Utility")
        return None
    except FileNotFoundError:
        # should be covered by exists(), but handle just in case
        LogManager.get().trace(f"Could not resolve file size {path}: FileNotFoundError", source="Utility")
        return None
    except Exception as e:
        LogManager.get().trace(f"Could not resolve file size {path}: {e}", source="Utility")
        return None

def is_kernel_process(pid: int) -> bool:
    try:
        p = psutil.Process(pid)
        username = p.username()  # e.g., 'SYSTEM' or 'NT AUTHORITY\SYSTEM'
        return username.upper() == "NT AUTHORITY\\SYSTEM"
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False

def resolve_ppid(pid: int) -> Optional[int]:
    """Resolve parent process ID"""
    try:
        process = psutil.Process(pid)
        return process.ppid()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None

def resolve_process_start_time(pid: int) -> Optional[datetime]:
    """Resolve when the process currently using this PID started, or None if there is none"""
    try:
        return datetime.fromtimestamp(psutil.Process(pid).create_time())
    except (psutil.Error, OSError, ValueError):
        return None

def calculate_file_hash(file_path: str, algorithm: HashAlgorithm) -> Optional[str]:
    """
    Calculate hash of a file using specified algorithm.

    Args:
        file_path: Full path to the file
        algorithm: Hash algorithm to use (HashAlgorithm enum: MD5, SHA1, SHA256, SHA512)

    Returns:
        Hex string of the hash, or None if error occurs
    """
    try:
        # Create hash object based on algorithm
        if algorithm == HashAlgorithm.MD5:
            hasher = hashlib.md5()
        elif algorithm == HashAlgorithm.SHA1:
            hasher = hashlib.sha1()
        elif algorithm == HashAlgorithm.SHA256:
            hasher = hashlib.sha256()
        elif algorithm == HashAlgorithm.SHA512:
            hasher = hashlib.sha512()
        else:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Unsupported hash algorithm: {algorithm}",
                source="Utility"
            )
            return None

        # Read file in chunks to handle large files efficiently
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):  # 8KB chunks
                hasher.update(chunk)

        return hasher.hexdigest()

    except FileNotFoundError:
        from backend.utils.logging import LogManager
        LogManager.get().trace(
            f"File not found for hashing: {file_path}",
            source="Utility"
        )
        return None
    except PermissionError:
        from backend.utils.logging import LogManager
        LogManager.get().trace(
            f"Permission denied for hashing: {file_path}",
            source="Utility"
        )
        return None
    except Exception as e:
        from backend.utils.logging import LogManager
        LogManager.get().trace(
            f"Error calculating hash for {file_path}: {e}",
            source="Utility"
        )
        return None

def calculate_file_hashes(file_path: str, algorithms: List[HashAlgorithm]) -> dict[HashAlgorithm, Optional[str]]:
    """
    Calculate multiple hashes for a file at once (more efficient than multiple calls).
    Optimized with larger buffer size for faster processing.

    Args:
        file_path: Full path to the file
        algorithms: List of algorithms to use

    Returns:
        Dictionary mapping algorithm name to hash value
    """

    try:
        # Create all hash objects
        hashers: Dict[HashAlgorithm, Any] = {}
        for algo in algorithms:
            if algo == HashAlgorithm.MD5:
                hashers[algo] = hashlib.md5()
            elif algo == HashAlgorithm.SHA1:
                hashers[algo] = hashlib.sha1()
            elif algo == HashAlgorithm.SHA256:
                hashers[algo] = hashlib.sha256()
            elif algo == HashAlgorithm.SHA512:
                hashers[algo] = hashlib.sha512()

        # Get file size to determine optimal strategy
        file_size = os.path.getsize(file_path)

        # For files larger than 100MB, use memory-mapped files for better performance
        # For smaller files, use buffered reading with larger chunks
        if file_size > 100 * 1024 * 1024:  # 100MB
            import mmap
            with open(file_path, 'rb') as f:
                # Memory-map the file for efficient large file processing
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mmapped:
                    # Process in 1MB chunks for optimal performance
                    chunk_size = 1024 * 1024
                    for i in range(0, file_size, chunk_size):
                        chunk = mmapped[i:i + chunk_size]
                        for hasher in hashers.values():
                            hasher.update(chunk)
        else:
            # Read file once and update all hashers with larger buffer (256KB)
            with open(file_path, 'rb') as f:
                while chunk := f.read(262144):  # 256KB chunks (increased from 8KB)
                    for hasher in hashers.values():
                        hasher.update(chunk)

        # Return all hashes
        return {algo: hasher.hexdigest() for algo, hasher in hashers.items()}

    except (FileNotFoundError, PermissionError) as e:
        from backend.utils.logging import LogManager
        LogManager.get().trace(
            f"Error calculating hashes for {file_path}: {e}",
            source="Utility"
        )
        return {algo: None for algo in algorithms}
    except Exception as e:
        from backend.utils.logging import LogManager
        LogManager.get().trace(
            f"Unexpected error calculating hashes for {file_path}: {e}",
            source="Utility"
        )
        return {algo: None for algo in algorithms}

def verify_file_signature(file_path: str) -> Dict[str, any]:
    """Verify digital signature of an executable file on Windows (hardened against injection)."""
    result = {
        "is_signed": False,
        "is_valid": False,
        "signer": None,
        "subject": None,
        "issuer": None,
        "error": None
    }
    try:
        if re.search(r'[\r\n\x00]', file_path):
            result["error"] = "Invalid characters in file path"
            return result
        p = Path(file_path)
        if not p.is_file():
            result["error"] = "File does not exist or is not a regular file"
            return result
        escaped = file_path.replace("'", "''")
        ps_script = "; ".join([
            f"$sig = Get-AuthenticodeSignature -FilePath '{escaped}'",
            "$obj = [ordered]@{ Status = $sig.Status.ToString(); SignerCertificate = if ($sig.SignerCertificate) { [ordered]@{ Subject = $sig.SignerCertificate.Subject; Issuer = $sig.SignerCertificate.Issuer } } else { $null } }",
            "$obj | ConvertTo-Json -Compress"
        ])
        ps_result = _safe_subprocess_run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script
        ], timeout=5)
        if ps_result.returncode == 0:
            import json
            sig_info = json.loads(ps_result.stdout or '{}')
            status = sig_info.get("Status", "")
            result["is_signed"] = status != "NotSigned"
            result["is_valid"] = status == "Valid"
            if sig_info.get("SignerCertificate"):
                cert = sig_info["SignerCertificate"]
                result["subject"] = cert.get("Subject")
                result["issuer"] = cert.get("Issuer")
                if result["subject"]:
                    match = re.search(r'CN=([^,]+)', result["subject"])
                    if match:
                        result["signer"] = match.group(1)
        else:
            result["error"] = f"PowerShell error: {ps_result.stderr.strip()}"
    except subprocess.TimeoutExpired:
        result["error"] = "Signature verification timed out"
    except Exception as e:
        result["error"] = str(e)
    return result

def is_file_signed(file_path: str) -> bool:
    """
    Quick check if a file is digitally signed (Windows only).

    Args:
        file_path: Full path to the executable

    Returns:
        True if file is signed, False otherwise
    """
    sig_info = verify_file_signature(file_path)
    return sig_info.get("is_signed", False)

def calculate_data_hash(data: str, algorithm: HashAlgorithm) -> str:
    """
    Calculate hash of a string data using specified algorithm.
    Used primarily for configuration integrity checking.

    Args:
        data: String data to hash
        algorithm: Hash algorithm to use (HashAlgorithm: MD5, SHA1, SHA256, SHA512)

    Returns:
        Hex string of the hash

    Raises:
        ValueError: If unsupported algorithm is specified
    """

    # Create hash object based on algorithm
    if algorithm == HashAlgorithm.MD5:
        hasher = hashlib.md5()
    elif algorithm == HashAlgorithm.SHA1:
        hasher = hashlib.sha1()
    elif algorithm == HashAlgorithm.SHA256:
        hasher = hashlib.sha256()
    elif algorithm == HashAlgorithm.SHA512:
        hasher = hashlib.sha512()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    hasher.update(data.encode('utf-8'))
    return hasher.hexdigest()

def copy_file_safe(source: Path, destination: Path, preserve_metadata: bool = True) -> bool:
    """
    Safely copy a file from source to destination with error handling and logging.

    Args:
        source: Source file path
        destination: Destination file path
        preserve_metadata: Whether to preserve file metadata (timestamps, etc.)

    Returns:
        True if successful, False otherwise
    """
    import shutil
    from backend.utils.logging import LogManager

    try:
        # Convert to Path objects if strings
        if isinstance(source, str):
            source = Path(source)
        if isinstance(destination, str):
            destination = Path(destination)

        # Check if source exists
        if not source.exists():
            LogManager.get().error(
                f"Source file does not exist: {source}",
                source="Utility"
            )
            return False

        # Create destination directory if it doesn't exist
        destination.parent.mkdir(parents=True, exist_ok=True)

        # Copy file with or without metadata
        if preserve_metadata:
            shutil.copy2(source, destination)
        else:
            shutil.copy(source, destination)

        LogManager.get().info(
            f"Successfully copied file from {source} to {destination}",
            source="Utility"
        )
        return True
    except PermissionError as e:
        LogManager.get().error(
            f"Permission denied while copying {source} to {destination}: {e}",
            source="Utility"
        )
        return False
    except Exception as e:
        LogManager.get().error(
            f"Failed to copy file from {source} to {destination}: {e}",
            source="Utility"
        )
        return False

# --------------------------
# ROUTE SIMPLIFICATION HELPERS
# --------------------------

def flatten_config_dict(data: Dict[str, Any], parent_key: str = "") -> List[Tuple[str, Any]]:
    """Flatten nested configuration dict into dot-notation key/value pairs.

    Example: {"tasks": {"FilesystemMonitor": {"enabled": True}}} ->
             [("tasks.FilesystemMonitor.enabled", True)]
    """
    items: List[Tuple[str, Any]] = []
    for k, v in data.items():
        new_key = f"{parent_key}.{k}" if parent_key else k
        if isinstance(v, dict):
            items.extend(flatten_config_dict(v, new_key))
        else:
            items.append((new_key, v))
    return items

def apply_config_updates(config_mgr, data: Dict[str, Any], save: bool = True) -> bool:
    """Apply flattened configuration updates to ConfigurationManager instance.
    Performs a single save at end if save=True.
    Returns True/False based on save success (or True if save disabled).
    """
    from backend.utils.logging import LogManager
    try:
        for key, value in flatten_config_dict(data):
            config_mgr.set_value(key, value, save=False)
        if save:
            return config_mgr.save_configuration()
        return True
    except Exception as e:
        LogManager.get().error(f"apply_config_updates failed: {e}", source="Utility")
        return False

def get_default_config_path() -> str:
    """Return absolute path of default-config.yaml."""
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), 'default-config.yaml')

def load_default_config() -> Optional[Dict[str, Any]]:
    """Load default YAML configuration; returns dict or None on failure."""
    from backend.utils.logging import LogManager
    path = get_default_config_path()
    try:
        with open(path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        LogManager.get().error(f"Default configuration file not found at {path}", source="Utility")
    except yaml.YAMLError as e:
        LogManager.get().error(f"Error parsing default configuration YAML: {e}", source="Utility")
    except Exception as e:
        LogManager.get().error(f"Error loading default configuration: {e}", source="Utility")
    return None

def reset_config_to_defaults(config_mgr) -> Tuple[bool, Optional[str]]:
    """Reset configuration manager values to defaults. Returns (success, error_message)."""
    defaults = load_default_config()
    if defaults is None:
        return False, "Failed to load default configuration file"
    success = apply_config_updates(config_mgr, defaults, save=True)
    if not success:
        return False, "Failed to save configuration"
    return True, None

def compute_monitor_status(monitor_name: str, is_running: bool, is_enabled: bool, status_data: Dict[str, Any] | None) -> Dict[str, Any]:
    """Derive monitor status dict with stale detection. Accepts None for status_data safely."""
    from backend.utils.logging import LogManager
    if not isinstance(status_data, dict):
        status_data = {}
    events_processed = status_data.get("events_processed", 0) if is_running else 0
    last_update = status_data.get("last_update") if is_running else None

    if is_running:
        if last_update and isinstance(last_update, str):
            try:
                # Support 'Z' suffix
                parsed = datetime.fromisoformat(last_update.replace('Z', '+00:00'))
                if parsed.tzinfo:
                    parsed = parsed.replace(tzinfo=None)
                stale = (datetime.now() - parsed).total_seconds() > 30
            except Exception as e:
                LogManager.get().trace(f"compute_monitor_status parse error for {monitor_name}: {e}", source="Utility")
                stale = False
            actual_status = "stale" if stale else "active"
        else:
            # Running but no last update yet (just started) => active
            actual_status = "active"
    else:
        actual_status = "enabled" if is_enabled else "disabled"

    return {
        "name": monitor_name,
        "status": actual_status,
        "running": is_running,
        "enabled_in_config": is_enabled,
        "events_processed": events_processed,
        "last_update": last_update
    }

def build_all_monitor_status(session_manager, task_manager, config_mgr) -> Dict[str, Any]:
    """Build status list and aggregate counts for all monitors (robust against None)."""
    monitor_list: List[Dict[str, Any]] = []
    for monitor_name in session_manager.get_available_monitor_names() or []:
        running = task_manager.is_task_running(monitor_name)
        enabled = config_mgr.is_task_enabled(monitor_name)
        status_data = session_manager.get_monitor_status(monitor_name) if running else {}
        if not running:
            session_manager.clear_monitor_status(monitor_name)
        monitor_list.append(compute_monitor_status(monitor_name, running, enabled, status_data))
    return {
        "monitors": monitor_list,
        "total": len(monitor_list),
        "active": sum(1 for m in monitor_list if m["running"]),
        "enabled": sum(1 for m in monitor_list if m["enabled_in_config"]),
        "timestamp": datetime.now().isoformat()
    }

def success_dict(**kwargs) -> Dict[str, Any]:
    """Standard success response dictionary wrapper adding success=True."""
    base = {"success": True}
    base.update(kwargs)
    return base

def error_dict(error: str, **kwargs) -> Dict[str, Any]:
    """Standard error response dictionary wrapper adding success=False and error message."""
    base = {"success": False, "error": error}
    base.update(kwargs)
    return base
