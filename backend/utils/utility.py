import ctypes
import sys
from enum import Enum
import time
import functools
from pathlib import Path
import psutil
import subprocess
import re

import pywintrace
from etw import evntrace as et

from backend.core.exceptions import *


class OS_PLATFORM(Enum):
    WINDOWS = 'Windows'
    LINUX = 'Linux'
    MACOS = 'MacOS'
    UNKNOWN = 'Unknown'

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
        print(f"[TIMED] {func.__name__} executed in {duration_ms:.2f} ms")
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

def resolve_provider(provider_name: str) -> pywintrace.GUID:
    # Remove any suffix after '/' in provider name (e.g., "Microsoft-Windows-Sysmon/Operational")
    if provider_name.__contains__('/'):
        provider_name = provider_name.split('/')[0]

    result = subprocess.run(
        ["logman", "query", "providers", provider_name],
        capture_output=True, text=True
    )
    match = re.search(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}}", result.stdout, re.IGNORECASE)
    return pywintrace.GUID(f"{match.group(0).upper()}") if match else None

def create_provider(provider_name: str, any_keywords=None, level=et.TRACE_LEVEL_INFORMATION) -> Optional[pywintrace.ProviderInfo]:
    guid = resolve_provider(provider_name)
    if guid is None:
        THROW_EXCEPTION(ProviderResolutionError(f"ETW provider '{provider_name}' not found"))
    return pywintrace.ProviderInfo(name=provider_name, guid=guid, any_keywords=any_keywords, level=level)

def query_dos_device(drive_letter: str) -> Optional[str]:
    buffer = ctypes.create_unicode_buffer(1024)
    result = ctypes.windll.kernel32.QueryDosDeviceW(f"{drive_letter}:", buffer, 1024)
    if result != 0:
        return buffer.value
    return None

def nt_to_dos_path(nt_path: str) -> str:
    for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        device_path = query_dos_device(drive)
        if device_path and nt_path.startswith(device_path):
            return nt_path.replace(device_path, f"{drive}:")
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
