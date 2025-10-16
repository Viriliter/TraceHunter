import ctypes
import sys
from enum import Enum
import time
import functools
from typing import Optional

from backend.core.exceptions import PrivilegeElevationError, LOG_EXCEPTION, THROW_EXCEPTION, UnknownOSPlatformError


class OS_PLATFORM(Enum):
    WINDOWS = 'Windows'
    LINUX = 'Linux'
    MACOS = 'MacOS'
    UNKNOWN = 'Unknown'

def timed(func):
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
