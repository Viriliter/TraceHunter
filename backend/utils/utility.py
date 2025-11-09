import ctypes
import sys
from enum import Enum
import time
import functools
from pathlib import Path
from typing import Dict, Optional
import psutil
import subprocess
import re
import hashlib

import pywintrace
from etw import evntrace as et

from backend.core.exceptions import *

__DRIVE_MAP_CACHE = None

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


def calculate_file_hash(file_path: str, algorithm: str = "sha256") -> Optional[str]:
    """
    Calculate hash of a file using specified algorithm.

    Args:
        file_path: Full path to the file
        algorithm: Hash algorithm to use (md5, sha1, sha256, sha512)

    Returns:
        Hex string of the hash, or None if error occurs
    """
    try:
        # Create hash object based on algorithm
        if algorithm.lower() == "md5":
            hasher = hashlib.md5()
        elif algorithm.lower() == "sha1":
            hasher = hashlib.sha1()
        elif algorithm.lower() == "sha256":
            hasher = hashlib.sha256()
        elif algorithm.lower() == "sha512":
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


def calculate_file_hashes(file_path: str, algorithms: list = None) -> Dict[str, Optional[str]]:
    """
    Calculate multiple hashes for a file at once (more efficient than multiple calls).

    Args:
        file_path: Full path to the file
        algorithms: List of algorithms to use (default: ["md5", "sha1", "sha256"])

    Returns:
        Dictionary mapping algorithm name to hash value
    """
    if algorithms is None:
        algorithms = ["md5", "sha1", "sha256"]

    try:
        # Create all hash objects
        hashers = {}
        for algo in algorithms:
            algo_lower = algo.lower()
            if algo_lower == "md5":
                hashers[algo_lower] = hashlib.md5()
            elif algo_lower == "sha1":
                hashers[algo_lower] = hashlib.sha1()
            elif algo_lower == "sha256":
                hashers[algo_lower] = hashlib.sha256()
            elif algo_lower == "sha512":
                hashers[algo_lower] = hashlib.sha512()

        # Read file once and update all hashers
        with open(file_path, 'rb') as f:
            while chunk := f.read(8192):  # 8KB chunks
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
    """
    Verify digital signature of an executable file on Windows.

    Args:
        file_path: Full path to the executable

    Returns:
        Dictionary with signature information:
        {
            "is_signed": bool,
            "is_valid": bool,
            "signer": str or None,
            "subject": str or None,
            "issuer": str or None,
            "error": str or None
        }
    """
    result = {
        "is_signed": False,
        "is_valid": False,
        "signer": None,
        "subject": None,
        "issuer": None,
        "error": None
    }

    try:
        # Use PowerShell to verify signature (most reliable on Windows)
        ps_command = f'''
        $sig = Get-AuthenticodeSignature -FilePath "{file_path}"
        @{{
            Status = $sig.Status.ToString()
            SignerCertificate = if ($sig.SignerCertificate) {{
                @{{
                    Subject = $sig.SignerCertificate.Subject
                    Issuer = $sig.SignerCertificate.Issuer
                }}
            }} else {{ $null }}
        }} | ConvertTo-Json
        '''

        ps_result = subprocess.run(
            ["powershell", "-Command", ps_command],
            capture_output=True,
            text=True,
            timeout=5
        )

        if ps_result.returncode == 0:
            import json
            sig_info = json.loads(ps_result.stdout)

            status = sig_info.get("Status", "")
            result["is_signed"] = status != "NotSigned"
            result["is_valid"] = status == "Valid"

            if sig_info.get("SignerCertificate"):
                cert = sig_info["SignerCertificate"]
                result["subject"] = cert.get("Subject")
                result["issuer"] = cert.get("Issuer")

                # Extract signer name from subject (CN= field)
                if result["subject"]:
                    match = re.search(r'CN=([^,]+)', result["subject"])
                    if match:
                        result["signer"] = match.group(1)
        else:
            result["error"] = f"PowerShell error: {ps_result.stderr}"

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

def calculate_data_hash(data: str, algorithm: str = "md5") -> str:
    """
    Calculate hash of a string data using specified algorithm.
    Used primarily for configuration integrity checking.

    Args:
        data: String data to hash
        algorithm: Hash algorithm to use (md5, sha1, sha256, sha512)

    Returns:
        Hex string of the hash

    Raises:
        ValueError: If unsupported algorithm is specified
    """
    # Create hash object based on algorithm
    if algorithm.lower() == "md5":
        hasher = hashlib.md5()
    elif algorithm.lower() == "sha1":
        hasher = hashlib.sha1()
    elif algorithm.lower() == "sha256":
        hasher = hashlib.sha256()
    elif algorithm.lower() == "sha512":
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
