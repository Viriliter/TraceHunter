import traceback
import os
from typing import Optional

from backend.utils.logging import LogManager


class AppException(Exception):
    """Base exception for all application-level errors."""
    def __init__(self, exception_name: str, details=Optional[dict]):
        super().__init__()
        tb = traceback.extract_stack()[-2]
        self.file = tb.filename
        self.line = tb.lineno
        self.exception_name = exception_name
        self.details = details or {}

    def __str__(self):
        base = f"{self.__class__.__name__}: {self.args[0]}"
        location = f"An exception raised: {self.exception_name} at {self.file}:{self.line})"
        return base + location

    def source(self) -> str:
        return os.path.splitext(self.file)[0]

def LOG_EXCEPTION(exc: AppException):
    if isinstance(exc, AppException):
        LogManager.get().exception(str(exc), source=f"{exc.source()}")
    else:
        print(f"Exception: {exc}")

def THROW_EXCEPTION(exc: AppException):
    if isinstance(exc, AppException):
        LOG_EXCEPTION(exc)
        raise exc
    else:
        print(f"Unsupported exception type")
        raise exc

# CUSTOM EXCEPTIONS

class ConfigLoadError(AppException):
    """Raised when configuration loading fails."""
    def __init__(self, details=None):
        super().__init__(self.__class__.__name__, details={"details": details})

class PrivilegeElevationError(AppException):
    def __init__(self, details=None):
        super().__init__(self.__class__.__name__, details={"details": details})

class UnknownOSPlatformError(AppException):
    def __init__(self, details=None):
        super().__init__(self.__class__.__name__, details={"details": details})

class ProviderResolutionError(AppException):
    def __init__(self, details=None):
        super().__init__(self.__class__.__name__, details={"details": details})

class RedisClientNotInitializedError(AppException):
    def __init__(self, details=None):
        super().__init__(self.__class__.__name__, details={"details": details})
