"""
Checks digital signatures in the background, because one check takes a few hundred milliseconds
"""
import os
import queue
import threading
from typing import Callable, Dict, Optional, Tuple

from backend.utils.logging import LogManager
from backend.utils.utility import verify_file_signature


class SignatureChecker:
    """Verifies executables one at a time on a daemon thread and caches the results"""

    MAX_WAITING = 500
    MAX_CACHED = 2000

    def __init__(self):
        self._requests: "queue.Queue[Tuple[str, Callable[[bool], None]]]" = queue.Queue(self.MAX_WAITING)
        self._cache: Dict[Tuple[str, int, int], bool] = {}
        self._worker: Optional[threading.Thread] = None

    def request(self, path: str, on_result: Callable[[bool], None]) -> bool:
        """
        Queue a check. on_result is called from the worker thread with True for a valid signature and
        False otherwise. It is not called if the signature could not be determined.

        Returns:
            False if too many checks are waiting; the request is dropped
        """
        try:
            self._requests.put_nowait((path, on_result))
        except queue.Full:
            return False
        if self._worker is None:
            self._worker = threading.Thread(target=self._run, name="SignatureChecker", daemon=True)
            self._worker.start()
        return True

    def _run(self) -> None:
        while True:
            path, on_result = self._requests.get()
            try:
                signed = self.check(path)
                if signed is not None:
                    on_result(signed)
            except Exception as e:
                LogManager.get().error(f"Signature check failed for {path}: {e}", source="SignatureChecker")

    def check(self, path: str) -> Optional[bool]:
        """True if the file has a valid signature, False if not, None if that could not be determined"""
        try:
            info = os.stat(path)
        except OSError:
            return None

        # A replaced file must be checked again
        key = (os.path.normcase(path), info.st_mtime_ns, info.st_size)
        if key not in self._cache:
            result = verify_file_signature(path)
            if result["error"]:
                return None
            if len(self._cache) >= self.MAX_CACHED:
                del self._cache[next(iter(self._cache))]
            self._cache[key] = result["is_valid"]
        return self._cache[key]
