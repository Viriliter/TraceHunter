"""
System Indexer - Indexes system folders and processes on first run
Stores results to avoid re-indexing on subsequent startups
"""
import os
import json
import threading
import psutil
from pathlib import Path
from typing import Dict, List, Callable
from datetime import datetime

from backend.utils.logging import LogManager


class SystemIndexer:
    """
    Indexes system folders and processes on first startup.
    Stores results in a JSON file to avoid re-indexing.
    """
    __instance = None
    __lock = threading.Lock()

    INDEX_FILE = "system_index.json"

    # Critical Windows system paths to index
    SYSTEM_PATHS = [
        "C:\\Windows\\System32",
        "C:\\Windows\\SysWOW64",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
    ]

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(SystemIndexer, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return

        self._initialized = True
        self._index_data: Dict = {}
        self._is_indexing = False
        self._indexing_complete = False
        self._index_progress = 0.0
        self._current_operation = ""
        self._lock = threading.RLock()

        # Callbacks for progress updates
        self._progress_callbacks: List[Callable[[float, str], None]] = []

    @classmethod
    def get(cls) -> 'SystemIndexer':
        """Get singleton instance"""
        return cls()

    def add_progress_callback(self, callback: Callable[[float, str], None]):
        """Add a callback to be notified of progress updates"""
        with self._lock:
            self._progress_callbacks.append(callback)

    def _notify_progress(self, progress: float, operation: str):
        """Notify all callbacks of progress update"""
        with self._lock:
            self._index_progress = progress
            self._current_operation = operation

            for callback in self._progress_callbacks:
                try:
                    callback(progress, operation)
                except Exception as e:
                    LogManager.get().error(
                        f"Error in progress callback: {e}",
                        source="SystemIndexer"
                    )

    def is_indexing(self) -> bool:
        """Check if indexing is in progress"""
        with self._lock:
            return self._is_indexing

    def is_complete(self) -> bool:
        """Check if indexing is complete"""
        with self._lock:
            return self._indexing_complete

    def get_progress(self) -> tuple[float, str]:
        """Get current indexing progress (0-100) and operation description"""
        with self._lock:
            return self._index_progress, self._current_operation

    def needs_indexing(self) -> bool:
        """Check if system needs to be indexed"""
        index_path = Path(self.INDEX_FILE)

        if not index_path.exists():
            return True

        try:
            # Check if index is older than 7 days
            mod_time = datetime.fromtimestamp(index_path.stat().st_mtime)
            age_days = (datetime.now() - mod_time).days

            if age_days > 7:
                LogManager.get().info(
                    f"Index file is {age_days} days old, re-indexing recommended",
                    source="SystemIndexer"
                )
                return True

            return False

        except Exception as e:
            LogManager.get().error(
                f"Error checking index file: {e}",
                source="SystemIndexer"
            )
            return True

    def load_index(self) -> bool:
        """Load existing index from file"""
        try:
            with open(self.INDEX_FILE, 'r', encoding='utf-8') as f:
                self._index_data = json.load(f)

            LogManager.get().info(
                f"Loaded system index from {self.INDEX_FILE}",
                source="SystemIndexer"
            )

            with self._lock:
                self._indexing_complete = True
                self._index_progress = 100.0

            return True

        except FileNotFoundError:
            LogManager.get().info(
                "No existing index found, indexing required",
                source="SystemIndexer"
            )
            return False
        except Exception as e:
            LogManager.get().error(
                f"Failed to load index: {e}",
                source="SystemIndexer"
            )
            return False

    def save_index(self) -> bool:
        """Save index to file"""
        try:
            with open(self.INDEX_FILE, 'w', encoding='utf-8') as f:
                json.dump(self._index_data, f, indent=2)

            LogManager.get().info(
                f"Saved system index to {self.INDEX_FILE}",
                source="SystemIndexer"
            )
            return True

        except Exception as e:
            LogManager.get().error(
                f"Failed to save index: {e}",
                source="SystemIndexer"
            )
            return False

    def perform_indexing(self) -> bool:
        """
        Perform full system indexing.
        This should be called in a separate thread to avoid blocking.
        """
        with self._lock:
            if self._is_indexing:
                LogManager.get().warning(
                    "Indexing already in progress",
                    source="SystemIndexer"
                )
                return False

            self._is_indexing = True
            self._indexing_complete = False
            self._index_progress = 0.0

        try:
            LogManager.get().info(
                "Starting system indexing...",
                source="SystemIndexer"
            )

            self._index_data = {
                "indexed_at": datetime.now().isoformat(),
                "system_info": {},
                "processes": {},
                "folders": {},
                "executables": {},
            }

            # Step 1: Index system information (5%)
            self._notify_progress(5.0, "Collecting system information")
            self._index_system_info()

            # Step 2: Index running processes (25%)
            self._notify_progress(25.0, "Indexing running processes")
            self._index_processes()

            # Step 3: Index system folders (50%)
            self._notify_progress(50.0, "Indexing system folders")
            self._index_folders()

            # Step 4: Index executables (80%)
            self._notify_progress(80.0, "Indexing system executables")
            self._index_executables()

            # Step 5: Save index (95%)
            self._notify_progress(95.0, "Saving index to disk")
            self.save_index()

            # Complete (100%)
            self._notify_progress(100.0, "Indexing complete")

            with self._lock:
                self._indexing_complete = True
                self._is_indexing = False

            LogManager.get().info(
                "System indexing completed successfully",
                source="SystemIndexer"
            )

            return True

        except Exception as e:
            LogManager.get().error(
                f"Error during indexing: {e}",
                source="SystemIndexer"
            )

            with self._lock:
                self._is_indexing = False
                self._indexing_complete = False

            return False

    def _index_system_info(self):
        """Index basic system information"""
        try:
            self._index_data["system_info"] = {
                "hostname": os.environ.get('COMPUTERNAME', 'Unknown'),
                "username": os.environ.get('USERNAME', 'Unknown'),
                "os": os.name,
                "cpu_count": psutil.cpu_count(),
                "total_memory": psutil.virtual_memory().total,
            }
        except Exception as e:
            LogManager.get().error(
                f"Error indexing system info: {e}",
                source="SystemIndexer"
            )

    def _index_processes(self):
        """Index currently running processes"""
        try:
            processes = {}

            for proc in psutil.process_iter(['pid', 'name', 'exe', 'username', 'create_time']):
                try:
                    info = proc.info
                    if info['name']:
                        processes[info['pid']] = {
                            "name": info['name'],
                            "exe": info['exe'] or "Unknown",
                            "username": info['username'] or "Unknown",
                            "create_time": info['create_time'] or 0,
                        }
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass

            self._index_data["processes"] = processes

            LogManager.get().info(
                f"Indexed {len(processes)} running processes",
                source="SystemIndexer"
            )

        except Exception as e:
            LogManager.get().error(
                f"Error indexing processes: {e}",
                source="SystemIndexer"
            )

    def _index_folders(self):
        """Index system folders structure"""
        try:
            folders = {}
            total_paths = len(self.SYSTEM_PATHS)

            for idx, path in enumerate(self.SYSTEM_PATHS):
                if not os.path.exists(path):
                    continue

                # Update progress within this step
                sub_progress = 50.0 + (30.0 * (idx / total_paths))
                self._notify_progress(sub_progress, f"Indexing folder: {path}")

                folders[path] = self._scan_directory(path, max_depth=2)

            self._index_data["folders"] = folders

        except Exception as e:
            LogManager.get().error(
                f"Error indexing folders: {e}",
                source="SystemIndexer"
            )

    def _scan_directory(self, path: str, max_depth: int = 2, current_depth: int = 0) -> Dict:
        """Recursively scan a directory structure"""
        if current_depth >= max_depth:
            return {}

        try:
            result = {
                "file_count": 0,
                "subdirs": [],
            }

            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            result["subdirs"].append(entry.name)
                        elif entry.is_file(follow_symlinks=False):
                            result["file_count"] += 1
                    except (PermissionError, OSError):
                        pass

            return result

        except (PermissionError, OSError) as e:
            return {"error": str(e)}

    def _index_executables(self):
        """Index system executables in common locations"""
        try:
            executables = {}

            for base_path in self.SYSTEM_PATHS:
                if not os.path.exists(base_path):
                    continue

                self._notify_progress(80.0, f"Scanning executables in {base_path}")

                # Scan for .exe files (limited depth to avoid taking too long)
                for root, dirs, files in os.walk(base_path):
                    # Limit depth
                    depth = root[len(base_path):].count(os.sep)
                    if depth > 2:
                        dirs[:] = []  # Don't recurse deeper
                        continue

                    for file in files:
                        if file.lower().endswith('.exe'):
                            try:
                                full_path = os.path.join(root, file)
                                stat_info = os.stat(full_path)

                                executables[full_path] = {
                                    "name": file,
                                    "size": stat_info.st_size,
                                    "modified": stat_info.st_mtime,
                                }
                            except (PermissionError, OSError):
                                pass

            self._index_data["executables"] = executables

            LogManager.get().info(
                f"Indexed {len(executables)} executables",
                source="SystemIndexer"
            )

        except Exception as e:
            LogManager.get().error(
                f"Error indexing executables: {e}",
                source="SystemIndexer"
            )

    def get_index_data(self) -> Dict:
        """Get the complete index data"""
        with self._lock:
            return self._index_data.copy()

    def is_known_executable(self, exe_path: str) -> bool:
        """Check if an executable is in the index"""
        return exe_path in self._index_data.get("executables", {})

    def is_known_process(self, process_name: str) -> bool:
        """Check if a process name is in the indexed processes"""
        processes = self._index_data.get("processes", {})
        return any(
            p.get("name", "").lower() == process_name.lower()
            for p in processes.values()
        )

    def get_indexed_count(self, category: str) -> int:
        """Get count of indexed items in a category"""
        return len(self._index_data.get(category, {}))
