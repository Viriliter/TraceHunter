"""
System Indexer - Indexes system folders and processes on first run
Stores results to avoid re-indexing on subsequent startups
"""
import os
import json
import threading
import psutil
from pathlib import Path
from typing import Dict, List, Callable, Optional, Any
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import multiprocessing

from backend.utils import HashAlgorithm
from backend.utils.logging import LogManager


class SystemIndexer:
    """
    Indexes system folders and processes on first startup.
    Stores results in a JSON file to avoid re-indexing.
    """
    __instance = None
    __lock = threading.Lock()

    INDEX_FILE = "system_index.json"

    PROVIDER_NAME = "SystemIndexer"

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
        self._message_broker = None  # Will be set by set_message_broker()
        self._pending_notifications = []  # Queue for notifications before broker is ready

        # Callbacks for progress updates
        self._progress_callbacks: list[Callable[[float, str, str, str, Any], None]] = []
        self._stop_requested = False  # flag to support stop()
        self._task_manager = None  # Will be set to check global shutdown state

        # Enhanced progress tracking
        self._current_step = ""
        self._total_executables = 0
        self._hashed_executables = 0
        self._total_folders = 0
        self._current_file = ""

    @classmethod
    def get(cls) -> 'SystemIndexer':
        """Get singleton instance"""
        return cls()

    def set_message_broker(self, broker):
        """Set the message broker for sending notifications"""
        self._message_broker = broker

        # Process any pending notifications
        self._process_pending_notifications()

    def set_task_manager(self, task_manager):
        """Set the task manager reference to check for shutdown signals"""
        self._task_manager = task_manager

    def _is_shutdown_requested(self) -> bool:
        """Check if shutdown has been requested (either locally or globally)"""
        if self._stop_requested:
            return True

        # Check global shutdown state from TaskManager if available
        if self._task_manager:
            try:
                # Access the private shutdown flag
                return getattr(self._task_manager, '_TaskManager__shutdown', False)
            except Exception:
                pass

        return False

    def _send_notification(self, severity: str, title: str, message: str, data: dict = None):
        """
        Send a notification via MessageBroker to be displayed in the frontend

        Args:
            severity: Notification severity (Info, Warning, Error, Critical)
            title: Notification title
            message: Notification message
            data: Additional data to include in notification
        """
        # If MessageBroker is not set yet, queue the notification for later
        if not self._message_broker:
            LogManager.get().debug(
                f"MessageBroker not ready yet, queueing notification: [{severity}] {title}",
                source="SystemIndexer"
            )
            self._pending_notifications.append({
                "severity": severity,
                "title": title,
                "message": message,
                "data": data
            })
            return

        try:
            from backend.core.channel import Channel
            from backend.core.event import Event, EventType, Metadata, Payload

            notification_payload = {
                "type": self.PROVIDER_NAME,
                "severity": severity,
                "title": title,
                "message": message,
                "timestamp": datetime.now().isoformat(),
            }

            if data:
                notification_payload["data"] = data

            # Create metadata first
            metadata = Metadata(
                event_type=EventType.SYSTEM,
                provider=self.PROVIDER_NAME,
                timestamp=datetime.now().isoformat()
            )

            # Create event with metadata and payload
            event = Event(
                metadata=metadata,
                payload=Payload(notification_payload)
            )

            # Use publish_sync since we're in a sync context
            self._message_broker.publish_sync(Channel.SYSTEM, event)

            LogManager.get().info(
                f"Notification sent: [{severity}] {title}",
                source="SystemIndexer"
            )

        except Exception as e:
            LogManager.get().error(
                f"Error sending notification: {e}",
                source="SystemIndexer"
            )

    def _process_pending_notifications(self):
        """Process and send any notifications that are pending"""
        if not self._pending_notifications:
            return

        LogManager.get().info(
            f"Processing {len(self._pending_notifications)} pending notification(s)",
            source="SystemIndexer"
        )

        for notification in self._pending_notifications:
            try:
                self._send_notification(
                    severity=notification["severity"],
                    title=notification["title"],
                    message=notification["message"],
                    data=notification.get("data")
                )
            except Exception as e:
                LogManager.get().error(
                    f"Error processing pending notification: {e}",
                    source="SystemIndexer"
                )

        # Clear the pending notifications queue
        self._pending_notifications.clear()

        LogManager.get().info(
            "All pending notifications processed",
            source="SystemIndexer"
        )

    def add_progress_callback(self, callback: Callable[[float, str, str, str, Any], None]):
        """Add a callback to be notified of progress updates"""
        with self._lock:
            self._progress_callbacks.append(callback)

    def _notify_progress(self, progress: float, operation: str, step: str = "", current_file: str = ""):
        """Notify all callbacks of progress update with enhanced details"""
        with self._lock:
            self._index_progress = progress
            self._current_operation = operation
            self._current_step = step
            self._current_file = current_file

            for callback in self._progress_callbacks:
                try:
                    stat = {'total_executables': self._total_executables,
                            'hashed_executables': self._hashed_executables,
                            'total_folders': self._total_folders
                            }
                    callback(progress, operation, step, current_file, stat)
                except TypeError:
                    # Fallback for old callback signature
                    try:
                        callback(progress, operation)
                    except Exception as e:
                        LogManager.get().error(
                            f"Error in progress callback: {e}",
                            source="SystemIndexer"
                        )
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

    def get_detailed_progress(self) -> Dict:
        """Get detailed indexing progress information"""
        with self._lock:
            return {
                'progress': self._index_progress,
                'operation': self._current_operation,
                'step': self._current_step,
                'current_file': self._current_file,
                'total_executables': self._total_executables,
                'hashed_executables': self._hashed_executables,
                'total_folders': self._total_folders
            }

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
        """Load existing index from file and verify integrity"""
        try:
            with open(self.INDEX_FILE, 'r', encoding='utf-8') as f:
                self._index_data = json.load(f)

            LogManager.get().info(
                f"Loaded system index from {self.INDEX_FILE}",
                source="SystemIndexer"
            )

            # Verify integrity of loaded index
            integrity_valid = self.verify_index_integrity()

            if not integrity_valid:
                LogManager.get().warning(
                    "Index integrity verification failed or not available. "
                    "Consider re-indexing for security.",
                    source="SystemIndexer"
                )
                # Continue using the index but warn user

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
        """Save index to file with integrity hash"""
        try:
            from backend.utils.utility import calculate_data_hash

            # Create a copy of data without the hash field for initial save
            data_to_save = self._index_data.copy()

            # Remove existing index_hash if present (for re-indexing scenarios)
            data_to_save.pop("index_hash", None)

            # Convert HashAlgorithm enum keys to strings in executables
            if "executables" in data_to_save:
                executables_converted = {}
                for exe_path, exe_info in data_to_save["executables"].items():
                    exe_info_copy = exe_info.copy()
                    if "hashes" in exe_info_copy:
                        # Convert HashAlgorithm enum keys to strings
                        hashes_converted = {}
                        for algo, hash_value in exe_info_copy["hashes"].items():
                            if isinstance(algo, HashAlgorithm):
                                hashes_converted[algo.value] = hash_value
                            else:
                                hashes_converted[algo] = hash_value
                        exe_info_copy["hashes"] = hashes_converted
                    executables_converted[exe_path] = exe_info_copy
                data_to_save["executables"] = executables_converted

            # Convert to JSON string (deterministic ordering for consistent hashing)
            json_string = json.dumps(data_to_save, indent=2, sort_keys=True)

            # Calculate SHA256 hash of the JSON content
            index_hash = calculate_data_hash(json_string, algorithm=HashAlgorithm.SHA256)

            # Add hash to the data
            data_to_save["index_hash"] = {
                "algorithm": HashAlgorithm.SHA256.value,
                "hash": index_hash,
                "timestamp": datetime.now().isoformat()
            }

            # Write to file
            with open(self.INDEX_FILE, 'w', encoding='utf-8') as f:
                json.dump(data_to_save, f, indent=2)

            LogManager.get().info(
                f"Saved system index to {self.INDEX_FILE} (SHA256: {index_hash[:16]}...)",
                source="SystemIndexer"
            )

            # Update internal data with hash
            self._index_data = data_to_save

            return True

        except Exception as e:
            LogManager.get().error(
                f"Failed to save index: {e}",
                source="SystemIndexer"
            )
            return False

    def verify_index_integrity(self) -> bool:
        """
        Verify the integrity of the loaded index by checking its hash.

        Returns:
            True if hash is valid, False if invalid or missing
        """
        try:
            from backend.utils.utility import calculate_data_hash

            if not self._index_data:
                LogManager.get().warning(
                    "No index data loaded to verify",
                    source="SystemIndexer"
                )
                return False

            # Get stored hash
            stored_hash_info = self._index_data.get("index_hash")
            if not stored_hash_info:
                LogManager.get().warning(
                    "No integrity hash found in index file (older version?)",
                    source="SystemIndexer"
                )
                return False

            stored_hash = stored_hash_info.get("hash")
            algorithm_value = stored_hash_info.get("algorithm", None)

            if algorithm_value is None:
                return False

            if isinstance(algorithm_value, str):
                algorithm = HashAlgorithm(algorithm_value.lower())
            else:
                algorithm = algorithm_value

            if not stored_hash:
                LogManager.get().warning(
                    "Invalid hash format in index file",
                    source="SystemIndexer"
                )
                return False

            # Create copy without hash for verification
            data_for_verification = self._index_data.copy()
            data_for_verification.pop("index_hash", None)

            # Calculate hash of current data
            json_string = json.dumps(data_for_verification, indent=2, sort_keys=True)
            calculated_hash = calculate_data_hash(json_string, algorithm=algorithm)

            # Compare hashes
            if calculated_hash == stored_hash:
                LogManager.get().info(
                    f"Index integrity verified ({algorithm.value.upper()}: {calculated_hash[:16]}...)",
                    source="SystemIndexer"
                )
                return True
            else:
                LogManager.get().error(
                    f"Index integrity check FAILED! File may have been tampered with.\n"
                    f"  Expected: {stored_hash[:32]}...\n"
                    f"  Calculated: {calculated_hash[:32]}...",
                    source="SystemIndexer"
                )

                # Send notification about integrity failure
                self._send_notification(
                    severity="Error",
                    title="Index Integrity Check Failed",
                    message="The integrity check of the system index has failed. The index may have been tampered with.",
                    data={
                        "expected_hash": stored_hash,
                        "calculated_hash": calculated_hash,
                    }
                )

                return False

        except Exception as e:
            LogManager.get().error(
                f"Error verifying index integrity: {e}",
                source="SystemIndexer"
            )
            return False

    def run(self) -> bool:
        """Backward-compatible wrapper used by routes.py to start indexing."""
        return self.perform_indexing()

    def stop(self) -> bool:
        """Request cooperative stop of ongoing indexing. Returns True if a stop signal was set."""
        with self._lock:
            if not self._is_indexing:
                return False
            self._stop_requested = True
        LogManager.get().info("SystemIndexer stop requested", source="SystemIndexer")
        return True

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
            self._stop_requested = False  # reset stop flag
            # Reset progress tracking
            self._total_executables = 0
            self._hashed_executables = 0
            self._total_folders = len(self.SYSTEM_PATHS)
            self._current_file = ""
            self._current_step = ""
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
            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(5.0, "Collecting system information", step="System Info")
            self._index_system_info()

            # Step 2: Index running processes (25%)
            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(25.0, "Indexing running processes", step="Processes")
            self._index_processes()

            # Step 3: Index system folders (50%)
            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(50.0, "Indexing system folders", step="Folders")
            self._index_folders()

            # Step 4: Hashing executables (80%)
            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(80.0, "Indexing system executables", step="Hashing")
            self._index_executables()

            # Step 5: Save index (95%)
            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(95.0, "Saving index to disk", step="Saving")
            self.save_index()

            if self._is_shutdown_requested(): return self._abort_indexing()
            self._notify_progress(100.0, "Indexing complete", step="Complete")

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

    def _abort_indexing(self) -> bool:
        """Internal helper to finalize a cooperative stop request."""
        with self._lock:
            self._is_indexing = False
            self._indexing_complete = False
        self._notify_progress(self._index_progress, "Indexing aborted")
        self._send_notification(
            severity="Warning",
            title="Indexing Aborted",
            message="System indexing was aborted by user request.",
            data={"progress": self._index_progress}
        )
        LogManager.get().warning("System indexing aborted", source="SystemIndexer")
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
        """Index system folders structure using parallel processing"""
        try:
            folders = {}
            total_paths = len(self.SYSTEM_PATHS)

            # Use ThreadPoolExecutor for parallel directory scanning
            max_workers = min(4, multiprocessing.cpu_count())

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                # Submit all paths for parallel scanning
                future_to_path = {}
                for path in self.SYSTEM_PATHS:
                    if os.path.exists(path):
                        future = executor.submit(self._scan_directory, path, max_depth=2)
                        future_to_path[future] = path

                # Collect results as they complete
                completed = 0
                for future in as_completed(future_to_path):
                    if self._is_shutdown_requested():
                        executor.shutdown(wait=False, cancel_futures=True)
                        break

                    path = future_to_path[future]
                    try:
                        result = future.result()
                        folders[path] = result
                        completed += 1

                        # Update progress accurately
                        progress = 25.0 + (25.0 * (completed / total_paths))
                        self._notify_progress(progress, f"Indexed folder: {path}")

                    except Exception as e:
                        LogManager.get().error(
                            f"Error scanning {path}: {e}",
                            source="SystemIndexer"
                        )

            self._index_data["folders"] = folders

            LogManager.get().info(
                f"Indexed {len(folders)} system folders",
                source="SystemIndexer"
            )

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
        """Index system executables in common locations using parallel processing"""
        try:
            from backend.utils.utility import calculate_file_hashes, verify_file_signature

            executables = {}

            # First pass: collect all executable paths
            exe_paths = []
            for base_path in self.SYSTEM_PATHS:
                if self._is_shutdown_requested():
                    break
                if not os.path.exists(base_path):
                    continue

                self._notify_progress(50.0, f"Discovering executables in {base_path}", step="Hashing", current_file=base_path)

                # Scan for .exe files (limited depth to avoid taking too long)
                for root, dirs, files in os.walk(base_path):
                    if self._is_shutdown_requested():
                        break
                    # Limit depth
                    depth = root[len(base_path):].count(os.sep)
                    if depth > 2:
                        dirs[:] = []  # Don't recurse deeper
                        continue

                    for file in files:
                        if file.lower().endswith('.exe'):
                            exe_paths.append(os.path.join(root, file))

            if self._is_shutdown_requested():
                return

            total_executables = len(exe_paths)

            # Update total executables count
            with self._lock:
                self._total_executables = total_executables

            LogManager.get().info(
                f"Found {total_executables} executables to index",
                source="SystemIndexer"
            )

            if total_executables == 0:
                self._index_data["hashing"] = {}
                return

            # Second pass: process executables in parallel
            max_workers = min(8, multiprocessing.cpu_count() * 2)
            processed_count = 0
            signed_count = 0

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                # Submit all executable processing tasks
                future_to_path = {
                    executor.submit(self._process_executable, path): path
                    for path in exe_paths
                }

                # Collect results as they complete
                for future in as_completed(future_to_path):
                    if self._is_shutdown_requested():
                        executor.shutdown(wait=False, cancel_futures=True)
                        break

                    exe_path = future_to_path[future]
                    filename = os.path.basename(exe_path)

                    try:
                        exe_info = future.result()
                        if exe_info:
                            executables[exe_path] = exe_info
                            if exe_info.get("is_signed"):
                                signed_count += 1

                        processed_count += 1

                        # Update hashed executables count
                        with self._lock:
                            self._hashed_executables = processed_count

                        # Update progress accurately (50% to 95%)
                        progress = 50.0 + (45.0 * (processed_count / total_executables))

                        # Update every file (for better real-time tracking)
                        self._notify_progress(
                            progress,
                            f"[{processed_count}/{total_executables}] Hashing executable: {filename}",
                            step="Hashing",
                            current_file=filename
                        )

                    except Exception as e:
                        LogManager.get().error(
                            f"Error processing {exe_path}: {e}",
                            source="SystemIndexer"
                        )

            self._index_data["executables"] = executables

            LogManager.get().info(
                f"Indexed {len(executables)} executables ({signed_count} signed with hashes)",
                source="SystemIndexer"
            )

        except Exception as e:
            LogManager.get().error(
                f"Error indexing executables: {e}",
                source="SystemIndexer"
            )

    def _process_executable(self, full_path: str) -> Optional[Dict]:
        """
        Process a single executable file (signature check and hashing).
        This method is designed to be run in parallel.

        Args:
            full_path: Full path to the executable

        Returns:
            Dictionary with executable information or None on error
        """
        try:
            from backend.utils.utility import calculate_file_hashes, verify_file_signature

            stat_info = os.stat(full_path)

            exe_info = {
                "name": os.path.basename(full_path),
                "size": stat_info.st_size,
                "modified": stat_info.st_mtime,
                "is_signed": False,
                "signature_valid": False,
                "signer": None,
            }

            # Check digital signature
            sig_info = verify_file_signature(full_path)
            exe_info["is_signed"] = sig_info.get("is_signed", False)
            exe_info["signature_valid"] = sig_info.get("is_valid", False)
            exe_info["signer"] = sig_info.get("signer")

            # Calculate hashes only for signed executables
            if exe_info["is_signed"]:
                # Calculate multiple hashes efficiently
                hashes = calculate_file_hashes(full_path, algorithms=[HashAlgorithm.SHA256])
                exe_info["hashes"] = hashes

                LogManager.get().trace(
                    f"Indexed signed executable: {exe_info['name']} (SHA256: {hashes.get(HashAlgorithm.SHA256, 'N/A')[:16]}...)",
                    source="SystemIndexer"
                )

            return exe_info

        except (PermissionError, OSError) as e:
            LogManager.get().trace(
                f"Cannot access {full_path}: {e}",
                source="SystemIndexer"
            )
            return None
        except Exception as e:
            LogManager.get().error(
                f"Error processing executable {full_path}: {e}",
                source="SystemIndexer"
            )
            return None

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