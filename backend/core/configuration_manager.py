import threading
import os
import sys
from typing import Any, Optional, Dict
from pathlib import Path

import yaml

from backend.utils import HashAlgorithm
from backend.utils.utility import calculate_data_hash, copy_file_safe

# Absolute path to the project root directory
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent.parent  # core > backend > project root
CONFIG_DIR: Path = PROJECT_ROOT

class ConfigurationManager:
    """
    Thread-safe Singleton Configuration Manager.
    Loads configuration from YAML file and provides runtime access/updates.
    Includes integrity checking via hash validation.
    """
    __instance: Optional['ConfigurationManager'] = None
    __lock = threading.Lock()

    DEFAULT_CONFIG_PATH: Path = Path(os.path.join(CONFIG_DIR, "default-config.yaml"))
    CONFIG_PATH: Path = Path(os.path.join(CONFIG_DIR, "config.yaml"))

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(ConfigurationManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return  # prevent re-initialization

        self._initialized = True
        self._config_lock = threading.RLock()
        self._config: Dict[str, Any] = {}
        self._config_file_path: Optional[Path] = None
        self._using_default_config = False
        self._load_configuration()

    @classmethod
    def get(cls) -> 'ConfigurationManager':
        """
        Get the singleton instance of ConfigurationManager.
        Returns:
            The singleton ConfigurationManager instance
        """
        return cls()

    def _calculate_config_hash(self, config_dict: Dict[str, Any]) -> str:
        """
        Calculate SHA256 hash of configuration data (excluding hash field).

        Args:
            config_dict: Configuration dictionary

        Returns:
            Hex string of SHA256 hash
        """
        # Remove hash field if present
        config_copy = config_dict.copy()
        config_copy.pop("config_hash", None)

        # Convert to JSON string with deterministic ordering
        import json
        json_string = json.dumps(config_copy, sort_keys=True)

        # Calculate SHA256 using utility function
        return calculate_data_hash(json_string, algorithm=HashAlgorithm.SHA256)

    def _verify_config_integrity(self, config_dict: Dict[str, Any]) -> bool:
        """
        Verify integrity of configuration by checking hash.

        Args:
            config_dict: Configuration dictionary to verify

        Returns:
            True if valid, False if hash mismatch or missing
        """
        stored_hash_info = config_dict.get("config_hash")
        if not stored_hash_info:
            from backend.utils.logging import LogManager
            LogManager.get().warning("Configuration hash missing - config may be tampered", source="ConfigurationManager")
            return False

        stored_hash = stored_hash_info.get("hash")
        if not stored_hash:
            from backend.utils.logging import LogManager
            LogManager.get().warning("Configuration hash value missing", source="ConfigurationManager")
            return False

        # Calculate current hash
        calculated_hash = self._calculate_config_hash(config_dict)

        if calculated_hash == stored_hash:
            from backend.utils.logging import LogManager
            LogManager.get().info(
                f"Configuration integrity verified (SHA256: {calculated_hash[:16]}...)",
                source="ConfigurationManager"
            )
            return True
        else:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Configuration integrity check FAILED!\n"
                f"  Expected: {stored_hash[:32]}...\n"
                f"  Calculated: {calculated_hash[:32]}...",
                source="ConfigurationManager"
            )
            return False

    def _load_configuration(self):
        """Load configuration from YAML file with integrity validation"""
        from backend.utils.logging import LogManager

        # If config.yaml doesn't exist but default-config.yaml does, create a copy
        if not self.CONFIG_PATH.exists() and self.DEFAULT_CONFIG_PATH.exists():
            if not copy_file_safe(self.DEFAULT_CONFIG_PATH, self.CONFIG_PATH):
                LogManager.get().warning(
                    f"Failed to create {self.CONFIG_PATH} from default config, will use default in memory",
                    source="ConfigurationManager"
                )

        # Try to load config.yaml first
        if self.CONFIG_PATH.exists():
            try:
                with open(self.CONFIG_PATH, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f) or {}

                # Verify integrity
                if self._verify_config_integrity(config):
                    self._config = config
                    self._config_file_path = self.CONFIG_PATH
                    LogManager.get().info(
                        f"Configuration loaded from: {self.CONFIG_PATH}",
                        source="ConfigurationManager"
                    )
                    return
                else:
                    LogManager.get().warning(
                        f"Configuration file {self.CONFIG_PATH} failed integrity check. "
                        f"Falling back to default configuration.",
                        source="ConfigurationManager"
                    )
            except Exception as e:
                LogManager.get().error(
                    f"Failed to load configuration from {self.CONFIG_PATH}: {e}. "
                    f"Falling back to default.",
                    source="ConfigurationManager"
                )

        # Load default configuration
        if self.DEFAULT_CONFIG_PATH.exists():
            try:
                with open(self.DEFAULT_CONFIG_PATH, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f) or {}

                # Verify default config integrity
                if self._verify_config_integrity(config):
                    self._config = config
                    self._config_file_path = self.CONFIG_PATH  # Save to config.yaml
                    self._using_default_config = True
                    LogManager.get().warning(
                        f"Using default configuration from: {self.DEFAULT_CONFIG_PATH}",
                        source="ConfigurationManager"
                    )
                    return
                else:
                    LogManager.get().critical(
                        f"Default configuration file {self.DEFAULT_CONFIG_PATH} failed integrity check! "
                        f"This is a critical security issue. Exiting application.",
                        source="ConfigurationManager"
                    )
                    sys.exit(1)
            except Exception as e:
                LogManager.get().critical(
                    f"Failed to load default configuration: {e}. Cannot continue. Exiting.",
                    source="ConfigurationManager"
                )
                sys.exit(1)
        else:
            LogManager.get().critical(
                f"Default configuration file not found at {self.DEFAULT_CONFIG_PATH}. "
                f"Cannot continue. Exiting.",
                source="ConfigurationManager"
            )
            sys.exit(1)

    def _load_defaults(self):
        """Load default configuration when file is not available"""
        self._config = {
            "application": {
                "name": "RansomwareDetector",
                "version": "1.0.0",
                "environment": "development"
            },
            "network": {
                "backend": {"host": "0.0.0.0", "port": 4100},
                "redis": {"host": "localhost", "port": 6379, "db": 0},
                "frontend": {"host": "localhost", "port": 4200}
            },
            "logging": {
                "level": "INFO",
                "console": {"enabled": True, "level": None},
                "file": {"enabled": True, "path": "logs/application.log", "level": None}
            },
            "tasks": {},
            "whitelist": {
                "processes": [],
                "directories": [
                    "C:\\Users\\MSI\\AppData\\",
                    "C:\\Program Files\\WindowsApps\\",
                    "C:\\ProgramData\\",
                    "C:\\Device\\"
                ]
            }
        }

    def save_configuration(self) -> bool:
        """Save current configuration to file with integrity hash"""
        if self._config_file_path is None:
            from backend.utils.logging import LogManager
            LogManager.get().warning(
                "Cannot save configuration: file path not set.",
                source="ConfigurationManager"
            )
            return False

        try:
            with self._config_lock:
                # Create copy and remove old hash
                config_to_save = self._config.copy()
                config_to_save.pop("config_hash", None)

                # Calculate hash
                config_hash = self._calculate_config_hash(config_to_save)

                # Add hash to config
                from datetime import datetime
                config_to_save["config_hash"] = {
                    "algorithm": HashAlgorithm.SHA256.value,
                    "hash": config_hash,
                    "timestamp": datetime.now().isoformat()
                }

                # Save to file
                with open(self._config_file_path, 'w', encoding='utf-8') as f:
                    yaml.safe_dump(config_to_save, f, default_flow_style=False, sort_keys=False)

                # Update internal config with hash
                self._config = config_to_save

                from backend.utils.logging import LogManager
                LogManager.get().info(
                    f"Configuration saved to: {self._config_file_path} (SHA256: {config_hash[:16]}...)",
                    source="ConfigurationManager"
                )
                return True
        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Failed to save configuration: {e}",
                source="ConfigurationManager"
            )
            return False

    def get_value(self, key_path: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        Example: get_value("network.backend.host") or get_value("tasks.FilesystemMonitor.enabled")
        """
        with self._config_lock:
            keys = key_path.split('.')
            value = self._config

            for key in keys:
                if isinstance(value, dict):
                    value = value.get(key)
                    if value is None:
                        return default
                else:
                    return default

            return value

    def set_value(self, key_path: str, value: Any, save: bool = True) -> bool:
        """
        Set configuration value using dot notation.

        Args:
            key_path: Dot-separated path to the setting
            value: New value to set
            save: Whether to save configuration to file immediately

        Returns:
            True if successful, False otherwise
        """
        with self._config_lock:
            keys = key_path.split('.')
            config = self._config

            # Navigate to the parent of the target key
            for key in keys[:-1]:
                if key not in config:
                    config[key] = {}
                config = config[key]

            # Set the value
            config[keys[-1]] = value

            from backend.utils.logging import LogManager
            LogManager.get().debug(
                f"Configuration updated: {key_path} = {value}",
                source="ConfigurationManager"
            )

            # Save to file if requested
            if save:
                return self.save_configuration()

            return True

    def get_all(self) -> Dict[str, Any]:
        """Get a copy of the entire configuration"""
        with self._config_lock:
            import copy
            return copy.deepcopy(self._config)

    def reload(self) -> bool:
        """Reload configuration from file"""
        try:
            self._load_configuration()
            from backend.utils.logging import LogManager
            LogManager.get().info(
                "Configuration reloaded successfully.",
                source="ConfigurationManager"
            )
            return True
        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Failed to reload configuration: {e}",
                source="ConfigurationManager"
            )
            return False

    # Network Settings
    def get_backend_host(self) -> str:
        """Get backend host, fallback to environment variable"""
        host = self.get_value("network.backend.host")
        if host is None:
            host = os.environ.get('BACKEND_HOST', '0.0.0.0')
        return host

    def get_backend_port(self) -> int:
        """Get backend port, fallback to environment variable"""
        port = self.get_value("network.backend.port")
        if port is None:
            port = int(os.environ.get('BACKEND_PORT', '4100'))
        return int(port)

    def get_redis_host(self) -> str:
        """Get Redis host, fallback to environment variable"""
        host = self.get_value("network.redis.host")
        if host is None:
            host = os.environ.get('REDIS_HOST', 'localhost')
        return host

    def get_redis_port(self) -> int:
        """Get Redis port, fallback to environment variable"""
        port = self.get_value("network.redis.port")
        if port is None:
            port = int(os.environ.get('REDIS_PORT', '6379'))
        return int(port)

    def get_redis_db(self) -> int:
        """Get Redis database number, fallback to environment variable"""
        db = self.get_value("network.redis.db")
        if db is None:
            db = int(os.environ.get('REDIS_DB', '0'))
        return int(db)

    def get_redis_password(self) -> Optional[str]:
        """Get Redis password, fallback to environment variable"""
        password = self.get_value("network.redis.password")
        if password is None:
            password = os.environ.get('REDIS_PASSWORD')
        return password

    def get_redis_prefix(self) -> str:
        """Get Redis key prefix, fallback to environment variable"""
        prefix = self.get_value("network.redis.prefix")
        if prefix is None:
            prefix = os.environ.get('REDIS_PREFIX', 'ransomware_detector:')
        return prefix

    # Task Management
    def is_task_enabled(self, task_name: str) -> bool:
        """Check if a task is enabled in configuration"""
        return self.get_value(f"tasks.{task_name}.enabled", default=False)

    def enable_task(self, task_name: str, save: bool = True) -> bool:
        """Enable a task"""
        return self.set_value(f"tasks.{task_name}.enabled", True, save=save)

    def disable_task(self, task_name: str, save: bool = True) -> bool:
        """Disable a task"""
        return self.set_value(f"tasks.{task_name}.enabled", False, save=save)

    def get_enabled_tasks(self) -> list[str]:
        """Get list of all enabled task names"""
        tasks = self.get_value("tasks", {})
        return [name for name, config in tasks.items() if config.get("enabled", False)]

    # System Indexer Management
    def is_system_indexer_enabled(self) -> bool:
        """Check if system indexer is enabled in configuration"""
        return self.get_value("system_indexer.enabled", default=True)

    def enable_system_indexer(self, save: bool = True) -> bool:
        """Enable system indexer"""
        return self.set_value("system_indexer.enabled", True, save=save)

    def disable_system_indexer(self, save: bool = True) -> bool:
        """Disable system indexer"""
        return self.set_value("system_indexer.enabled", False, save=save)

    # Logging Settings
    def get_log_level(self) -> int:
        """Get configured log level"""
        try:
            return int(self.get_value("logging.level", 20)) # Default to INFO (20)
        except ValueError:
            print("Invalid log level in configuration, defaulting to INFO (20)")
            return 20

    def get_console_log_enabled(self) -> bool:
        """Check if console logging is enabled"""
        return self.get_value("logging.console.enabled", True)

    def get_file_log_enabled(self) -> bool:
        """Check if file logging is enabled"""
        return self.get_value("logging.file.enabled", True)

    def get_log_file_path(self) -> str:
        """Get log file path"""
        return self.get_value("logging.file.path", "logs/application.log")

    def get_log_max_size_mb(self) -> float:
        """Get maximum log file size in megabytes before rotation"""
        return self.get_value("logging.file.max_size_mb", 10.0)

    def get_log_backup_count(self) -> int:
        """Get number of backup log files to keep"""
        return self.get_value("logging.file.backup_count", 5)

    def get_log_max_time_hours(self) -> Optional[float]:
        """Get maximum log file time in hours before rotation (None = no time limit)"""
        return self.get_value("logging.file.max_time_hours", None)

    # Whitelist Settings
    @property
    def WHITE_LIST_PROCESSES(self) -> list[str]:
        """Get whitelisted processes"""
        return self.get_value("whitelist.processes", [])

    @property
    def WHITE_LIST_DIRS(self) -> list[str]:
        """Get whitelisted directories"""
        return self.get_value("whitelist.directories", [])

    def add_process_to_whitelist(self, process_name: str, process_path: str, save: bool = True) -> bool:
        """
        Add a process to whitelist with its executable hash.

        Args:
            process_name: Name of the process (e.g., "notepad.exe")
            process_path: Full path to the executable
            save: Whether to save configuration immediately

        Returns:
            True if successful, False otherwise
        """
        from backend.utils.utility import calculate_file_hashes, verify_file_signature
        from backend.utils.logging import LogManager

        try:
            # Calculate hash of the executable (using SHA256)
            hashes = calculate_file_hashes(process_path, algorithms=[HashAlgorithm.SHA256])
            if not hashes or not hashes.get(HashAlgorithm.SHA256):
                LogManager.get().error(
                    f"Failed to calculate hash for {process_path}",
                    source="ConfigurationManager"
                )
                return False

            # Get signature info
            sig_info = verify_file_signature(process_path)

            # Get the current whitelist
            with self._config_lock:
                if "whitelist" not in self._config:
                    self._config["whitelist"] = {}
                if "processes" not in self._config["whitelist"] or self._config["whitelist"]["processes"] is None:
                    self._config["whitelist"]["processes"] = []

                processes = self._config["whitelist"]["processes"]

                # Check if already exists
                for proc in processes:
                    if isinstance(proc, dict) and proc.get("name") == process_name:
                        LogManager.get().warning(
                            f"Process {process_name} already in whitelist. Updating entry.",
                            source="ConfigurationManager"
                        )
                        processes.remove(proc)
                        break

                # Add a new entry with hash
                process_entry = {
                    "name": process_name,
                    "path": process_path,
                    "sha256": hashes[HashAlgorithm.SHA256],
                    "is_signed": sig_info.get("is_signed", False),
                    "signer": sig_info.get("signer"),
                    "added_at": None
                }

                # Add timestamp
                from datetime import datetime
                process_entry["added_at"] = datetime.now().isoformat()

                processes.append(process_entry)

                LogManager.get().info(
                    f"Added {process_name} to whitelist (SHA256: {hashes[HashAlgorithm.SHA256][:16]}...)",
                    source="ConfigurationManager"
                )

                if save:
                    return self.save_configuration()
                return True

        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Failed to add process to whitelist: {e}",
                source="ConfigurationManager"
            )
            return False

    def remove_process_from_whitelist(self, process_name: str, save: bool = True) -> bool:
        """
        Remove a process from whitelist.

        Args:
            process_name: Name of the process to remove
            save: Whether to save configuration immediately

        Returns:
            True if successful, False otherwise
        """
        try:
            with self._config_lock:
                processes = self._config.get("whitelist", {}).get("processes", [])

                # Find and remove
                for proc in processes:
                    proc_name = proc if isinstance(proc, str) else proc.get("name")
                    if proc_name == process_name:
                        processes.remove(proc)

                        from backend.utils.logging import LogManager
                        LogManager.get().info(
                            f"Removed {process_name} from whitelist",
                            source="ConfigurationManager"
                        )

                        if save:
                            return self.save_configuration()
                        return True

                # Not found
                from backend.utils.logging import LogManager
                LogManager.get().warning(
                    f"Process {process_name} not found in whitelist",
                    source="ConfigurationManager"
                )
                return False

        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Failed to remove process from whitelist: {e}",
                source="ConfigurationManager"
            )
            return False

    def is_process_whitelisted(self, process_name: str, process_path: Optional[str] = None) -> bool:
        """
        Check if a process is whitelisted and optionally verify its hash.

        Args:
            process_name: Name of the process
            process_path: Optional path to verify hash

        Returns:
            True if whitelisted (and hash matches if path provided)
        """
        from backend.utils.utility import calculate_file_hash
        from backend.utils.logging import LogManager

        processes = self.get_value("whitelist.processes", [])

        for proc in processes:
            # Handle both old format (string) and new format (dict with hash)
            if isinstance(proc, str):
                if proc.lower() == process_name.lower():
                    return True
            elif isinstance(proc, dict):
                if proc.get("name", "").lower() == process_name.lower():
                    # If path provided, verify hash
                    if process_path and proc.get(HashAlgorithm.SHA256.value):
                        calculated_hash = calculate_file_hash(process_path, HashAlgorithm.SHA256)
                        if calculated_hash != proc.get(HashAlgorithm.SHA256.value):
                            LogManager.get().warning(
                                f"Hash mismatch for whitelisted process {process_name}!\n"
                                f"  Expected: {proc.get('sha256')[:32]}...\n"
                                f"  Calculated: {calculated_hash[:32] if calculated_hash else 'N/A'}...",
                                source="ConfigurationManager"
                            )
                            return False
                    return True

        return False

    def get_whitelisted_processes_details(self) -> list:
        """
        Get detailed information about all whitelisted processes.

        Returns:
            List of process details (dict format)
        """
        processes = self.get_value("whitelist.processes", [])

        result = []
        for proc in processes:
            if isinstance(proc, str):
                # Old format - just name
                result.append({"name": proc, "has_hash": False})
            elif isinstance(proc, dict):
                # New format - with hash
                result.append({
                    "name": proc.get("name"),
                    "path": proc.get("path"),
                    "sha256": proc.get(HashAlgorithm.SHA256.value),
                    "is_signed": proc.get("is_signed", False),
                    "signer": proc.get("signer"),
                    "added_at": proc.get("added_at"),
                    "has_hash": bool(proc.get(HashAlgorithm.SHA256.value))
                })

        return result

    # Detection Settings
    def get_entropy_threshold(self) -> float:
        """Get entropy threshold for file detection"""
        return self.get_value("detection.entropy_threshold", 7.0)

    def is_auto_response_enabled(self) -> bool:
        """Check if automatic response is enabled"""
        return self.get_value("response.auto_response_enabled", False)
