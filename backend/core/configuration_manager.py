import threading
import os
from typing import Any, Optional, Dict
from pathlib import Path

import yaml

class ConfigurationManager:
    """
    Thread-safe Singleton Configuration Manager.
    Loads configuration from YAML file and provides runtime access/updates.
    """
    __instance: Optional['ConfigurationManager'] = None
    __lock = threading.Lock()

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
        self._load_configuration()

    @classmethod
    def get(cls) -> 'ConfigurationManager':
        """
        Get the singleton instance of ConfigurationManager.
        Returns:
            The singleton ConfigurationManager instance
        """
        return cls()

    def _load_configuration(self):
        """Load configuration from YAML file"""
        # Try to find config.yaml in project root
        possible_paths = [
            Path("config.yaml"),
            Path(__file__).parent.parent.parent / "config.yaml",
            Path.cwd() / "config.yaml"
        ]

        config_path = None
        for path in possible_paths:
            if path.exists():
                config_path = path
                break

        if config_path is None:
            from backend.utils.logging import LogManager
            LogManager.get().warning(
                "Configuration file not found. Using default settings.",
                source="ConfigurationManager"
            )
            self._load_defaults()
            return

        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                self._config = yaml.safe_load(f) or {}
            self._config_file_path = config_path

            from backend.utils.logging import LogManager
            LogManager.get().info(
                f"Configuration loaded from: {config_path}",
                source="ConfigurationManager"
            )
        except Exception as e:
            from backend.utils.logging import LogManager
            LogManager.get().error(
                f"Failed to load configuration: {e}. Using defaults.",
                source="ConfigurationManager"
            )
            self._load_defaults()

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
                "processes": ["pycharm64.exe"],
                "directories": [
                    "C:\\Users\\MSI\\AppData\\",
                    "C:\\Program Files\\WindowsApps\\",
                    "C:\\ProgramData\\",
                    "C:\\Device\\"
                ]
            }
        }

    def save_configuration(self) -> bool:
        """Save current configuration to file"""
        if self._config_file_path is None:
            from backend.utils.logging import LogManager
            LogManager.get().warning(
                "Cannot save configuration: file path not set.",
                source="ConfigurationManager"
            )
            return False

        try:
            with self._config_lock:
                with open(self._config_file_path, 'w', encoding='utf-8') as f:
                    yaml.safe_dump(self._config, f, default_flow_style=False, sort_keys=False)

                from backend.utils.logging import LogManager
                LogManager.get().info(
                    f"Configuration saved to: {self._config_file_path}",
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
        Get configuration value using dot notation.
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

    # Detection Settings
    def get_entropy_threshold(self) -> float:
        """Get entropy threshold for file detection"""
        return self.get_value("detection.entropy_threshold", 7.0)

    def is_auto_response_enabled(self) -> bool:
        """Check if automatic response is enabled"""
        return self.get_value("response.auto_response_enabled", False)
