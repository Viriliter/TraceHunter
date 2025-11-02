import threading
import uuid
from typing import Dict, Type, Optional, TYPE_CHECKING
import asyncio

if TYPE_CHECKING:
    from backend.core.base_task import BaseTask
    from backend.core.message_broker import MessageBroker

class SessionManager:
    __instance = None
    __lock = threading.Lock()

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(SessionManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return  # Prevent re-initialization

        self.session_id = str(uuid.uuid4())
        self._core_tasks: Dict[str, 'BaseTask'] = {}  # Store core task instances
        self._core_task_classes: Dict[str, Type['BaseTask']] = {}  # Store core task classes for reinitialization
        self._broker: Optional['MessageBroker'] = None
        self._restart_enabled = True
        self._initialized = True

    @classmethod
    def get(cls) -> 'SessionManager':
        """
        Get the singleton instance of SessionManager.
        Returns:
            The singleton SessionManager instance
        """
        return cls()

    def get_session_id(self):
        return self.session_id

    def set_broker(self, broker: 'MessageBroker'):
        """Set the message broker for task reinitialization"""
        self._broker = broker

    def register_core_task(self, task_name: str, task_instance: 'BaseTask', task_class: Type['BaseTask']):
        """
        Register a core task that should be auto-restarted if it terminates.

        Args:
            task_name: Name of the task
            task_instance: The task instance
            task_class: The task class for reinitialization
        """
        self._core_tasks[task_name] = task_instance
        self._core_task_classes[task_name] = task_class

        from backend.utils.logging import LogManager
        LogManager.get().debug(f"Core task '{task_name}' registered for auto-restart", source="SessionManager")

    def get_task(self, task_name: str) -> Optional['BaseTask']:
        """
        Get a core task instance by name.

        Args:
            task_name: Name of the task

        Returns:
            The task instance or None if not found
        """
        return self._core_tasks.get(task_name)

    def unregister_core_task(self, task_name: str):
        """
        Unregister a core task (e.g., during shutdown).

        Args:
            task_name: Name of the task
        """
        self._core_tasks.pop(task_name, None)
        self._core_task_classes.pop(task_name, None)

    def enable_auto_restart(self):
        """Enable automatic restart of core tasks"""
        self._restart_enabled = True

    def disable_auto_restart(self):
        """Disable automatic restart of core tasks (e.g., during shutdown)"""
        self._restart_enabled = False

    async def restart_core_task(self, task_name: str) -> bool:
        """
        Restart a core task by name.

        Args:
            task_name: Name of the task to restart

        Returns:
            True if restart was successful, False otherwise
        """
        from backend.utils.logging import LogManager
        from backend.core.task_manager import TaskManager

        if not self._restart_enabled:
            LogManager.get().debug(f"Auto-restart disabled, not restarting '{task_name}'", source="SessionManager")
            return False

        task_class = self._core_task_classes.get(task_name)

        if not task_class:
            LogManager.get().error(f"Cannot restart '{task_name}': Task class not registered", source="SessionManager")
            return False

        if not self._broker:
            LogManager.get().error(f"Cannot restart '{task_name}': Broker not set", source="SessionManager")
            return False

        try:
            LogManager.get().warning(f"Restarting core task '{task_name}'...", source="SessionManager")

            # Create new instance
            new_instance = task_class(self._broker)

            # Update reference
            self._core_tasks[task_name] = new_instance

            # Restart through TaskManager
            await TaskManager.get().restart(task_name, new_instance)

            LogManager.get().info(f"Core task '{task_name}' restarted successfully", source="SessionManager")
            return True

        except Exception as e:
            LogManager.get().error(f"Failed to restart core task '{task_name}': {e}", source="SessionManager")
            return False

    def get_core_task_names(self):
        """Get list of registered core task names"""
        return list(self._core_tasks.keys())

    def is_core_task(self, task_name: str) -> bool:
        """Check if a task is registered as a core task"""
        return task_name in self._core_tasks
