from abc import abstractmethod

from backend.core.base_task import BaseTask

class BaseMonitor(BaseTask):
    task_name = "BaseMonitor"

    @abstractmethod
    async def _run_impl(self) -> None:
        """Override this method in subclasses to implement monitor logic"""
        pass

    @abstractmethod
    async def cleanup(self) -> None:
        """Override this method in subclasses to implement cleanup logic"""
        pass
