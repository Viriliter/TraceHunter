import asyncio
import sys
import threading
from asyncio import Task
from typing import Callable, Awaitable, Optional

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.exceptions import LOG_EXCEPTION


class TaskManager:
    _instance: Optional['TaskManager'] = None
    _lock = threading.RLock()

    def __init__(self):
        self.__loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.__loop)
        self.__tasks: dict[str, asyncio.Task] = {}
        self.__shutdown = False
        self._hlock = threading.RLock()

    @classmethod
    def get(cls) -> 'TaskManager':
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = TaskManager()
        return cls._instance

    def add(self, task: BaseTask) -> asyncio.Task:
        """Create and store a task from a coroutine, optionally tagged with a name."""
        async_task = self.__loop.create_task(task.run())
        task_name = task.task_name

        if self.__tasks.get(task_name) is not None:
            LogManager.get().warning(f"Task '{task_name}' already exists and will be ignored.", source="TaskManager")
            return self.__tasks[task_name]

        self.__tasks[task_name] = async_task
        LogManager.get().trace(f"Task '{task_name}' added.", source="TaskManager")
        return async_task

    def run_forever(self) -> None:
        LogManager.get().info("Background services started.", source="TaskManager")

        # Start watchdog before running the loop
        try:
            self.__loop.create_task(self.watchdog())
        except Exception as e:
            LogManager.get().error(f"Failed to start watchdog: {e}", source="TaskManager")

        try:
            self.__loop.run_forever()
        except Exception as e:
            LogManager.exception(str(e), source="TaskManager")
            self.shutdown()

    def shutdown(self) -> None:
        LogManager.get().info("Shutting down background services...", source="TaskManager")
        self.cancel_all()
        self.__loop.call_soon_threadsafe(self.__loop.stop)

    def submit_to_executor(self, executor, fn: Callable) -> None:
        executor.submit(fn, self.__tasks)

    def cancel(self, name: str):
        task = self.__tasks.get(name)
        if task:
            task.cancel()

    def cancel_all(self):
        for task in self.__tasks.values():
            try:
                task.cancel()
            except Exception:
                pass

    async def watchdog(self):
        while True:
            await asyncio.sleep(5)
            exited_tasks = []

            for name, task in self.__tasks.items():
                if task.done():
                    LogManager.get().warning(f"Task {name} exited unexpectedly", source="TaskManager")
                    exited_tasks.append(name)

            for name in exited_tasks:
                self.__tasks.pop(name)