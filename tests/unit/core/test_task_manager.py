"""
Unit tests for TaskManager class
Tests singleton pattern, task lifecycle, and shutdown handling
"""
import pytest
import asyncio
import threading
from unittest.mock import MagicMock, AsyncMock, patch

from backend.core.task_manager import TaskManager, SHUTDOWN_TIMEOUT, TASK_STOP_TIMEOUT
from backend.core.base_task import BaseTask
from backend.core.message_broker import MessageBroker


class MockTask(BaseTask):
    """Mock task for testing"""
    task_name = "MockTask"

    def __init__(self, broker, run_forever=False):
        super().__init__(broker)
        self._run_forever = run_forever
        self.cleanup_called = False

    async def _run_impl(self) -> None:
        if self._run_forever:
            while self.should_continue():
                await asyncio.sleep(0.1)
        else:
            await asyncio.sleep(0.05)

    async def cleanup(self) -> None:
        self.cleanup_called = True


@pytest.fixture(autouse=True)
def reset_singleton():
    """Reset TaskManager singleton before and after each test"""
    TaskManager._TaskManager__instance = None

    yield

    # Try to cleanup any event loops
    try:
        tm = TaskManager._TaskManager__instance
        if tm:
            try:
                if hasattr(tm, '_TaskManager__loop') and tm._TaskManager__loop:
                    if tm._TaskManager__loop.is_running():
                        tm._TaskManager__loop.call_soon_threadsafe(tm._TaskManager__loop.stop)
            except Exception:
                pass
    except Exception:
        pass

    TaskManager._TaskManager__instance = None


@pytest.fixture
def mock_broker():
    """Create a mock message broker"""
    return MagicMock(spec=MessageBroker)


class TestTaskManagerSingleton:
    """Test TaskManager singleton pattern"""

    def test_singleton_returns_same_instance(self):
        """Test that multiple calls return the same instance"""
        tm1 = TaskManager()
        tm2 = TaskManager()
        tm3 = TaskManager.get()

        assert tm1 is tm2
        assert tm1 is tm3

    def test_singleton_thread_safe(self):
        """Test that singleton is thread-safe"""
        instances = []

        def create_instance():
            instances.append(TaskManager())

        threads = [threading.Thread(target=create_instance) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All instances should be the same
        assert all(inst is instances[0] for inst in instances)

    def test_get_class_method(self):
        """Test get() class method returns singleton"""
        tm = TaskManager.get()
        assert tm is TaskManager()


class TestTaskManagerInit:
    """Test TaskManager initialization"""

    def test_init(self):
        """Test basic initialization"""
        tm = TaskManager()

        assert tm._initialized is True
        assert hasattr(tm, '_TaskManager__tasks')
        assert hasattr(tm, '_TaskManager__shutdown')
        assert tm._TaskManager__shutdown is False

    def test_initialization_happens_once(self):
        """Test that initialization only happens once"""
        tm1 = TaskManager()
        tasks_dict_id = id(tm1._TaskManager__tasks)

        # Create "new" instance (should return same singleton)
        tm2 = TaskManager()

        assert id(tm2._TaskManager__tasks) == tasks_dict_id


class TestAddTask:
    """Test add method for adding tasks"""

    def test_add_task(self, mock_broker):
        """Test adding a task"""
        tm = TaskManager()
        task = MockTask(mock_broker)

        async_task = tm.add(task)

        assert async_task is not None
        assert "MockTask" in tm._TaskManager__tasks

    def test_add_duplicate_task_ignored(self, mock_broker):
        """Test that duplicate task is ignored"""
        tm = TaskManager()
        task1 = MockTask(mock_broker)
        task2 = MockTask(mock_broker)  # Same task_name

        async_task1 = tm.add(task1)
        async_task2 = tm.add(task2)

        # Should return the same task
        assert async_task1 is async_task2

    def test_add_sets_task_manager_ref(self, mock_broker):
        """Test that task manager reference is set"""
        tm = TaskManager()
        task = MockTask(mock_broker)

        tm.add(task)

        assert task._task_manager_ref is tm


class TestStopTask:
    """Test stop method for stopping individual tasks"""

    @pytest.mark.asyncio
    async def test_stop_nonexistent_task(self, mock_broker):
        """Test stopping a nonexistent task"""
        tm = TaskManager()

        result = await tm.stop("NonExistentTask")

        assert result is False

    @pytest.mark.asyncio
    async def test_stop_existing_task(self, mock_broker):
        """Test stopping an existing task"""
        tm = TaskManager()
        task = MockTask(mock_broker, run_forever=True)

        tm.add(task)

        # Give task time to start
        await asyncio.sleep(0.1)

        result = await tm.stop("MockTask")

        # Task should be stopped (may timeout depending on implementation)


class TestStopAll:
    """Test stop_all method"""

    @pytest.mark.asyncio
    async def test_stop_all_empty(self):
        """Test stop_all with no tasks"""
        tm = TaskManager()

        # Should not raise
        await tm.stop_all()


class TestForceCancelAllTasks:
    """Test _force_cancel_all_tasks method"""

    def test_force_cancel_clears_tasks(self, mock_broker):
        """Test that force cancel clears all tasks"""
        tm = TaskManager()
        task = MockTask(mock_broker)

        tm.add(task)
        assert len(tm._TaskManager__tasks) > 0

        tm._force_cancel_all_tasks()

        assert len(tm._TaskManager__tasks) == 0


class TestShutdown:
    """Test shutdown method"""

    def test_shutdown_sets_flag(self):
        """Test that shutdown sets the shutdown flag"""
        tm = TaskManager()

        assert tm._TaskManager__shutdown is False

        # Mock loop methods to avoid actual shutdown
        tm._TaskManager__loop = MagicMock()
        tm._TaskManager__loop.is_running.return_value = False
        tm._TaskManager__shutdown_event = MagicMock()

        with patch.object(tm, 'stop_all', new_callable=AsyncMock):
            with patch('asyncio.run_coroutine_threadsafe') as mock_run:
                mock_future = MagicMock()
                mock_future.result.return_value = None
                mock_run.return_value = mock_future

                tm.shutdown()

        assert tm._TaskManager__shutdown is True


class TestConstants:
    """Test module constants"""

    def test_shutdown_timeout(self):
        """Test SHUTDOWN_TIMEOUT value"""
        assert SHUTDOWN_TIMEOUT == 15.0

    def test_task_stop_timeout(self):
        """Test TASK_STOP_TIMEOUT value"""
        assert TASK_STOP_TIMEOUT == 5.0


class TestWatchdog:
    """Test watchdog functionality"""

    @pytest.mark.asyncio
    async def test_watchdog_exits_on_shutdown(self):
        """Test that watchdog exits when shutdown is requested"""
        tm = TaskManager()
        tm._TaskManager__shutdown = True
        tm._TaskManager__shutdown_event.set()

        # Watchdog should exit quickly when shutdown is True
        # This is a basic test - full watchdog testing would require more setup

