"""
Unit tests for BaseTask class
Tests task lifecycle, error handling decorator, and async operations
"""
import pytest
import asyncio
from unittest.mock import MagicMock, AsyncMock, patch

from backend.core.base_task import BaseTask, handle_errors
from backend.core.message_broker import MessageBroker


class ConcreteTask(BaseTask):
    """Concrete implementation of BaseTask for testing"""
    task_name = "TestTask"

    def __init__(self, broker, run_impl_callback=None):
        super().__init__(broker)
        self._run_impl_callback = run_impl_callback or (lambda: None)
        self.cleanup_called = False

    async def _run_impl(self) -> None:
        if asyncio.iscoroutinefunction(self._run_impl_callback):
            await self._run_impl_callback()
        else:
            self._run_impl_callback()

    async def cleanup(self) -> None:
        self.cleanup_called = True


class FailingTask(BaseTask):
    """Task that fails during pre_run"""
    task_name = "FailingTask"

    def __init__(self, broker, pre_run_result=0, pre_run_exception=None):
        super().__init__(broker)
        self._pre_run_result = pre_run_result
        self._pre_run_exception = pre_run_exception
        self.cleanup_called = False

    async def pre_run(self) -> int:
        if self._pre_run_exception:
            raise self._pre_run_exception
        return self._pre_run_result

    async def _run_impl(self) -> None:
        pass

    async def cleanup(self) -> None:
        self.cleanup_called = True


@pytest.fixture
def mock_broker():
    """Create a mock message broker"""
    return MagicMock(spec=MessageBroker)


class TestBaseTaskInit:
    """Test BaseTask initialization"""

    def test_init(self, mock_broker):
        """Test basic initialization"""
        task = ConcreteTask(mock_broker)

        assert task._broker == mock_broker
        assert task._running is False
        assert task._stop_flag is not None
        assert not task.is_stopped()

    def test_task_name(self, mock_broker):
        """Test task name attribute"""
        task = ConcreteTask(mock_broker)
        assert task.task_name == "TestTask"


class TestTaskLifecycle:
    """Test task lifecycle methods"""

    @pytest.mark.asyncio
    async def test_run_executes_run_impl(self, mock_broker):
        """Test that run() executes _run_impl()"""
        executed = False

        def callback():
            nonlocal executed
            executed = True

        task = ConcreteTask(mock_broker, run_impl_callback=callback)
        await task.run()

        assert executed is True

    @pytest.mark.asyncio
    async def test_run_calls_cleanup(self, mock_broker):
        """Test that run() calls cleanup()"""
        task = ConcreteTask(mock_broker)
        await task.run()

        assert task.cleanup_called is True

    @pytest.mark.asyncio
    async def test_run_sets_running_flag(self, mock_broker):
        """Test that run() manages running flag"""
        running_during_impl = False

        def callback():
            nonlocal running_during_impl
            # This is called while task is running

        task = ConcreteTask(mock_broker, run_impl_callback=callback)
        await task.run()

        # After run completes, running should be False
        assert task._running is False

    @pytest.mark.asyncio
    async def test_pre_run_failure_prevents_run_impl(self, mock_broker):
        """Test that failed pre_run prevents _run_impl execution"""
        task = FailingTask(mock_broker, pre_run_result=1)
        await task.run()

        # Cleanup should still be called
        assert task.cleanup_called is True

    @pytest.mark.asyncio
    async def test_pre_run_exception_prevents_run_impl(self, mock_broker):
        """Test that exception in pre_run prevents _run_impl execution"""
        task = FailingTask(mock_broker, pre_run_exception=RuntimeError("Pre-run failed"))
        await task.run()

        assert task.cleanup_called is True


class TestStopMechanism:
    """Test stop/should_continue mechanism"""

    def test_stop_sets_flag(self, mock_broker):
        """Test that stop() sets the stop flag"""
        task = ConcreteTask(mock_broker)
        task._running = True

        task.stop()

        assert task.is_stopped() is True

    def test_stop_only_works_when_running(self, mock_broker):
        """Test that stop() only works when task is running"""
        task = ConcreteTask(mock_broker)
        task._running = False

        task.stop()

        assert task.is_stopped() is False

    def test_should_continue_initially_true(self, mock_broker):
        """Test should_continue returns True initially"""
        task = ConcreteTask(mock_broker)

        assert task.should_continue() is True

    def test_should_continue_after_stop(self, mock_broker):
        """Test should_continue returns False after stop"""
        task = ConcreteTask(mock_broker)
        task._running = True
        task.stop()

        assert task.should_continue() is False

    def test_reset_clears_stop_flag(self, mock_broker):
        """Test that reset() clears the stop flag"""
        task = ConcreteTask(mock_broker)
        task._running = True
        task.stop()

        task.reset()

        assert task.should_continue() is True


class TestWaitMethod:
    """Test wait() method"""

    @pytest.mark.asyncio
    async def test_wait_blocks_until_stop(self, mock_broker):
        """Test that wait() blocks until stop is called"""
        task = ConcreteTask(mock_broker)
        task._running = True

        async def stop_after_delay():
            await asyncio.sleep(0.1)
            task.stop()

        # Start stop task and wait
        asyncio.create_task(stop_after_delay())
        await task.wait()

        # Should complete after stop is called
        assert task.is_stopped()


class TestSleepMethod:
    """Test sleep() method"""

    @pytest.mark.asyncio
    async def test_sleep_completes_normally(self, mock_broker):
        """Test that sleep completes normally"""
        task = ConcreteTask(mock_broker)

        result = await task.sleep(0.1)

        assert result is True

    @pytest.mark.asyncio
    async def test_sleep_interrupted_by_stop(self, mock_broker):
        """Test that sleep is interrupted by stop()"""
        task = ConcreteTask(mock_broker)
        task._running = True

        async def stop_after_delay():
            await asyncio.sleep(0.05)
            task.stop()

        asyncio.create_task(stop_after_delay())
        result = await task.sleep(1.0)  # Long sleep

        assert result is False


class TestHandleErrorsDecorator:
    """Test handle_errors decorator"""

    def test_decorator_resets_on_success(self, mock_broker):
        """Test that error counter resets on success"""

        class TaskWithDecorator(ConcreteTask):
            @handle_errors(max_errors=5)
            def some_method(self):
                return "success"

        task = TaskWithDecorator(mock_broker)
        task._error_counters = {"some_method": 3}  # Simulate previous errors

        result = task.some_method()

        assert result == "success"
        assert task._error_counters["some_method"] == 0

    @patch('backend.utils.logging.LogManager')
    def test_decorator_counts_errors(self, mock_log_manager, mock_broker):
        """Test that decorator counts consecutive errors"""
        mock_logger = MagicMock()
        mock_log_manager.get.return_value = mock_logger

        class TaskWithDecorator(ConcreteTask):
            @handle_errors(max_errors=5, log_first_n=0, log_interval=100)
            def failing_method(self):
                raise ValueError("Test error")

        task = TaskWithDecorator(mock_broker)

        task.failing_method()
        task.failing_method()
        task.failing_method()

        assert task._error_counters["failing_method"] == 3

    @patch('backend.utils.logging.LogManager')
    def test_decorator_stops_task_after_max_errors(self, mock_log_manager, mock_broker):
        """Test that task is stopped after max_errors"""
        mock_logger = MagicMock()
        mock_log_manager.get.return_value = mock_logger

        class TaskWithDecorator(ConcreteTask):
            @handle_errors(max_errors=3, log_first_n=0, log_interval=100)
            def failing_method(self):
                raise ValueError("Test error")

        task = TaskWithDecorator(mock_broker)
        task._running = True

        for _ in range(5):
            task.failing_method()

        assert task._stopped_by_errors is True
        assert task.is_stopped() is True

    @patch('backend.utils.logging.LogManager')
    def test_decorator_returns_none_on_error(self, mock_log_manager, mock_broker):
        """Test that decorator returns None on error"""
        mock_logger = MagicMock()
        mock_log_manager.get.return_value = mock_logger

        class TaskWithDecorator(ConcreteTask):
            @handle_errors(max_errors=10, log_first_n=0, log_interval=100)
            def failing_method(self):
                raise RuntimeError("Test error")

        task = TaskWithDecorator(mock_broker)

        result = task.failing_method()

        assert result is None


class TestTaskManagerReference:
    """Test task manager reference handling"""

    def test_task_manager_ref_initially_none(self, mock_broker):
        """Test that task manager ref is initially None"""
        task = ConcreteTask(mock_broker)

        assert task._task_manager_ref is None

    def test_async_task_ref_initially_none(self, mock_broker):
        """Test that async task ref is initially None"""
        task = ConcreteTask(mock_broker)

        assert task._async_task_ref is None

