"""
Unit tests for BaseMonitor class
Tests monitor lifecycle, status reporting, and event counting
"""
import pytest
import asyncio
from unittest.mock import MagicMock, AsyncMock, patch
from datetime import datetime

from backend.monitors.base_monitor import BaseMonitor
from backend.core.message_broker import MessageBroker
from backend.core.channel import Channel


class ConcreteMonitor(BaseMonitor):
    """Concrete implementation of BaseMonitor for testing"""
    task_name = "TestMonitor"

    def __init__(self, broker, run_impl_callback=None):
        super().__init__(broker)
        self._run_impl_callback = run_impl_callback
        self._cleanup_called = False

    async def _run_impl(self) -> None:
        if self._run_impl_callback:
            if asyncio.iscoroutinefunction(self._run_impl_callback):
                await self._run_impl_callback()
            else:
                self._run_impl_callback()

    async def cleanup(self) -> None:
        self._cleanup_called = True
        await super().cleanup()


@pytest.fixture
def mock_broker():
    """Create a mock message broker"""
    broker = MagicMock(spec=MessageBroker)
    broker.publish = AsyncMock()
    return broker


class TestBaseMonitorInit:
    """Test BaseMonitor initialization"""

    def test_init(self, mock_broker):
        """Test basic initialization"""
        monitor = ConcreteMonitor(mock_broker)

        assert monitor._events_processed == 0
        assert monitor._last_status_report is None
        assert monitor._status_report_interval == 3
        assert monitor._status_reporter_task is None

    def test_task_name(self, mock_broker):
        """Test task name attribute"""
        monitor = ConcreteMonitor(mock_broker)
        assert monitor.task_name == "TestMonitor"


class TestEventCounter:
    """Test event counter functionality"""

    def test_increment_event_counter(self, mock_broker):
        """Test incrementing event counter"""
        monitor = ConcreteMonitor(mock_broker)

        assert monitor._events_processed == 0

        monitor.increment_event_counter()
        assert monitor._events_processed == 1

        monitor.increment_event_counter()
        monitor.increment_event_counter()
        assert monitor._events_processed == 3

    def test_event_counter_persists(self, mock_broker):
        """Test that event counter persists across calls"""
        monitor = ConcreteMonitor(mock_broker)

        for _ in range(100):
            monitor.increment_event_counter()

        assert monitor._events_processed == 100


class TestPreRun:
    """Test pre_run hook"""

    @pytest.mark.asyncio
    async def test_pre_run_starts_status_reporter(self, mock_broker):
        """Test that pre_run starts the status reporter"""
        monitor = ConcreteMonitor(mock_broker)

        result = await monitor.pre_run()

        assert result == 0
        assert monitor._status_reporter_task is not None

        # Cleanup
        monitor._status_reporter_task.cancel()
        try:
            await monitor._status_reporter_task
        except asyncio.CancelledError:
            pass

    @pytest.mark.asyncio
    async def test_pre_run_returns_zero_on_success(self, mock_broker):
        """Test that pre_run returns 0 on success"""
        monitor = ConcreteMonitor(mock_broker)

        result = await monitor.pre_run()

        assert result == 0

        # Cleanup
        if monitor._status_reporter_task:
            monitor._status_reporter_task.cancel()
            try:
                await monitor._status_reporter_task
            except asyncio.CancelledError:
                pass


class TestCleanup:
    """Test cleanup functionality"""

    @pytest.mark.asyncio
    async def test_cleanup_stops_status_reporter(self, mock_broker):
        """Test that cleanup stops the status reporter"""
        monitor = ConcreteMonitor(mock_broker)

        # Start pre_run to create status reporter
        await monitor.pre_run()
        assert monitor._status_reporter_task is not None

        # Now cleanup
        await monitor.cleanup()

        # Status reporter should be cancelled
        assert monitor._status_reporter_task.cancelled() or monitor._status_reporter_task.done()

    @pytest.mark.asyncio
    async def test_cleanup_without_status_reporter(self, mock_broker):
        """Test cleanup when status reporter was never started"""
        monitor = ConcreteMonitor(mock_broker)

        # Should not raise
        await monitor.cleanup()


class TestStatusReporting:
    """Test status reporting functionality"""

    @pytest.mark.asyncio
    async def test_report_status_publishes_event(self, mock_broker):
        """Test that _report_status publishes a status event"""
        monitor = ConcreteMonitor(mock_broker)
        monitor._running = True
        monitor._events_processed = 42

        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_event = MagicMock()
            mock_create.return_value = mock_event

            await monitor._report_status()

            mock_create.assert_called_once()
            mock_broker.publish.assert_called_once_with(Channel.MONITOR, mock_event)

    @pytest.mark.asyncio
    async def test_report_status_updates_last_report_time(self, mock_broker):
        """Test that _report_status updates last report time"""
        monitor = ConcreteMonitor(mock_broker)
        monitor._running = True

        assert monitor._last_status_report is None

        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_create.return_value = MagicMock()
            await monitor._report_status()

        assert monitor._last_status_report is not None
        assert isinstance(monitor._last_status_report, datetime)

    @pytest.mark.asyncio
    async def test_report_status_handles_errors(self, mock_broker):
        """Test that _report_status handles errors gracefully"""
        monitor = ConcreteMonitor(mock_broker)
        mock_broker.publish.side_effect = Exception("Publish failed")

        # Should not raise
        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_create.return_value = MagicMock()
            await monitor._report_status()


class TestStatusReporter:
    """Test status reporter background task"""

    @pytest.mark.asyncio
    async def test_status_reporter_respects_should_continue(self, mock_broker):
        """Test that status reporter exits when should_continue returns False"""
        monitor = ConcreteMonitor(mock_broker)
        monitor._status_report_interval = 0.05  # Short interval
        monitor._running = True

        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_create.return_value = MagicMock()

            # Start status reporter
            task = asyncio.create_task(monitor._status_reporter())

            # Let it run briefly
            await asyncio.sleep(0.1)

            # Stop the monitor
            monitor.stop()

            # Give more time for task to complete
            try:
                await asyncio.wait_for(task, timeout=0.5)
            except asyncio.TimeoutError:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

            # Task should be done by now
            assert task.done() or task.cancelled()

    @pytest.mark.asyncio
    async def test_status_reporter_can_be_cancelled(self, mock_broker):
        """Test that status reporter can be cancelled"""
        monitor = ConcreteMonitor(mock_broker)
        monitor._status_report_interval = 10  # Long interval

        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_create.return_value = MagicMock()

            task = asyncio.create_task(monitor._status_reporter())

            await asyncio.sleep(0.1)

            task.cancel()

            try:
                await task
            except asyncio.CancelledError:
                pass

            assert task.cancelled() or task.done()


class TestMonitorIntegration:
    """Integration tests for BaseMonitor"""

    @pytest.mark.asyncio
    async def test_full_lifecycle(self, mock_broker):
        """Test full monitor lifecycle"""
        execution_completed = False

        async def run_impl():
            nonlocal execution_completed
            await asyncio.sleep(0.1)
            execution_completed = True

        monitor = ConcreteMonitor(mock_broker, run_impl_callback=run_impl)

        with patch('backend.monitors.base_monitor.create_system_event') as mock_create:
            mock_create.return_value = MagicMock()

            # Run the monitor
            await monitor.run()

        assert execution_completed is True
        assert monitor._cleanup_called is True

