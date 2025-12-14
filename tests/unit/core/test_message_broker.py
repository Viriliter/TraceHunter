"""
Unit tests for MessageBroker class
Tests publish/subscribe functionality and Redis connection handling
"""
import pytest
import asyncio
import json
from unittest.mock import MagicMock, AsyncMock, patch
from datetime import datetime

from backend.core.message_broker import MessageBroker
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Metadata, Payload


@pytest.fixture
def message_broker():
    """Create a MessageBroker instance for testing"""
    return MessageBroker(host="localhost", port=6379)


@pytest.fixture
def sample_event():
    """Create a sample event for testing"""
    metadata = Metadata(
        event_type=EventType.MONITOR,
        provider="TestProvider",
        event_id="test-event-123"
    )
    payload = Payload({"action": "test", "value": 42})
    return Event(metadata, payload)


class TestMessageBrokerInit:
    """Test MessageBroker initialization"""

    def test_init_with_defaults(self):
        """Test initialization with default parameters"""
        broker = MessageBroker()

        assert broker.host == "localhost"
        assert broker.port == 6379
        assert broker.redis is None
        assert broker._connection_pool is None
        assert broker._connection_available is None

    def test_init_with_custom_params(self):
        """Test initialization with custom parameters"""
        broker = MessageBroker(host="redis.example.com", port=6380)

        assert broker.host == "redis.example.com"
        assert broker.port == 6380


class TestSetEventLoop:
    """Test set_event_loop method"""

    def test_set_event_loop(self, message_broker):
        """Test setting event loop"""
        loop = asyncio.new_event_loop()
        message_broker.set_event_loop(loop)

        assert message_broker._event_loop == loop
        loop.close()


class TestPublish:
    """Test publish method"""

    @pytest.mark.asyncio
    async def test_publish_with_event_object(self, message_broker, sample_event):
        """Test publishing Event object"""
        mock_redis = AsyncMock()
        mock_redis.ping = AsyncMock()
        message_broker.redis = mock_redis
        message_broker._connection_available = True

        with patch.object(message_broker, '_check_connection', return_value=True):
            with patch.object(message_broker, '_get_redis', return_value=mock_redis):
                await message_broker.publish(Channel.MONITOR, sample_event)

        mock_redis.publish.assert_called_once()
        call_args = mock_redis.publish.call_args
        assert call_args[0][0] == str(Channel.MONITOR)

    @pytest.mark.asyncio
    async def test_publish_with_dict(self, message_broker):
        """Test publishing dictionary"""
        mock_redis = AsyncMock()
        message_broker.redis = mock_redis
        message_broker._connection_available = True

        data = {"key": "value"}

        with patch.object(message_broker, '_check_connection', return_value=True):
            with patch.object(message_broker, '_get_redis', return_value=mock_redis):
                await message_broker.publish(Channel.SYSTEM, data)

        mock_redis.publish.assert_called_once()
        call_args = mock_redis.publish.call_args
        published_data = call_args[0][1]
        assert json.loads(published_data) == data

    @pytest.mark.asyncio
    async def test_publish_with_string(self, message_broker):
        """Test publishing string"""
        mock_redis = AsyncMock()
        message_broker.redis = mock_redis
        message_broker._connection_available = True

        data = "test string message"

        with patch.object(message_broker, '_check_connection', return_value=True):
            with patch.object(message_broker, '_get_redis', return_value=mock_redis):
                await message_broker.publish(Channel.ALERT, data)

        mock_redis.publish.assert_called_once()
        call_args = mock_redis.publish.call_args
        assert call_args[0][1] == data

    @pytest.mark.asyncio
    async def test_publish_when_connection_unavailable(self, message_broker):
        """Test that publish is skipped when Redis is unavailable"""
        message_broker._connection_available = False
        message_broker._last_connection_attempt = 0

        with patch.object(message_broker, '_check_connection', return_value=False):
            await message_broker.publish(Channel.MONITOR, {"test": "data"})

        # Should not attempt to get redis or publish
        assert message_broker.redis is None


class TestPublishSync:
    """Test publish_sync method"""

    def test_publish_sync_with_valid_loop(self, message_broker, sample_event):
        """Test synchronous publish with valid event loop"""
        loop = asyncio.new_event_loop()
        message_broker.set_event_loop(loop)

        # Mock run_coroutine_threadsafe
        with patch('asyncio.run_coroutine_threadsafe') as mock_run:
            mock_future = MagicMock()
            mock_run.return_value = mock_future

            # Simulate running loop
            with patch.object(loop, 'is_running', return_value=True):
                with patch.object(loop, 'is_closed', return_value=False):
                    message_broker.publish_sync(Channel.MONITOR, sample_event)

            mock_run.assert_called_once()

        loop.close()

    def test_publish_sync_without_loop(self, message_broker, sample_event):
        """Test synchronous publish without event loop"""
        message_broker._event_loop = None

        # Should not raise, just skip
        message_broker.publish_sync(Channel.MONITOR, sample_event)

    def test_publish_sync_with_closed_loop(self, message_broker, sample_event):
        """Test synchronous publish with closed event loop"""
        loop = asyncio.new_event_loop()
        loop.close()
        message_broker._event_loop = loop

        # Should not raise, just skip
        message_broker.publish_sync(Channel.MONITOR, sample_event)

    def test_publish_sync_with_non_running_loop(self, message_broker, sample_event):
        """Test synchronous publish when loop is not running"""
        loop = asyncio.new_event_loop()
        message_broker._event_loop = loop

        # Loop is not running
        message_broker.publish_sync(Channel.MONITOR, sample_event)

        loop.close()


class TestCheckConnection:
    """Test _check_connection method"""

    @pytest.mark.asyncio
    async def test_check_connection_success(self, message_broker):
        """Test successful connection check"""
        mock_redis = AsyncMock()
        mock_redis.ping = AsyncMock()

        with patch.object(message_broker, '_get_redis', return_value=mock_redis):
            result = await message_broker._check_connection()

        assert result is True
        assert message_broker._connection_available is True

    @pytest.mark.asyncio
    async def test_check_connection_failure(self, message_broker):
        """Test failed connection check"""
        with patch.object(message_broker, '_get_redis', side_effect=Exception("Connection failed")):
            result = await message_broker._check_connection()

        assert result is False
        assert message_broker._connection_available is False

    @pytest.mark.asyncio
    async def test_check_connection_respects_retry_interval(self, message_broker):
        """Test that connection check respects retry interval"""
        import time

        message_broker._connection_available = False
        message_broker._last_connection_attempt = time.time()  # Recent attempt
        message_broker._connection_retry_interval = 30

        result = await message_broker._check_connection()

        assert result is False  # Should return False without checking


class TestSubscribe:
    """Test subscribe method"""

    @pytest.mark.asyncio
    async def test_subscribe_with_unavailable_redis(self, message_broker):
        """Test subscribe when Redis is unavailable"""
        stop_flag = False

        def stop_check():
            return stop_flag

        with patch.object(message_broker, '_check_connection', return_value=False):
            # This would retry and eventually exit
            # We simulate the behavior by setting max_retries
            count = 0
            async for event in message_broker.subscribe(Channel.MONITOR, stop_check=stop_check):
                count += 1
                if count > 0:
                    break
            # Should exit without yielding events


class TestGetRedis:
    """Test _get_redis method"""

    @pytest.mark.asyncio
    async def test_get_redis_creates_connection(self, message_broker):
        """Test that _get_redis creates a connection if none exists"""
        with patch('redis.asyncio.ConnectionPool') as mock_pool:
            with patch('redis.asyncio.Redis') as mock_redis:
                mock_pool_instance = MagicMock()
                mock_pool.return_value = mock_pool_instance
                mock_redis_instance = MagicMock()
                mock_redis.return_value = mock_redis_instance

                result = await message_broker._get_redis()

                mock_pool.assert_called_once()
                mock_redis.assert_called_once_with(connection_pool=mock_pool_instance)
                assert result == mock_redis_instance

    @pytest.mark.asyncio
    async def test_get_redis_reuses_existing_connection(self, message_broker):
        """Test that _get_redis reuses existing connection"""
        mock_redis = MagicMock()
        message_broker.redis = mock_redis

        result = await message_broker._get_redis()

        assert result == mock_redis

