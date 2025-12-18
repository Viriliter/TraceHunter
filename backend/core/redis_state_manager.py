"""
Redis-based State Manager with Change Stream Support

A generic, extensible state management system using Redis as the backend.
Supports real-time change notifications through Redis Pub/Sub.
"""
import json
import threading
from threading import Lock
from typing import Any, Callable, Dict, List, Optional, Set, Awaitable
from datetime import datetime
import redis
from redis import Redis
from redis.exceptions import RedisError

from backend import SessionManager
from backend.core.configuration_manager import ConfigurationManager
from backend.core.exceptions import THROW_EXCEPTION, RedisClientNotInitializedError
from backend.utils.logging import LogManager


class RedisStateManager:
    """
    Generic Redis-based state manager with change stream capabilities.

    Features:
    - Thread-safe operations
    - Real-time change notifications via Redis Pub/Sub
    - Automatic JSON serialization/deserialization
    - List, Set, Hash, and String data structure support
    - TTL support for automatic expiration
    - Subscriber pattern for change notifications
    """

    __instance: Optional['RedisStateManager'] = None
    __lock = threading.Lock()

    def __new__(cls):
        if cls.__instance is None:
            with cls.__lock:
                if cls.__instance is None:
                    cls.__instance = super(RedisStateManager, cls).__new__(cls)
                    cls.__instance._initialized = False
        return cls.__instance

    def __init__(self):
        """
        Initialize Redis State Manager.

        Args:
            host: Redis server host
            port: Redis server port
            db: Redis database number
            password: Redis password (if required)
            prefix: Key prefix for namespacing
            decode_responses: Decode responses to strings
        """
        if getattr(self, "_initialized", False):
            return  # prevent re-initialization

        self._initialized = True
        self._subscribers: Dict[str, List[Callable]] = {}
        self._pubsub = None
        self._pubsub_thread = None

        self.__prefix = f"{SessionManager.get().get_session_id()}:"  # Use session ID as a prefix for namespacing
        self.__host = ConfigurationManager.get().get_redis_host()
        self.__port = ConfigurationManager.get().get_redis_port()
        try:
            self._client: Redis = redis.Redis(
                host=self.__host,
                port=self.__port,
                db=ConfigurationManager.get().get_redis_db(),
                password=ConfigurationManager.get().get_redis_password(),
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5
            )
            # Test connection
            self._client.ping()
            LogManager.get().info(f"Connected to Redis at {self.__host}:{self.__port}")
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to connect to Redis: {e}")

    @classmethod
    def get(cls) -> 'RedisStateManager':
        """
        Get the singleton instance of RedisStateManager.
        Returns:
            The singleton RedisStateManager instance
        """
        return cls()

    def _make_key(self, key: str) -> str:
        """Create a namespaced key with a prefix."""
        return f"{self.__prefix}{key}"

    def _serialize(self, value: Any) -> str:
        """Serialize value to JSON string."""
        if isinstance(value, (str, int, float, bool)):
            return json.dumps(value)
        return json.dumps(value, default=str)

    def _deserialize(self, value: str) -> Any:
        """Deserialize a JSON string to a Python object."""
        if value is None:
            return None
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value

    def _notify_change(self, channel: str, operation: str, key: str, value: Any = None):
        """
        Notify subscribers about state changes via Redis Pub/Sub.

        Args:
            channel: Channel name for the change
            operation: Operation type (set, delete, append, etc.)
            key: Key that was modified
            value: New value (optional)
        """
        message = {
            "operation": operation,
            "key": key,
            "value": value,
            "timestamp": datetime.now().isoformat()
        }

        if self._client:
            try:
                self._client.publish(
                    self._make_key(f"changes:{channel}"),
                    json.dumps(message, default=str)
                )
            except RedisError or RedisClientNotInitializedError as e:
                LogManager.get().error(f"Failed to publish change notification: {e}")
        else:
            THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

        # Call local subscribers
        with self.__lock:
            for callback in self._subscribers.get(channel, []):
                try:
                    callback(message)
                except Exception as e:
                    LogManager.get().error(f"Subscriber callback error: {e}")

    # ==================== Basic Key-Value Operations ====================

    def set_value(self, key: str, value: Any, ttl: Optional[int] = None, channel: Optional[str] = None) -> bool:
        """
        Set a key-value pair.

        Args:
            key: Key name
            value: Value to store
            ttl: Time-to-live in seconds (optional)
            channel: Change notification channel (optional)

        Returns:
            True if successful, False otherwise
        """
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                if ttl:
                    self._client.setex(full_key, ttl, serialized)
                else:
                    self._client.set(full_key, serialized)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "set", key, value)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to set key {key}: {e}")
            return False

    def get_value(self, key: str, default: Any = None) -> Any:
        """
        Get value for a key.

        Args:
            key: Key name
            default: Default value if key doesn't exist

        Returns:
            Value or default
        """
        full_key = self._make_key(key)
        value = None

        try:
            if self._client:
                value = self._client.get(full_key)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return self._deserialize(value) if value is not None else default
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get key {key}: {e}")
            return default

    def delete(self, key: str, channel: Optional[str] = None) -> bool:
        """
        Delete a key.

        Args:
            key: Key name
            channel: Change notification channel (optional)

        Returns:
            True if successful, False otherwise
        """
        full_key = self._make_key(key)

        try:
            if self._client:
                self._client.delete(full_key)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "delete", key)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to delete key {key}: {e}")
            return False

    def exists(self, key: str) -> Optional[bool]:
        """Check if a key exists."""
        full_key = self._make_key(key)

        try:
            if self._client:
                return bool(self._client.exists(full_key))
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to check existence of key {key}: {e}")
            return False

    # ==================== List Operations ====================

    def push_to_list(self, key: str, value: Any, max_size: Optional[int] = None, channel: Optional[str] = None) -> bool:
        """
        Push value to the end of a list.

        Args:
            key: List key name
            value: Value to push
            max_size: Maximum list size (trim oldest if exceeded)
            channel: Change notification channel (optional)

        Returns:
            True if successful, False otherwise
        """
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                self._client.rpush(full_key, serialized)
                if max_size:
                    self._client.ltrim(full_key, -max_size, -1)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "push", key, value)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to push to list {key}: {e}")
            return False

    def get_list(self, key: str, start: int = 0, end: int = -1) -> List[Any]:
        """
        Get list values.

        Args:
            key: List key name
            start: Start index (default: 0)
            end: End index (default: -1 for all)

        Returns:
            List of values
        """
        full_key = self._make_key(key)
        values = []

        try:
            if self._client:
                values = self._client.lrange(full_key, start, end)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return [self._deserialize(v) for v in values]
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get list {key}: {e}")
            return []

    def get_list_length(self, key: str) -> None | Awaitable[int] | int:
        """Get the length of a list."""
        full_key = self._make_key(key)

        try:
            if self._client:
                return self._client.llen(full_key)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get list length {key}: {e}")
            return 0

    # ==================== Set Operations ====================

    def add_to_set(self, key: str, value: Any, channel: Optional[str] = None) -> bool:
        """
        Add value to a set.

        Args:
            key: Set key name
            value: Value to add
            channel: Change notification channel (optional)

        Returns:
            True if successful, False otherwise
        """
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                self._client.sadd(full_key, serialized)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "add", key, value)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to add to set {key}: {e}")
            return False

    def is_in_set(self, key: str, value: Any) -> Optional[bool]:
        """Check if a value exists in a set."""
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                return bool(self._client.sismember(full_key, serialized))
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to check set membership {key}: {e}")
            return False

    def get_set(self, key: str) -> Set[Any]:
        """Get all members of a set."""
        full_key = self._make_key(key)
        values = set()

        try:
            if self._client:
                values = self._client.smembers(full_key)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return {self._deserialize(v) for v in values}
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get set {key}: {e}")
            return set()

    def remove_from_set(self, key: str, value: Any, channel: Optional[str] = None) -> bool:
        """Remove value from a set."""
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                self._client.srem(full_key, serialized)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "remove", key, value)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to remove from set {key}: {e}")
            return False

    # ==================== Hash Operations ====================

    def set_hash_field(self, key: str, field: str, value: Any, channel: Optional[str] = None) -> bool:
        """Set a field in a hash."""
        full_key = self._make_key(key)
        serialized = self._serialize(value)

        try:
            if self._client:
                self._client.hset(full_key, field, serialized)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "hash_set", f"{key}.{field}", value)

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to set hash field {key}.{field}: {e}")
            return False

    def get_hash_field(self, key: str, field: str, default: Any = None) -> Any:
        """Get a field from a hash."""
        full_key = self._make_key(key)
        value = None

        try:
            if self._client:
                value = self._client.hget(full_key, field)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return self._deserialize(value) if value is not None else default
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get hash field {key}.{field}: {e}")
            return default

    def get_hash(self, key: str) -> Dict[str, Any]:
        """Get all fields in a hash."""
        full_key = self._make_key(key)
        hash_data = {}

        try:
            if self._client:
                hash_data = self._client.hgetall(full_key)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return {k: self._deserialize(v) for k, v in hash_data.items()}
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to get hash {key}: {e}")
            return {}

    def delete_hash_field(self, key: str, field: str, channel: Optional[str] = None) -> bool:
        """Delete a field from a hash."""
        full_key = self._make_key(key)

        try:
            if self._client:
                self._client.hdel(full_key, field)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            if channel:
                self._notify_change(channel, "hash_delete", f"{key}.{field}")

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to delete hash field {key}.{field}: {e}")
            return False

    # ==================== Change Stream / Pub-Sub ====================

    def subscribe(self, channel: str, callback: Callable[[Dict], None]) -> bool:
        """
        Subscribe to state changes on a channel.

        Args:
            channel: Channel name to subscribe to
            callback: Function to call when changes occur

        Returns:
            True if successful, False otherwise
        """
        with self.__lock:
            if channel not in self._subscribers:
                self._subscribers[channel] = []
            self._subscribers[channel].append(callback)

        # Also subscribe via Redis Pub/Sub if available
        if self._client and not self._pubsub:
            try:
                self._pubsub = self._client.pubsub()
                self._pubsub.subscribe(**{
                    self._make_key(f"changes:{ch}"): self._handle_redis_message
                    for ch in self._subscribers.keys()
                })
                self._pubsub_thread = self._pubsub.run_in_thread(sleep_time=0.1)
                LogManager.get().info(f"Subscribed to Redis channel: {channel}")
            except RedisError or RedisClientNotInitializedError as e:
                LogManager.get().error(f"Failed to subscribe to Redis channel {channel}: {e}")
                return False

        return True

    def _handle_redis_message(self, message):
        """Handle incoming Redis Pub/Sub messages."""
        if message['type'] == 'message':
            try:
                data = json.loads(message['data'])
                channel = message['channel'].decode() if isinstance(message['channel'], bytes) else message['channel']
                channel = channel.replace(self.__prefix + "changes:", "")

                with self.__lock:
                    for callback in self._subscribers.get(channel, []):
                        callback(data)
            except Exception as e:
                LogManager.get().error(f"Error handling Redis message: {e}")

    def unsubscribe(self, channel: str, callback: Optional[Callable] = None) -> bool:
        """
        Unsubscribe from a channel.

        Args:
            channel: Channel name
            callback: Specific callback to remove (None to remove all)

        Returns:
            True if successful, False otherwise
        """
        with self.__lock:
            if channel in self._subscribers:
                if callback:
                    self._subscribers[channel].remove(callback)
                else:
                    self._subscribers[channel].clear()

        return True

    # ==================== Utility Methods ====================

    def clear_all(self, pattern: str = "*") -> bool:
        """Clear all keys matching a pattern."""
        full_pattern = self._make_key(pattern)

        try:
            if self._client:
                keys = self._client.keys(full_pattern)
                if keys:
                    self._client.delete(*keys)
            else:
                THROW_EXCEPTION(RedisClientNotInitializedError("Redis client is not initialized"))

            return True
        except RedisError or RedisClientNotInitializedError as e:
            LogManager.get().error(f"Failed to clear keys: {e}")
            return False

    def close(self):
        """Close Redis connection and cleanup."""
        if self._pubsub_thread:
            self._pubsub_thread.stop()
        if self._pubsub:
            self._pubsub.close()
        if self._client:
            self._client.close()
        LogManager.get().info("Redis State Manager closed")



