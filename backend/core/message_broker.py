import redis.asyncio as redis
from redis.exceptions import ConnectionError as RedisConnectionError
import json
import asyncio
from typing import Optional

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Metadata, Payload


class MessageBroker:
    def __init__(self, host="localhost", port=6379):
        self.host = host
        self.port = port
        self.redis = None
        self._event_loop: Optional[asyncio.AbstractEventLoop] = None
        self._connection_pool = None
        self._connection_available = None  # Track if Redis is available
        self._last_connection_attempt = 0
        self._connection_retry_interval = 30  # Retry connection check every 30 seconds

    async def _check_connection(self):
        """Check if Redis connection is available"""
        import time
        current_time = time.time()

        # If we recently checked and it was unavailable, don't check again immediately
        if self._connection_available is False:
            if current_time - self._last_connection_attempt < self._connection_retry_interval:
                return False

        self._last_connection_attempt = current_time

        try:
            redis_client = await self._get_redis()
            await redis_client.ping()
            self._connection_available = True
            return True
        except Exception as e:
            if self._connection_available is not False:  # Only log on first failure
                LogManager.get().warning(
                    f"Redis connection unavailable at {self.host}:{self.port}: {e}",
                    source="MessageBroker"
                )
            self._connection_available = False
            return False

    async def _get_redis(self):
        if not self.redis:
            if not self._connection_pool:
                self._connection_pool = redis.ConnectionPool(
                    host=self.host,
                    port=self.port,
                    decode_responses=True,
                    max_connections=10,
                    socket_keepalive=True,
                    socket_keepalive_options={},
                    socket_connect_timeout=5,  # Add timeout
                    retry_on_timeout=True,
                )
            self.redis = redis.Redis(connection_pool=self._connection_pool)
        return self.redis

    def set_event_loop(self, loop: asyncio.AbstractEventLoop):
        """Set the event loop for sync publish operations"""
        self._event_loop = loop

    async def publish(self, channel: Channel, event: Event):
        try:
            # Check if connection is available before attempting to publish
            if not await self._check_connection():
                LogManager.get().debug(
                    f"Redis unavailable, skipping publish to {channel}",
                    source="MessageBroker"
                )
                return

            redis_client = await self._get_redis()
            # Normalize payload to a JSON string
            if isinstance(event, str):
                event_data = event
            elif isinstance(event, dict):
                event_data = json.dumps(event)
            elif isinstance(event, Event):
                event_data = json.dumps(event.to_dict())
            else:
                event_data = json.dumps(str(event))
            await redis_client.publish(str(channel), event_data)
        except (RedisConnectionError, ConnectionRefusedError, OSError) as e:
            # Mark connection as unavailable
            self._connection_available = False
            LogManager.get().debug(
                f"Redis connection error while publishing to {channel}: {e}",
                source="MessageBroker"
            )
        except Exception as e:
            LogManager.get().error(
                f"Error publishing to {channel}: {e}",
                source="MessageBroker"
            )

    def publish_sync(self, channel: Channel, event: Event):
        """
        Publish an event from synchronous context (e.g., callbacks).
        This is thread-safe and can be called from non-async code.

        Args:
            channel: The channel to publish to
            event: The event to publish

        Note: set_event_loop() must be called before using this method
        """
        if not self._event_loop or self._event_loop.is_closed():
            LogManager.get().debug(
                "Event loop not set or closed. Skipping publish.",
                source="MessageBroker"
            )
            return

        try:
            # Check if the event loop is still running before scheduling
            if not self._event_loop.is_running():
                LogManager.get().debug(
                    f"Event loop is not running. Skipping publish to {channel}.",
                    source="MessageBroker"
                )
                return

            future = asyncio.run_coroutine_threadsafe(
                self.publish(channel, event),
                self._event_loop
            )
            # Don't wait for result, just schedule it
            # If we need to wait, add a short timeout
            # future.result(timeout=0.1)
        except RuntimeError as e:
            # Handle shutdown scenarios gracefully
            if "shutdown" in str(e).lower() or "closed" in str(e).lower():
                LogManager.get().debug(
                    f"Cannot publish to {channel}: System is shutting down.",
                    source="MessageBroker"
                )
            else:
                LogManager.get().debug(
                    f"Runtime error publishing sync to {channel}: {e}",
                    source="MessageBroker"
                )
        except Exception as e:
            LogManager.get().debug(
                f"Error publishing sync to {channel}: {e}",
                source="MessageBroker"
            )

    async def subscribe(self, channel: Channel, stop_check=None):
        """
        Subscribe to a channel and yield events.
        Retries connection if Redis becomes available.

        Args:
            channel: The channel to subscribe to
            stop_check: Optional callable that returns True if subscription should stop
        """
        pubsub = None
        retry_count = 0
        max_retries = 3

        while retry_count < max_retries:
            try:
                # Check if connection is available
                if not await self._check_connection():
                    LogManager.get().warning(
                        f"Cannot subscribe to {channel}: Redis unavailable. Retrying in 5 seconds...",
                        source="MessageBroker"
                    )
                    retry_count += 1
                    await asyncio.sleep(5)
                    continue

                redis_client = await self._get_redis()
                pubsub = redis_client.pubsub()
                await pubsub.subscribe(str(channel))

                LogManager.get().info(
                    f"Successfully subscribed to {channel}",
                    source="MessageBroker"
                )

                # Reset retry count on successful connection
                retry_count = 0

                while True:
                    # Check if we should stop before waiting for messages
                    if stop_check and callable(stop_check) and stop_check():
                        LogManager.get().debug(f"Stop requested for subscription to {channel}", source="MessageBroker")
                        break

                    try:
                        # Block efficiently for a message with a built-in timeout to avoid busy-waiting.
                        # Using PubSub.get_message(timeout=...) performs an interruptible, low-CPU wait.
                        # We keep a finite timeout so we can periodically check stop_check.
                        message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=5.0)

                        if message is None:
                            # No message received, continue to next iteration (will check stop_check)
                            continue

                        # Process message
                        if message.get('type') == 'message':
                            raw = message.get('data')

                            if isinstance(raw, (bytes, bytearray)):
                                raw = raw.decode('utf-8', errors='replace')
                            if isinstance(raw, str):
                                try:
                                    payload = json.loads(raw)
                                except json.JSONDecodeError:
                                    # Not JSON; skip invalid message
                                    LogManager.get().warning(f"Invalid JSON in message: {raw[:100]}", source="MessageBroker")
                                    continue
                            elif isinstance(raw, dict):
                                payload = raw
                            else:
                                # Unknown type; skip
                                LogManager.get().warning(f"Unknown message type: {type(raw)}", source="MessageBroker")
                                continue

                            # Deserialize event with new metadata/payload structure
                            try:
                                metadata_dict = payload.get("metadata", {})
                                payload_dict = payload.get("payload", {})

                                # Reconstruct Metadata object
                                event_type_str = metadata_dict.get("event_type", "SYSTEM")
                                try:
                                    event_type = EventType[event_type_str]
                                except (KeyError, AttributeError):
                                    event_type = EventType.SYSTEM

                                metadata = Metadata(
                                    event_type=event_type,
                                    provider=metadata_dict.get("provider", "Unknown"),
                                    event_id=metadata_dict.get("event_id"),
                                    schema_version=metadata_dict.get("schema_version", "v1"),
                                    timestamp=metadata_dict.get("timestamp")
                                )

                                # Create Event object
                                event = Event(metadata, Payload(payload_dict))
                                yield event

                            except Exception as e:
                                LogManager.get().error(f"Error deserializing event: {e}", source="MessageBroker")
                                continue

                    except asyncio.TimeoutError:
                        # Timeout reached, loop will check stop_check again
                        continue
                    except asyncio.CancelledError:
                        # Allow fast, graceful shutdown of the subscription loop
                        LogManager.get().debug(f"Subscription to {channel} cancelled", source="MessageBroker")
                        break
                    except (RedisConnectionError, ConnectionRefusedError) as e:
                        # Connection lost, break to retry
                        LogManager.get().warning(
                            f"Lost connection to Redis while subscribed to {channel}: {e}",
                            source="MessageBroker"
                        )
                        self._connection_available = False
                        break

                # If we broke out of the loop due to connection error, retry
                if not (stop_check and callable(stop_check) and stop_check()):
                    retry_count += 1
                    LogManager.get().info(
                        f"Retrying subscription to {channel} (attempt {retry_count}/{max_retries})",
                        source="MessageBroker"
                    )
                    await asyncio.sleep(5)
                else:
                    # Stop was requested, exit gracefully without error
                    return

            except (RedisConnectionError, ConnectionRefusedError) as e:
                retry_count += 1
                LogManager.get().warning(
                    f"Cannot subscribe to {channel} (attempt {retry_count}/{max_retries}): {e}",
                    source="MessageBroker"
                )
                self._connection_available = False
                if retry_count < max_retries:
                    await asyncio.sleep(5)

            except Exception as e:
                LogManager.get().error(
                    f"Unexpected error in subscription to {channel}: {e}",
                    source="MessageBroker"
                )
                retry_count += 1
                if retry_count < max_retries:
                    await asyncio.sleep(5)

            finally:
                # Ensure pubsub is properly closed
                if pubsub:
                    try:
                        await pubsub.unsubscribe(str(channel))
                        await pubsub.close()
                    except Exception as e:
                        LogManager.get().debug(f"Error closing pubsub: {e}", source="MessageBroker")
                    pubsub = None

        # Max retries reached
        LogManager.get().error(
            f"Failed to maintain subscription to {channel} after {max_retries} attempts. Redis may be unavailable.",
            source="MessageBroker"
        )

    async def close(self):
        if self.redis:
            await self.redis.close()

    def close_sync(self):
        """Synchronously close the Redis connection."""
        if self.redis:
            try:
                # Use asyncio.run to close the connection
                import asyncio
                try:
                    loop = asyncio.get_event_loop()
                    if loop.is_running():
                        # If there's a running loop, we can't use asyncio.run
                        # Just close the redis client without await
                        import threading
                        future = asyncio.run_coroutine_threadsafe(self.redis.close(), loop)
                        future.result(timeout=2.0)
                    else:
                        asyncio.run(self.redis.close())
                except RuntimeError:
                    # No event loop, create one
                    asyncio.run(self.redis.close())
            except Exception as e:
                LogManager.get().error(f"Error closing Redis connection: {e}", source="MessageBroker")
