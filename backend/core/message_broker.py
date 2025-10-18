import redis.asyncio as redis
import json

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Metadata, Payload


class MessageBroker:
    def __init__(self, host="localhost", port=6379):
        self.host = host
        self.port = port
        self.redis = None

    async def _get_redis(self):
        if not self.redis:
            self.redis = redis.Redis(host=self.host, port=self.port, decode_responses=True)
        return self.redis

    async def publish(self, channel: Channel, event: Event):
        try:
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
        except Exception as e:
            LogManager.get().error(f"Error publishing to {channel}: {e}", source="MessageBroker")

    async def subscribe(self, channel: Channel):
        redis_client = await self._get_redis()
        pubsub = redis_client.pubsub()
        await pubsub.subscribe(str(channel))
        async for message in pubsub.listen():
            # message is a dict like {type, channel, data, ...}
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

    async def close(self):
        if self.redis:
            await self.redis.close()
