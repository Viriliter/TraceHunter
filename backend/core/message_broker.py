import asyncio
import redis.asyncio as redis
import json

from backend.utils.logging import LogManager
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Payload
from backend.core.messages import MessageType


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
                        # Not JSON; wrap as UNKNOWN event
                        yield Event(EventType.UNKNOWN, MessageType.from_str(raw))
                        continue
                elif isinstance(raw, dict):
                    payload = raw
                else:
                    # Unknown type; stringify
                    yield Event(EventType.UNKNOWN, MessageType.from_str(str(raw)))
                    continue

                evt_type_val = payload.get("type", EventType.INFO.value)
                try:
                    evt_type = EventType(evt_type_val)
                except ValueError:
                    evt_type = EventType.INFO

                evt_message = payload.get("message", "")
                evt_details = payload.get("details")
                yield Event(evt_type, MessageType.from_str(evt_message), Payload(evt_details))

    async def close(self):
        if self.redis:
            await self.redis.close()
