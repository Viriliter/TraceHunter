# response_executor/executor.py
import asyncio

from backend.core.channel import Channel
from backend.core.event import Event, EventType
from backend.core.message_broker import MessageBroker
from backend.core.messages import MessageType


async def run_executor(broker: MessageBroker):
    print("[Executor] Waiting for actions...")
    async for event in broker.subscribe(Channel.ANALYSIS):
        if not isinstance(event, Event):
            # Defensive: skip unknown payloads
            print(f"[Executor] Skipping non-Event payload: {event}")
            continue

        evt_type = event.get_type()
        if evt_type != EventType.SYSTEM_ACTION:
            # Only handle system actions here
            print(f"[Executor] Ignored event type {evt_type}: {event}")
            continue

        action = event.get_message()
        details = event.get_details()
        print(f"[Executor] 🔧 Execute action: {action} | Details: {details}")

        # Example action routing
        if action == MessageType.TERMINATE_PROCESS:
            # In a real implementation, parse details (e.g., PID) and terminate via psutil
            # For now, simulate the action asynchronously
            await asyncio.sleep(0)  # yield control
            print("[Executor] ✅ Simulated process termination.")
        else:
            print(f"[Executor] ℹ️  No handler for action: {action}")
