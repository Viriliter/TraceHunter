"""
Tests for the alert path: DetectionEngine -> AlertHandler -> dashboard (ALERT channel)
"""
import asyncio
import json
from collections import defaultdict
from unittest.mock import patch

import pytest

from backend.controller.alert_handler import AlertHandler
from backend.controller.detection_engine import DetectionEngine
from backend.core.channel import Channel
from backend.core.event import Event, EventType, Metadata, Payload, create_alert_event


class InMemoryBroker:
    """Stands in for Redis: records events and delivers them to subscribers as JSON copies"""

    def __init__(self):
        self.published = defaultdict(list)
        self._queues = defaultdict(list)

    async def publish(self, channel, event):
        data = json.loads(event.to_json())
        metadata = Metadata(
            event_type=EventType[data["metadata"]["event_type"]],
            provider=data["metadata"]["provider"],
        )
        copy = Event(metadata, Payload(data["payload"]))
        self.published[channel].append(copy)
        for queue in self._queues[channel]:
            queue.put_nowait(copy)

    async def subscribe(self, channel, stop_check=None):
        queue = asyncio.Queue()
        self._queues[channel].append(queue)
        while True:
            yield await queue.get()


def raw_alert(severity="High", score=75, name="malware.exe", path="C:\\temp\\malware.exe",
              related_events=None, alert_id="raw-1", response_plan="MONITOR"):
    """Build an alert the way DetectionEngine does (no rule_id or confidence)"""
    return create_alert_event(
        alert_id=alert_id, severity=severity, description="Suspicious process detected",
        involved_process_name=name, involved_process_id=4242, involved_process_path=path,
        related_events=related_events, score=score, response_plan=response_plan
    )


def file_event(entropy):
    return {"activity": "FileModification", "details": {"file_path": "C:\\a.txt", "entropy": entropy}}


async def handle(event):
    """Run one raw alert through AlertHandler and return (handler, broker, dashboard payload)"""
    from backend.controller.response_orchestrator import ResponseOrchestrator
    broker = InMemoryBroker()
    handler = AlertHandler(broker)
    handler._orchestrator = ResponseOrchestrator()
    await handler._process_alert_event(event)
    assert len(broker.published[Channel.ALERT]) == 1
    return handler, broker, broker.published[Channel.ALERT][0].get_payload()


@pytest.mark.asyncio
async def test_detection_reaches_dashboard_through_alert_handler():
    """A real detection passes through AlertHandler, once, and triggers no automatic response"""
    broker = InMemoryBroker()
    engine = DetectionEngine(broker)
    handler = AlertHandler(broker)
    handler_task = asyncio.create_task(handler._run_impl())
    await asyncio.sleep(0)

    node = engine.process_tree.add_process(
        pid=4242, ppid=None, name="malware.exe", path="C:\\temp\\malware.exe", auto_fill_parents=False)
    node.suspicion_score = 120.0

    try:
        await engine._evaluate_and_alert(node)
        for _ in range(100):
            if broker.published[Channel.ALERT]:
                break
            await asyncio.sleep(0.01)
    finally:
        handler_task.cancel()
        await asyncio.gather(handler_task, return_exceptions=True)

    raw = broker.published[Channel.DETECTION_ENGINE]
    shown = broker.published[Channel.ALERT]
    assert len(raw) == 1
    assert len(shown) == 1
    alert_id = raw[0].get_payload()["alert_id"]
    assert shown[0].get_payload()["alert_id"] == alert_id
    assert shown[0].get_payload()["severity"] == "Critical"
    assert alert_id in handler._alerts

    # Executor listens on ANALYSIS: nothing may be sent there automatically
    assert not broker.published[Channel.ANALYSIS]


@pytest.mark.asyncio
@pytest.mark.parametrize("severity,score", [("Medium", 50), ("High", 70), ("Critical", 100)])
async def test_engine_severity_is_never_lowered(severity, score):
    """DetectionEngine's thresholds are lower than AlertHandler's; its verdict must survive"""
    _, _, shown = await handle(raw_alert(severity=severity, score=score))
    assert shown["severity"] == severity


@pytest.mark.asyncio
async def test_ordinary_file_events_do_not_raise_severity():
    """Every file event has an entropy field; only measured high entropy counts"""
    events = [file_event(-1)] * 10 + [file_event(4.2)] * 10
    _, _, shown = await handle(raw_alert(severity="Medium", score=50, related_events=events))
    assert shown["severity"] == "Medium"


@pytest.mark.asyncio
async def test_repeated_indicator_counts_once():
    _, _, one = await handle(raw_alert(related_events=[file_event(7.9)]))
    _, _, many = await handle(raw_alert(related_events=[file_event(7.9)] * 20))
    _, _, none = await handle(raw_alert(related_events=[file_event(4.2)]))
    assert one["score"] == many["score"] == none["score"] + 25


@pytest.mark.asyncio
async def test_strong_indicators_raise_severity():
    events = [{"activity": "ShadowCopyDeleted", "details": {}}, {"activity": "RansomNoteCreated", "details": {}}]
    _, _, shown = await handle(raw_alert(severity="Medium", score=50, related_events=events))
    assert shown["severity"] == "Critical"


@pytest.mark.asyncio
async def test_related_event_without_activity_or_details_does_not_lose_alert():
    await handle(raw_alert(related_events=[{"activity": None, "details": None}]))


@pytest.mark.asyncio
async def test_whitelisted_alert_stays_visible_but_is_not_escalated():
    """The engine may suppress the child's alert in favour of this one, so it must be shown"""
    event = raw_alert(severity="Medium", score=60, name="explorer.exe", path="C:\\Windows\\explorer.exe",
                      related_events=[{"activity": "RansomNoteCreated", "details": {}}])
    with patch.object(AlertHandler, "_forward_to_orchestrator") as forward:
        _, _, shown = await handle(event)
    assert "[WHITELISTED]" in shown["description"]
    assert shown["severity"] == "Medium"
    forward.assert_not_called()


@pytest.mark.asyncio
async def test_engine_response_plan_kept_without_rule_specific_plan():
    _, _, shown = await handle(raw_alert(severity="Critical", score=120, response_plan="ISOLATE"))
    assert shown["response_plan"] == "ISOLATE"


@pytest.mark.asyncio
async def test_stored_alerts_are_bounded():
    handler = AlertHandler(InMemoryBroker())
    with patch.object(AlertHandler, "MAX_STORED_ALERTS", 3):
        for i in range(5):
            await handler._process_alert_event(raw_alert(severity="Medium", score=50, alert_id=f"a{i}"))
    assert list(handler._alerts) == ["a2", "a3", "a4"]
