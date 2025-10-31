from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType, create_system_event


class MonitorHandler(BaseTask):
    task_name = "MonitorHandler"

    async def _run_impl(self) -> None:
        LogManager.get().info("Listening monitor events...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.MONITOR, stop_check=self.is_stopped):
            if not self.should_continue():
                break

            if not isinstance(event, Event):
                continue

            LogManager.get().info(f"Received monitor event: {event}", source=self.task_name)

            event_type = event.get_type()
            payload = event.get_payload()

            # Handle MONITOR events
            if event_type == EventType.MONITOR:
                await self._handle_monitor_event(event)

            # Handle ALERT events
            elif event_type == EventType.ALERT:
                await self._handle_alert_event(event)

            # Handle SYSTEM events
            elif event_type == EventType.SYSTEM:
                await self._handle_system_event(event)

            # Handle USER events
            elif event_type == EventType.USER:
                await self._handle_user_event(event)

    async def cleanup(self) -> None:
        pass

    async def _handle_monitor_event(self, event: Event):
        """Handle MONITOR type events from monitoring components."""
        payload = event.get_payload()
        activity = payload.get("activity", "Unknown")
        provider = event.get_provider()

        LogManager.get().debug(
            f"Processing monitor event from {provider}: {activity}",
            source=self.task_name
        )

        # TODO: Forward to DetectionEngine for correlation and analysis
        # For now, just log the event
        pass

    async def _handle_alert_event(self, event: Event):
        """Handle ALERT type events from AlertHandler."""
        payload = event.get_payload()
        severity = payload.get("severity", "Unknown")
        description = payload.get("description", "No description")

        LogManager.get().warning(
            f"Alert received - Severity: {severity}, Description: {description}",
            source=self.task_name
        )

        # TODO: Forward to Executor for automated response
        # For high severity alerts, consider automated actions
        if severity in ["Critical", "High"]:
            # Create a system action event for the executor
            action_event = create_system_event(
                provider="MonitorHandler",
                event_type_detail="AlertResponse",
                details={
                    "action": "investigate",
                    "alert_id": payload.get("alert_id"),
                    "process_id": payload.get("involved_process_id"),
                    "process_name": payload.get("involved_process_name")
                }
            )
            await self._broker.publish(Channel.ANALYSIS, action_event)

    async def _handle_system_event(self, event: Event):
        """Handle SYSTEM type events."""
        payload = event.get_payload()
        event_detail = payload.get("event_detail", "Unknown")

        LogManager.get().info(
            f"System event received: {event_detail}",
            source=self.task_name
        )

        # TODO: Handle system state changes, health monitoring, etc.
        pass

    async def _handle_user_event(self, event: Event):
        """Handle USER type events."""
        payload = event.get_payload()
        action = payload.get("action", "Unknown")

        LogManager.get().info(
            f"User action received: {action}",
            source=self.task_name
        )

        # TODO: Handle user-initiated actions
        pass
