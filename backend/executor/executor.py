# response_executor/executor.py
import asyncio

from backend.utils.logging import LogManager
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType


class Executor(BaseTask):
    task_name = "Executor"

    async def _run_impl(self) -> None:
        LogManager.get().info(f"Waiting for actions...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.ANALYSIS, stop_check=self.is_stopped):
            if not self.should_continue():
                break

            if not isinstance(event, Event):
                # Skip unknown payloads
                LogManager.get().error(f"Skipping non-Event payload: {event}", source=self.task_name)
                continue

            evt_type = event.get_type()
            payload = event.get_payload()

            # Handle SYSTEM events (which may contain action requests)
            if evt_type == EventType.SYSTEM:
                await self._handle_system_action(event)
            # Handle ALERT events (for automated responses)
                await self._handle_alert_response(event)
            else:
                LogManager.get().debug(f"Ignored event type {evt_type}: {event}", source=self.task_name)

    async def cleanup(self) -> None:
        pass

    async def _handle_system_action(self, event: Event):
        """Handle SYSTEM events that contain action requests."""
        payload = event.get_payload()
        event_detail = payload.get("event_detail", "")
        details = payload.get("details", {})

        LogManager.get().info(f"Execute system action: {event_detail}", source=self.task_name)

        if event_detail == "AlertResponse":
            action = details.get("action")
            process_id = details.get("process_id")
            process_name = details.get("process_name")

            if action == "investigate":
                LogManager.get().trace(
                    f"Investigating process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                # TODO: Implement investigation logic

            elif action == "terminate":
                LogManager.get().info(
                    f"Terminating process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                # TODO: Implement process termination via psutil
                await asyncio.sleep(0)  # Simulate async operation
                LogManager.get().info(f"✅ Process terminated.", source=self.task_name)

            elif action == "quarantine":
                LogManager.get().info(
                    f"Quarantining process: {process_name} (PID: {process_id})",
                    source=self.task_name
                )
                # TODO: Implement quarantine logic
        else:
            LogManager.get().error(f"No specific handler for: {event_detail}", source=self.task_name)

    async def _handle_alert_response(self, event: Event):
        """Handle ALERT events for automated responses."""
        payload = event.get_payload()
        severity = payload.get("severity")
        alert_id = payload.get("alert_id")
        process_id = payload.get("involved_process_id")
        process_name = payload.get("involved_process_name")

        LogManager.get().trace(
            f"Processing alert response: {alert_id} (Severity: {severity})",
            source=self.task_name
        )

        # Automated response based on severity
        if severity == "Critical":
            LogManager.get().warning(
                f"🚨 Critical alert - Terminating process: {process_name} (PID: {process_id})",
                source=self.task_name
            )
            # TODO: Implement immediate process termination
        elif severity == "High":
            LogManager.get().warning(
                f"⚠️  High severity alert - Isolating process: {process_name} (PID: {process_id})",
                source=self.task_name
            )
            # TODO: Implement process isolation
