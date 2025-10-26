"""
Test Monitor - Dummy notifications for WebSocket testing
Generates random alerts and monitor updates to test real-time frontend updates
"""
import asyncio
import random
import os
from datetime import datetime
from backend.monitors.base_monitor import BaseMonitor
from backend.core.event import create_monitor_event, create_alert_event
from backend.core.channel import Channel
from backend.core.message_broker import MessageBroker
from backend.utils.logging import LogManager


class TestMonitor(BaseMonitor):
    """
    Test Monitor that generates dummy alerts for WebSocket testing
    """
    task_name = "TestMonitor"

    # Sample alert messages
    ALERT_TEMPLATES = [
        "Suspicious file encryption detected: {filename}",
        "High entropy file created: {filename}",
        "Ransomware-like behavior detected in process {process}",
        "Multiple files encrypted in directory: {directory}",
        "Suspicious registry modification by {process}",
        "Mass file deletion detected: {count} files",
        "Unknown process attempting file encryption: {process}",
        "Backup files being deleted by {process}",
        "Shadow copy deletion attempted",
        "Unusual network activity from {process}",
    ]

    FILENAMES = [
        "document.docx.encrypted",
        "photo.jpg.locked",
        "data.xlsx.crypto",
        "backup.zip.encrypted",
        "report.pdf.locked",
        "invoice.pdf.encrypted",
        "presentation.pptx.locked"
    ]

    PROCESSES = [
        "suspicious.exe",
        "crypto_locker.exe",
        "ransomware.exe",
        "unknown_process.exe",
        "malware.bin",
        "trojan.exe"
    ]

    DIRECTORIES = [
        "C:\\Users\\Documents",
        "C:\\Users\\Desktop",
        "D:\\Backups",
        "C:\\Important",
        "E:\\Data"
    ]

    SEVERITIES = ["Critical", "High", "Medium", "Low"]

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.alert_count = 0

    async def _run_impl(self):
        """Main monitor loop - generates dummy notifications"""
        LogManager.get().info(f"{self.task_name} started - Generating test notifications", source=self.task_name)

        try:
            while self.should_continue():
                # Generate a random alert every 5-15 seconds
                await asyncio.sleep(random.randint(5, 15))

                if not self.should_continue():
                    break

                await self._generate_alert()

                # Send monitor status update every 10 seconds
                if self.alert_count % 2 == 0:
                    await self._send_status_update()

        except asyncio.CancelledError:
            LogManager.get().info(f"{self.task_name} stopped", source=self.task_name)
            raise
        except Exception as e:
            LogManager.get().error(f"{self.task_name} error: {e}", source=self.task_name)

    async def cleanup(self) -> None:
        pass

    async def _generate_alert(self):
        """Generate a random alert"""
        self.alert_count += 1

        # Choose random alert template and fill it
        template = random.choice(self.ALERT_TEMPLATES)
        severity = random.choice(self.SEVERITIES)
        process_name = random.choice(self.PROCESSES)
        process_id = random.randint(1000, 9999)
        process_path = f"C:\\Temp\\{process_name}"

        # Fill template with random data
        message = template.format(
            filename=random.choice(self.FILENAMES),
            process=process_name,
            directory=random.choice(self.DIRECTORIES),
            count=random.randint(10, 500)
        )

        # Create monitor event first
        monitor_event = create_monitor_event(
            provider="FilesystemMonitor",
            process_id=process_id,
            process_name=process_name,
            activity="FileCreation",
            details={
                "file_path": f"{random.choice(self.DIRECTORIES)}\\{random.choice(self.FILENAMES)}",
                "file_size": random.randint(1024, 1048576),
                "entropy": round(random.uniform(6.0, 8.0), 2)
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'UNKNOWN')
        )

        await self._broker.publish(Channel.MONITOR, monitor_event)

        # Create alert event
        alert_event = create_alert_event(
            alert_id=f"alert-{self.alert_count:06d}",
            severity=severity,
            description=message,
            involved_process_name=process_name,
            involved_process_id=process_id,
            involved_process_path=process_path,
            related_events=[monitor_event.to_dict()]
        )

        # Publish to message broker
        await self._broker.publish(Channel.MONITOR, alert_event)

        LogManager.get().info(
            f"Test alert #{self.alert_count} generated: [{severity.upper()}] {message}",
            source=self.task_name
        )

    async def _send_status_update(self):
        """Send monitor status update"""
        from backend.core.event import create_system_event

        event = create_system_event(
            provider=self.task_name,
            event_type_detail="MonitorStatus",
            details={
                "monitor": self.task_name,
                "status": "active",
                "events_processed": self.alert_count,
                "last_update": datetime.now().isoformat()
            }
        )

        await self._broker.publish(Channel.MONITOR, event)

        LogManager.get().debug(
            f"Status update sent - Events processed: {self.alert_count}",
            source=self.task_name
        )
