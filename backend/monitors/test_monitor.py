"""
Test Monitor - Dummy notifications for WebSocket testing
Generates random alerts and monitor updates to test real-time frontend updates
"""
import asyncio
import random
from datetime import datetime
from backend.monitors.base_monitor import BaseMonitor
from backend.core.event import Event, EventType
from backend.core.messages import MessageType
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

    SEVERITIES = ["critical", "high", "medium", "low", "info"]

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.alert_count = 0
        self.is_running = True

    async def run(self):
        """Main monitor loop - generates dummy notifications"""
        LogManager.get().info(f"{self.task_name} started - Generating test notifications", source=self.task_name)

        try:
            while self.is_running:
                # Generate a random alert every 5-15 seconds
                await asyncio.sleep(random.randint(5, 15))
                await self._generate_alert()

                # Send monitor status update every 10 seconds
                if self.alert_count % 2 == 0:
                    await self._send_status_update()

        except asyncio.CancelledError:
            LogManager.get().info(f"{self.task_name} stopped", source=self.task_name)
            raise
        except Exception as e:
            LogManager.get().error(f"{self.task_name} error: {e}", source=self.task_name)

    async def _generate_alert(self):
        """Generate a random alert"""
        self.alert_count += 1

        # Choose random alert template and fill it
        template = random.choice(self.ALERT_TEMPLATES)
        severity = random.choice(self.SEVERITIES)

        # Fill template with random data
        message = template.format(
            filename=random.choice(self.FILENAMES),
            process=random.choice(self.PROCESSES),
            directory=random.choice(self.DIRECTORIES),
            count=random.randint(10, 500)
        )

        # Create alert event
        event = Event(
            event_type=EventType.ALERT,
            message_type=MessageType.SUSPICIOUS_FILE_ENCRYPTION,
            payload={
                "severity": severity,
                "message": message,
                "source": self.task_name,
                "timestamp": datetime.now().isoformat(),
                "details": {
                    "processName": random.choice(self.PROCESSES),
                    "processId": random.randint(1000, 9999),
                    "filePath": f"{random.choice(self.DIRECTORIES)}\\{random.choice(self.FILENAMES)}"
                }
            }
        )

        # Publish to message broker
        await self._broker.publish(Channel.MONITOR, event)

        LogManager.get().info(
            f"Test alert #{self.alert_count} generated: [{severity.upper()}] {message}",
            source=self.task_name
        )

    async def _send_status_update(self):
        """Send monitor status update"""
        event = Event(
            event_type=EventType.METRIC,
            message_type=MessageType.UNKNOWN,
            payload={
                "monitor": self.task_name,
                "status": "active",
                "eventsProcessed": self.alert_count,
                "lastUpdate": datetime.now().isoformat()
            }
        )

        await self._broker.publish(Channel.MONITOR, event)

        LogManager.get().debug(
            f"Status update sent - Events processed: {self.alert_count}",
            source=self.task_name
        )

