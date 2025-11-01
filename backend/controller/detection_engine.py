"""
Detection Engine - Core component for analyzing events and detecting malicious patterns
"""
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Deque
from dataclasses import dataclass, field
import psutil

from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType, create_alert_event
from backend.utils.logging import LogManager


@dataclass
class ProcessNode:
    """Represents a process in the process tree with tracking capabilities"""
    pid: int
    ppid: Optional[int]
    name: str
    path: Optional[str]
    creation_time: datetime
    children: Set[int] = field(default_factory=set)

    # Event tracking
    file_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))
    registry_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))
    network_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))

    # Statistics for detection
    files_created: int = 0
    files_deleted: int = 0
    files_modified: int = 0
    high_entropy_files: int = 0

    # Scoring
    suspicion_score: float = 0.0
    threat_level: str = "Low"  # Low, Medium, High, Critical

    # Temporal tracking
    last_activity_time: datetime = field(default_factory=datetime.now)
    activity_window_start: datetime = field(default_factory=datetime.now)


class ProcessTree:
    """Maintains parent-child hierarchy of processes"""

    def __init__(self):
        self._processes: Dict[int, ProcessNode] = {}
        self._orphaned_pids: Set[int] = set()

    def add_process(self, pid: int, ppid: Optional[int], name: str, path: Optional[str] = None) -> ProcessNode:
        """Add or update a process in the tree"""
        if pid in self._processes:
            return self._processes[pid]

        node = ProcessNode(
            pid=pid,
            ppid=ppid,
            name=name,
            path=path,
            creation_time=datetime.now()
        )

        self._processes[pid] = node

        # Link to parent if exists
        if ppid and ppid in self._processes:
            self._processes[ppid].children.add(pid)
        elif ppid:
            # Parent not yet tracked - mark as orphaned
            self._orphaned_pids.add(pid)

        # Check if this NEW process is parent to any existing orphaned processes
        for orphan_pid in list(self._orphaned_pids):
            orphan = self._processes.get(orphan_pid)
            if orphan and orphan.ppid == pid:
                node.children.add(orphan_pid)
                self._orphaned_pids.remove(orphan_pid)

        return node

    def get_process(self, pid: int) -> Optional[ProcessNode]:
        """Get process node by PID"""
        return self._processes.get(pid)

    def get_children(self, pid: int) -> List[ProcessNode]:
        """Get all child processes of a given PID"""
        node = self._processes.get(pid)
        if not node:
            return []
        return [self._processes[child_pid] for child_pid in node.children if child_pid in self._processes]

    def get_descendants(self, pid: int) -> List[ProcessNode]:
        """Get all descendants (children, grandchildren, etc.) recursively"""
        descendants = []
        children = self.get_children(pid)
        descendants.extend(children)
        for child in children:
            descendants.extend(self.get_descendants(child.pid))
        return descendants

    def get_parent(self, pid: int) -> Optional[ProcessNode]:
        """Get parent process node"""
        node = self._processes.get(pid)
        if node and node.ppid:
            return self._processes.get(node.ppid)
        return None

    def get_ancestors(self, pid: int) -> List[ProcessNode]:
        """Get all ancestors up to root process"""
        ancestors = []
        current = self.get_parent(pid)
        while current:
            ancestors.append(current)
            current = self.get_parent(current.pid)
        return ancestors

    def remove_process(self, pid: int) -> None:
        """Remove a process from the tree"""
        if pid not in self._processes:
            return

        node = self._processes[pid]

        # Remove from parent's children
        if node.ppid and node.ppid in self._processes:
            parent = self._processes[node.ppid]
            parent.children.discard(pid)

        # Mark children as orphaned or remove them
        for child_pid in node.children:
            if child_pid in self._processes:
                self._processes[child_pid].ppid = None

        del self._processes[pid]

    def cleanup_dead_processes(self) -> int:
        """Remove processes that are no longer running"""
        dead_pids = []
        for pid in self._processes:
            if not psutil.pid_exists(pid):
                dead_pids.append(pid)

        for pid in dead_pids:
            self.remove_process(pid)

        return len(dead_pids)


class DetectionEngine(BaseTask):
    """Main detection engine that analyzes events and detects malicious patterns"""

    task_name = "DetectionEngine"

    def __init__(self, broker):
        super().__init__(broker)
        self.process_tree = ProcessTree()

        # Detection thresholds (can be loaded from config)
        self.thresholds = {
            'file_operations_per_second': 50,
            'high_entropy_threshold': 7.0,
            'rapid_deletion_threshold': 20,  # deletions in time window
            'time_window_seconds': 10,
            'suspicion_score_alert_threshold': 70.0,
        }

        # Activity pattern tracking
        self._recent_activities: Dict[int, List[datetime]] = defaultdict(list)

    async def _run_impl(self) -> None:
        """Main loop: process monitor events and perform detection"""
        LogManager.get().info("Detection Engine started and listening for monitor events...", source=self.task_name)

        async for event in self._broker.subscribe(Channel.MONITOR, stop_check=self.is_stopped):
            if not self.should_continue():
                break

            if not isinstance(event, Event):
                continue

            await self._process_event(event)

    async def _process_event(self, event: Event) -> None:
        """Process a single monitor event"""
        try:
            event_type = event.get_type()

            if event_type != EventType.MONITOR:
                return

            payload = event.get_payload()
            process_id = payload.get("process_id")
            process_name = payload.get("process_name")
            process_path = payload.get("process_path")
            activity = payload.get("activity")
            details = payload.get("details", {})

            if not process_id or not process_name:
                LogManager.get().trace(f"Skipping event with missing process info", source=self.task_name)
                return

            # Ensure process is tracked in tree
            ppid = self._resolve_ppid(process_id)
            process_node = self.process_tree.add_process(
                pid=process_id,
                ppid=ppid,
                name=process_name,
                path=process_path
            )

            # Update last activity time
            process_node.last_activity_time = datetime.now()

            # Route event to appropriate handler
            provider = event.get_provider()

            if provider == "FilesystemMonitor":
                await self._handle_filesystem_event(process_node, activity, details, event)
            elif provider == "RegistryMonitor":
                await self._handle_registry_event(process_node, activity, details, event)
            elif provider == "ProcessMonitor":
                await self._handle_process_event(process_node, activity, details, event)

            # Analyze process behavior
            await self._analyze_process_behavior(process_node)

        except Exception as e:
            LogManager.get().error(f"Error processing event: {e}", source=self.task_name)

    async def _handle_filesystem_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle filesystem monitoring events"""
        process_node.file_operations.append(event)

        if activity == "FileCreation":
            process_node.files_created += 1
        elif activity == "FileDeletion":
            process_node.files_deleted += 1
        elif activity == "FileModification":
            process_node.files_modified += 1

        # Check for high entropy files
        entropy = details.get("entropy", -1)
        if isinstance(entropy, (int, float)) and entropy > self.thresholds['high_entropy_threshold']:
            process_node.high_entropy_files += 1
            process_node.suspicion_score += 5.0
            LogManager.get().debug(
                f"High entropy file detected: {details.get('file_path')} "
                f"(entropy={entropy:.2f}) by PID {process_node.pid}",
                source=self.task_name
            )

    async def _handle_registry_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle registry monitoring events"""
        process_node.registry_operations.append(event)
        # Future: implement registry-specific detection logic

    async def _handle_process_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle process monitoring events"""
        # Future: handle process creation/termination events
        pass

    async def _analyze_process_behavior(self, process_node: ProcessNode) -> None:
        """Analyze process behavior and update suspicion scores"""
        now = datetime.now()
        time_window = timedelta(seconds=self.thresholds['time_window_seconds'])

        # Calculate activity rate
        recent_file_ops = [
            ev for ev in process_node.file_operations
            if (now - datetime.fromisoformat(ev.metadata.timestamp)) < time_window
        ]

        ops_per_second = len(recent_file_ops) / self.thresholds['time_window_seconds']

        # Detection Rule 1: Rapid file operations
        if ops_per_second > self.thresholds['file_operations_per_second']:
            process_node.suspicion_score += 15.0
            LogManager.get().warning(
                f"Rapid file operations detected: PID {process_node.pid} ({process_node.name}) "
                f"- {ops_per_second:.1f} ops/sec",
                source=self.task_name
            )

        # Detection Rule 2: Mass file deletion
        recent_deletions = [
            ev for ev in process_node.file_operations
            if ev.get_payload().get("activity") == "FileDeletion" and
               (now - datetime.fromisoformat(ev.metadata.timestamp)) < time_window
        ]

        if len(recent_deletions) > self.thresholds['rapid_deletion_threshold']:
            process_node.suspicion_score += 25.0
            LogManager.get().warning(
                f"Mass file deletion detected: PID {process_node.pid} ({process_node.name}) "
                f"- {len(recent_deletions)} deletions in {self.thresholds['time_window_seconds']}s",
                source=self.task_name
            )

        # Detection Rule 3: High entropy file creation pattern
        if process_node.high_entropy_files > 5:
            process_node.suspicion_score += 20.0
            LogManager.get().warning(
                f"Multiple high-entropy files created: PID {process_node.pid} ({process_node.name}) "
                f"- {process_node.high_entropy_files} files",
                source=self.task_name
            )

        # Update threat level based on score
        self._update_threat_level(process_node)

        # Generate alert if threshold exceeded
        if process_node.suspicion_score >= self.thresholds['suspicion_score_alert_threshold']:
            await self._generate_alert(process_node)

    def _update_threat_level(self, process_node: ProcessNode) -> None:
        """Update threat level based on suspicion score"""
        score = process_node.suspicion_score

        if score >= 90:
            process_node.threat_level = "Critical"
        elif score >= 70:
            process_node.threat_level = "High"
        elif score >= 40:
            process_node.threat_level = "Medium"
        else:
            process_node.threat_level = "Low"

    async def _generate_alert(self, process_node: ProcessNode) -> None:
        """Generate an alert event for suspicious process"""
        # Collect related events (last 20 events)
        related_events = []
        for event in list(process_node.file_operations)[-20:]:
            related_events.append({
                "event_id": event.get_id(),
                "timestamp": event.metadata.timestamp,
                "activity": event.get_payload().get("activity"),
                "details": event.get_payload().get("details")
            })

        description = (
            f"Suspicious behavior detected in process {process_node.name} (PID: {process_node.pid}). "
            f"Suspicion Score: {process_node.suspicion_score:.1f}. "
            f"File Operations: {process_node.files_created} created, "
            f"{process_node.files_modified} modified, {process_node.files_deleted} deleted. "
            f"High-entropy files: {process_node.high_entropy_files}."
        )

        alert = create_alert_event(
            alert_id=f"ALERT-{process_node.pid}-{datetime.now().timestamp()}",
            severity=process_node.threat_level,
            description=description,
            involved_process_name=process_node.name,
            involved_process_id=process_node.pid,
            involved_process_path=process_node.path,
            related_events=related_events
        )

        # Publish alert to MONITOR channel (MonitorHandler will pick it up)
        await self._broker.publish(Channel.MONITOR, alert)

        LogManager.get().warning(
            f"ALERT GENERATED: {process_node.threat_level} severity - {description}",
            source=self.task_name
        )

        # Reset score after alert (to avoid duplicate alerts)
        process_node.suspicion_score = process_node.suspicion_score * 0.5

    def _resolve_ppid(self, pid: int) -> Optional[int]:
        """Resolve parent process ID"""
        try:
            process = psutil.Process(pid)
            return process.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    async def cleanup(self) -> None:
        """Cleanup resources"""
        LogManager.get().info("Detection Engine stopped.", source=self.task_name)
