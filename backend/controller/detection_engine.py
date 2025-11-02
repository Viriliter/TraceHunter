"""
Detection Engine - Core component for analyzing events and detecting malicious patterns
"""
import asyncio
import heapq
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Deque
from dataclasses import dataclass, field
import psutil

from backend import FilesystemMonitor, RegistryMonitor, ProcessMonitor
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

    # Process state
    is_active: bool = True  # Track if process is still running
    termination_time: Optional[datetime] = None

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

    def add_process(self, pid: int, ppid: Optional[int], name: str, path: Optional[str] = None, auto_fill_parents: bool = True) -> ProcessNode:
        """Add or update a process in the tree

        Args:
            pid: Process ID
            ppid: Parent Process ID
            name: Process name
            path: Process executable path
            auto_fill_parents: If True, automatically add missing parent processes from system
        """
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

        # Auto-fill parent chain if enabled
        if auto_fill_parents and ppid and ppid not in self._processes:
            self._add_parent_chain(ppid)

        # Link to parent if exists
        if ppid and ppid in self._processes:
            self._processes[ppid].children.add(pid)
            # Remove from orphaned if it was there
            self._orphaned_pids.discard(pid)
        elif ppid:
            # Parent still not in tree after auto-fill attempt - mark as orphaned
            self._orphaned_pids.add(pid)

        # Check if this NEW process is parent to any existing orphaned processes
        for orphan_pid in list(self._orphaned_pids):
            orphan = self._processes.get(orphan_pid)
            if orphan and orphan.ppid == pid:
                node.children.add(orphan_pid)
                self._orphaned_pids.remove(orphan_pid)

        return node

    def _add_parent_chain(self, pid: int, max_depth: int = 10) -> None:
        """Recursively add parent processes up to root or max depth

        Args:
            pid: Process ID to start from
            max_depth: Maximum recursion depth to prevent infinite loops
        """
        if max_depth <= 0 or pid in self._processes:
            return

        try:
            proc = psutil.Process(pid)
            parent_pid = proc.ppid()

            # Create node for this process
            node = ProcessNode(
                pid=pid,
                ppid=parent_pid,
                name=proc.name(),
                path=None,  # Will be set later if needed
                creation_time=datetime.fromtimestamp(proc.create_time())
            )

            # Try to get exe path safely
            try:
                node.path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            self._processes[pid] = node

            # Recursively add parent if needed
            if parent_pid and parent_pid not in self._processes and parent_pid != 0:
                self._add_parent_chain(parent_pid, max_depth - 1)

            # Link to parent after recursion
            if parent_pid and parent_pid in self._processes:
                self._processes[parent_pid].children.add(pid)
                self._orphaned_pids.discard(pid)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process doesn't exist or can't be accessed
            pass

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

    def print_process_tree(self, root_pid: Optional[int] = None, show_stats: bool = False) -> str:
        """
        Generate a visual representation of the process tree.

        Args:
            root_pid: Optional root process PID. If None, shows all root processes.
            show_stats: If True, includes statistics (threat level, file operations, etc.)

        Returns:
            String representation of the process tree
        """
        output_lines = []

        if root_pid is not None:
            # Print tree starting from specific root
            root_node = self.get_process(root_pid)
            if root_node:
                self._print_node(root_node, "", True, output_lines, show_stats)
            else:
                output_lines.append(f"Process with PID {root_pid} not found in tree.")
        else:
            # Find all root processes (processes with no parent or parent not in tree)
            root_processes = []
            for pid, node in self._processes.items():
                if node.ppid is None or node.ppid not in self._processes:
                    root_processes.append(node)

            if not root_processes:
                output_lines.append("No processes in tree.")
            else:
                # Sort by PID for consistent output
                root_processes.sort(key=lambda n: n.pid)

                for i, root_node in enumerate(root_processes):
                    is_last = (i == len(root_processes) - 1)
                    self._print_node(root_node, "", is_last, output_lines, show_stats)

        return "\n".join(output_lines)

    def _print_node(self, node: ProcessNode, prefix: str, is_last: bool, output_lines: List[str], show_stats: bool):
        """
        Recursively print a node and its children.

        Args:
            node: ProcessNode to print
            prefix: String prefix for indentation
            is_last: Whether this is the last child at this level
            output_lines: List to append output lines to
            show_stats: Whether to include statistics
        """
        # Build the tree connector
        connector = "└── " if is_last else "├── "

        # Build process info line
        process_info = f"{node.name} (PID: {node.pid})"

        # Add statistics if requested
        if show_stats:
            stats_parts = []
            if node.threat_level != "Low":
                stats_parts.append(f"Threat: {node.threat_level}")
            if node.suspicion_score > 0:
                stats_parts.append(f"Score: {node.suspicion_score:.1f}")
            if node.files_created > 0 or node.files_deleted > 0 or node.files_modified > 0:
                stats_parts.append(f"Files: +{node.files_created}/-{node.files_deleted}/~{node.files_modified}")
            if node.high_entropy_files > 0:
                stats_parts.append(f"HighEntropy: {node.high_entropy_files}")

            if stats_parts:
                process_info += f" [{', '.join(stats_parts)}]"

        # Add the line
        output_lines.append(f"{prefix}{connector}{process_info}")

        # Prepare prefix for children
        child_prefix = prefix + ("    " if is_last else "│   ")

        # Get and sort children
        children = self.get_children(node.pid)
        children.sort(key=lambda n: n.pid)

        # Print children recursively
        for i, child in enumerate(children):
            is_last_child = (i == len(children) - 1)
            self._print_node(child, child_prefix, is_last_child, output_lines, show_stats)

    def get_tree_statistics(self) -> Dict[str, any]:
        """Get overall statistics about the process tree"""
        total_processes = len(self._processes)
        root_count = sum(1 for node in self._processes.values()
                        if node.ppid is None or node.ppid not in self._processes)
        orphaned_count = len(self._orphaned_pids)

        threat_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for node in self._processes.values():
            threat_counts[node.threat_level] = threat_counts.get(node.threat_level, 0) + 1

        return {
            "total_processes": total_processes,
            "root_processes": root_count,
            "orphaned_processes": orphaned_count,
            "threat_distribution": threat_counts
        }

    def print_simple_hierarchy(self, show_system_helpers: bool = False) -> str:
        """
        Generate a simple hierarchical representation of the process tree using tabs.
        Format:
        parent-process (PID:xxxx) [ACTIVE]
            process-1.exe (PID:xxxx) [INACTIVE]
            process-2.exe (PID:xxxx) [ACTIVE]
                child-process-1.exe (PID:xxxx) [ACTIVE]
            child-process-3.exe (PID:xxxx) [INACTIVE]

        Args:
            show_system_helpers: If True, includes system helper processes like conhost.exe

        Returns:
            String representation of the process hierarchy
        """
        # System helper processes to optionally filter out (case-insensitive, partial match)
        SYSTEM_HELPERS = {"conhost.exe", "openconsole.exe", "csrss.exe", "openconsole.ex"}

        output_lines = []

        # Find all root processes (processes with no parent or parent not in tree)
        root_processes = []
        for pid, node in self._processes.items():
            if node.ppid is None or node.ppid not in self._processes:
                # Filter system helpers if requested (case-insensitive)
                if not show_system_helpers and node.name.lower() in SYSTEM_HELPERS:
                    continue
                root_processes.append(node)

        if not root_processes:
            return "No processes in tree."

        # Sort by PID for consistent output
        root_processes.sort(key=lambda n: n.pid)

        def _print_hierarchy(node: ProcessNode, indent_level: int = 0):
            """Recursively print node and its children with tab indentation"""
            # Filter system helpers if requested (case-insensitive)
            if not show_system_helpers and node.name.lower() in SYSTEM_HELPERS:
                return

            tabs = "\t" * indent_level
            status = "[ACTIVE]" if node.is_active else "[INACTIVE]"
            output_lines.append(f"{tabs}{node.name} (PID:{node.pid}) {status}")

            # Get and sort children
            children = self.get_children(node.pid)
            children.sort(key=lambda n: n.pid)

            # Print children recursively
            for child in children:
                _print_hierarchy(child, indent_level + 1)

        # Print each root tree
        for root in root_processes:
            _print_hierarchy(root, indent_level=0)

        return "\n".join(output_lines)

    def prune_inactive(self, ttl_seconds: int = 300) -> int:
        """
        Remove processes that have been inactive and whose last activity is older than ttl_seconds.
        Returns:
            Number of removed nodes.
        """
        now = datetime.now()
        ttl = timedelta(seconds=ttl_seconds)
        to_remove = [pid for pid, node in self._processes.items()
                     if (not node.is_active) and (now - node.last_activity_time) > ttl]

        for pid in to_remove:
            self.remove_process(pid)

        return len(to_remove)

    def enforce_max_nodes(self, max_nodes: int = 2000) -> int:
        """
        Reduce the number of processes to be under max_nodes. Removes nodes starting from the
        least recently active (oldest last_activity_time) or inactive ones (LRU-like).
        Returns:
            Number of removed nodes.
        """
        total = len(self._processes)
        if total <= max_nodes:
            return 0

        # Build min-heap by last_activity_time (oldest first)
        heap = [(node.last_activity_time.timestamp(), pid) for pid, node in self._processes.items()]
        heapq.heapify(heap)

        removed = 0
        while len(self._processes) > max_nodes and heap:
            _, pid = heapq.heappop(heap)
            # double-check node still exists (heap may contain stale entries)
            if pid in self._processes:
                self.remove_process(pid)
                removed += 1

        return removed

    def shrink_operation_buffers(self, new_maxlen: int = 100) -> int:
        """
        For every ProcessNode in the tree, convert the deque(maxlen=...) structures inside
        to a smaller maxlen, keeping the last N events.
        Returns:
            Number of nodes updated.
        """
        updated = 0
        for node in self._processes.values():
            # file_operations
            if getattr(node.file_operations, "maxlen", None) and node.file_operations.maxlen and node.file_operations.maxlen > new_maxlen:
                node.file_operations = deque(list(node.file_operations)[-new_maxlen:], maxlen=new_maxlen)
                updated += 1
            # registry_operations
            if getattr(node.registry_operations, "maxlen", None) and node.registry_operations.maxlen and node.registry_operations.maxlen > new_maxlen:
                node.registry_operations = deque(list(node.registry_operations)[-new_maxlen:], maxlen=new_maxlen)
                updated += 1
            # network_operations
            if getattr(node.network_operations, "maxlen", None) and node.network_operations.maxlen and node.network_operations.maxlen > new_maxlen:
                node.network_operations = deque(list(node.network_operations)[-new_maxlen:], maxlen=new_maxlen)
                updated += 1
        return updated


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

        # Periodic task reference (will be created in _run_impl)
        self._tree_print_task: Optional[asyncio.Task] = None

    async def _run_impl(self) -> None:
        """Main loop: process monitor events and perform detection"""
        LogManager.get().info("Detection Engine started and listening for monitor events...", source=self.task_name)

        # Start periodic tree printing task
        self._tree_print_task = asyncio.create_task(self._periodic_tree_print())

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

            if provider == FilesystemMonitor.task_name:
                await self._handle_filesystem_event(process_node, activity, details, event)
            elif provider == RegistryMonitor.task_name:
                await self._handle_registry_event(process_node, activity, details, event)
            elif provider == ProcessMonitor.task_name:
                await self._handle_process_event(process_node, activity, details, event)

            # Analyze process behavior
            await self._analyze_process_behavior(process_node)

        except Exception as e:
            LogManager.get().error(f"Error processing event: {e}", source=self.task_name)

    async def _handle_filesystem_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle filesystem monitoring events"""
        process_node.file_operations.append(event)

        if activity == FilesystemMonitor.ActivityTypes.FILE_CREATION:
            process_node.files_created += 1
        elif activity == FilesystemMonitor.ActivityTypes.FILE_DELETION:
            process_node.files_deleted += 1
        elif activity == FilesystemMonitor.ActivityTypes.FILE_MODIFICATION:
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
        if activity == "ProcessCreation":
            # Process started - ensure it's marked as active
            process_node.is_active = True

            # Update parent info from event details if available
            parent_pid = details.get("parent_process_id")
            if parent_pid and parent_pid != process_node.ppid:
                # Update parent PID if event provides better info
                process_node.ppid = parent_pid
                # Re-link to parent in tree
                if parent_pid in self.process_tree._processes:
                    self.process_tree._processes[parent_pid].children.add(process_node.pid)
                else:
                    # Parent not in tree yet, trigger auto-fill
                    self.process_tree._add_parent_chain(parent_pid)
                    if parent_pid in self.process_tree._processes:
                        self.process_tree._processes[parent_pid].children.add(process_node.pid)

            LogManager.get().info(
                f"Process created: {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid})",
                source=self.task_name
            )
        elif activity == "ProcessTermination":
            # Process terminated - mark as inactive
            process_node.is_active = False
            process_node.termination_time = datetime.now()
            LogManager.get().info(
                f"Process terminated: {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )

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

        # Update threat level based on raw score
        self._update_threat_level(process_node)

        # Apply innocence inheritance: "Every child process is as innocent as its parent"
        innocence_multiplier = self._compute_innocence_multiplier(process_node)
        effective_score = process_node.suspicion_score * innocence_multiplier

        LogManager.get().debug(
            f"PID {process_node.pid} ({process_node.name}) - "
            f"Raw Score: {process_node.suspicion_score:.1f}, "
            f"Innocence Multiplier: {innocence_multiplier:.3f}, "
            f"Effective Score: {effective_score:.1f}",
            source=self.task_name
        )

        # Generate alert if effective score exceeds threshold
        if effective_score >= self.thresholds['suspicion_score_alert_threshold']:
            await self._generate_alert(process_node)

    def _compute_innocence_multiplier(self, process_node: ProcessNode, min_multiplier: float = 0.1) -> float:
        """
        Compute an innocence multiplier based on ancestor suspicion scores.
        Implements: "Every child process is as innocent as its parent"

        If ancestors have low suspicion scores (are innocent), the child inherits that innocence,
        reducing its effective suspicion score. If ancestors are suspicious, the child's score
        is not reduced.

        Args:

            process_node: The process node to compute multiplier for
            min_multiplier: Minimum multiplier to prevent complete suppression (default: 0.1)

        Returns:
            float: Multiplier in range [min_multiplier, 1.0]
        """
        ancestors = self.process_tree.get_ancestors(process_node.pid)
        if not ancestors:
            # No ancestors, no inheritance - use full score
            return 1.0

        # Calculate average innocence from ancestors
        # Innocence = inverse of suspicion (100 - score)
        total_innocence = 0.0
        for ancestor in ancestors:
            # Clamp ancestor score to [0, 100]
            anc_score = max(0.0, min(ancestor.suspicion_score, 100.0))
            # Innocence percentage: if score is 0, innocence is 100%; if score is 100, innocence is 0%
            innocence = (100.0 - anc_score) / 100.0
            total_innocence += innocence

        # Average innocence across all ancestors
        avg_innocence = total_innocence / len(ancestors)

        # Multiplier: higher innocence = lower multiplier = lower effective score
        # If ancestors are innocent (avg_innocence high), child gets benefit
        # If ancestors are suspicious (avg_innocence low), multiplier stays near 1.0
        multiplier = 1.0 - (avg_innocence * 0.9)  # Scale down by 90% max to keep some effect

        # Ensure multiplier stays in valid range
        return max(min_multiplier, min(multiplier, 1.0))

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
        # Cancel periodic tree print task if running
        if self._tree_print_task and not self._tree_print_task.done():
            self._tree_print_task.cancel()
            try:
                await self._tree_print_task
            except asyncio.CancelledError:
                pass  # Expected when cancelling

        LogManager.get().info("Detection Engine stopped.", source=self.task_name)

    async def _periodic_tree_print(self) -> None:
        """Periodically print the simple process hierarchy every 5 seconds"""
        while not self.is_stopped():
            try:
                # Print the simple process hierarchy
                tree_str = self.process_tree.print_simple_hierarchy()
                LogManager.get().info(f"Process Hierarchy:\n{tree_str}", source=self.task_name)

                # Wait 5 seconds before next print
                await self.sleep(5)
            except Exception as e:
                LogManager.get().error(f"Error in periodic tree print: {e}", source=self.task_name)
                await self.sleep(5)  # Wait before retrying
