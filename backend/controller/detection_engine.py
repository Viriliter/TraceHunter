"""
Detection Engine - Core component for analyzing events and detecting malicious patterns
"""
import asyncio
import heapq
import ntpath
import re
from abc import ABC
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Deque
from dataclasses import dataclass, field
import psutil

from backend.core.redis_state_manager import RedisStateManager
from backend.monitors.filesystem_monitor import FilesystemMonitor
from backend.monitors.registery_monitor import RegistryMonitor
from backend.monitors.process_monitor import ProcessMonitor
from backend.monitors.network_monitor import NetworkMonitor
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType, create_alert_event
from backend.utils.logging import LogManager
from backend.utils.utility import resolve_ppid, resolve_process_start_time
from backend.core.detection_rules import DetectionRule
from backend.core.signature_checker import SignatureChecker
from backend.core.detection_thresholds import (
    THRESHOLDS,
    PATTERNS,
    CONFIDENCE_SCORING
)


@dataclass
class RuleMatch:
    """Represents a triggered rule match"""
    rule: DetectionRule
    timestamp: datetime
    process_id: int
    details: Dict
    related_event_ids: List[str] = field(default_factory=list)


# Maximum suspicion score limit to prevent runaway scores
MAX_SUSPICION_SCORE = 300.0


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
    is_active: bool = True
    termination_time: Optional[datetime] = None

    # Event tracking
    file_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))
    process_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))
    registry_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))
    network_operations: Deque[Event] = field(default_factory=lambda: deque(maxlen=1000))

    # Statistics for detection
    files_created: int = 0
    files_deleted: int = 0
    files_modified: int = 0
    files_renamed: int = 0
    high_entropy_files: int = 0
    directories_accessed: Set[str] = field(default_factory=set)
    file_extensions_modified: Set[str] = field(default_factory=set)
    total_bytes_written: int = 0

    # Process-specific tracking
    command_line: Optional[str] = None
    is_signed: Optional[bool] = None  # None until the signature has been checked
    signature_requested: bool = False
    has_shadow_copy_deletion: bool = False
    has_ransom_note_created: bool = False
    network_uploads_bytes: int = 0
    external_ips_contacted: Set[str] = field(default_factory=set)

    # Module loading tracking
    loaded_modules: Set[str] = field(default_factory=set)
    crypto_libraries_loaded: Set[str] = field(default_factory=set)
    unsigned_modules_count: int = 0
    suspicious_location_modules: Set[str] = field(default_factory=set)

    # Sysmon-specific fields
    process_hash: Optional[str] = None  # SHA256 hash from Sysmon Event ID 1
    integrity_level: Optional[str] = None  # e.g., "Medium", "High", "System"
    parent_command_line: Optional[str] = None  # Parent process command line
    user: Optional[str] = None  # User context (Domain\Username)
    parent_image: Optional[str] = None  # Full path to parent executable

    # Module hashes for tracking (module_path -> hash)
    module_hashes: Dict[str, str] = field(default_factory=dict)

    # Signature status tracking
    signature_status: Optional[str] = None  # "Valid", "Invalid", "Unavailable"
    signature: Optional[str] = None  # Signer name

    # Advanced behavioral flags
    has_elevated_privileges: bool = False  # Integrity level = High or System
    spawned_from_suspicious_parent: bool = False  # Parent is suspicious
    uses_obfuscated_command_line: bool = False  # Command line has obfuscation

    # Scoring
    suspicion_score: float = 0.0
    threat_level: str = "Low"
    matched_rules: List[RuleMatch] = field(default_factory=list)

    # Alert tracking
    alert_generated: bool = False  # Track if an alert was generated for this process
    alert_threat_level: Optional[str] = None  # Store the threat level when alert was generated

    # Child behavior tracking for parent process detection
    # Tracks what suspicious behaviors children exhibited
    # Format: {behavior_category: {child_pid: count}}
    children_behavior_patterns: Dict[str, Dict[int, int]] = field(default_factory=dict)
    # Total count of suspicious children
    suspicious_children_count: int = 0
    # Unique suspicious children PIDs
    suspicious_children_pids: Set[int] = field(default_factory=set)

    # Temporal tracking
    last_activity_time: datetime = field(default_factory=datetime.now)
    activity_window_start: datetime = field(default_factory=datetime.now)

    # File operation rate tracking
    file_write_timestamps: Deque[datetime] = field(default_factory=lambda: deque(maxlen=200))


class ProcessTree:
    """Maintains parent-child hierarchy of processes"""

    def __init__(self):
        self._processes: Dict[int, ProcessNode] = {}
        self._orphaned_pids: Set[int] = set()

    def add_process(self, pid: int, ppid: Optional[int], name: str, path: Optional[str] = None, auto_fill_parents: bool = True,
                    is_creation: bool = False) -> ProcessNode:
        """Add or update a process in the tree

        Args:
            pid: Process ID
            ppid: Parent Process ID
            name: Process name
            path: Process executable path
            auto_fill_parents: If True, automatically add missing parent processes from system
            is_creation: True if the process was just started
        """
        existing = self._processes.get(pid)
        if existing:
            if not self._is_reused_pid(existing, name, is_creation):
                if existing.path is None:
                    existing.path = path
                return existing
            # Windows gave the PID to a new process, which must not inherit the old one's score
            LogManager.get().debug(
                f"PID {pid} was reused: {existing.name} -> {name}", source="ProcessTree")
            self.remove_process(pid)
            self._orphaned_pids.discard(pid)

        node = ProcessNode(
            pid=pid,
            ppid=ppid,
            name=name,
            path=path,
            creation_time=datetime.now()
        )

        self._processes[pid] = node

        # Autofill parent chain if enabled
        if auto_fill_parents and ppid and ppid not in self._processes:
            self.add_parent_chain(ppid)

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

    @staticmethod
    def _is_reused_pid(node: ProcessNode, name: str, is_creation: bool) -> bool:
        """Check if an event comes from a newer process than the tracked one with the same PID"""
        same_name = not name or not node.name or name.lower() == node.name.lower() \
            or "unknown" in (name.lower(), node.name.lower())
        if same_name and not is_creation:
            return False

        started = resolve_process_start_time(node.pid)
        if started is not None:
            # The tracked process was first seen before the current one existed
            return started > node.creation_time + timedelta(seconds=1)

        # The process already exited, so only the event itself can tell
        return not same_name or not node.is_active

    def add_parent_chain(self, pid: int, max_depth: int = 10) -> None:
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
                self.add_parent_chain(parent_pid, max_depth - 1)

            # Link to parent after recursion
            if parent_pid and parent_pid in self._processes:
                self._processes[parent_pid].children.add(pid)
                self._orphaned_pids.discard(pid)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process doesn't exist or can't be accessed
            pass

    def get_all_processes(self) -> dict[int, ProcessNode]:
        """Get all processes in the tree"""
        return self._processes

    def get_process(self, pid: int) -> Optional[ProcessNode]:
        """Get the process node by PID"""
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
        """Get the parent process node"""
        node = self._processes.get(pid)
        if node and node.ppid:
            parent = self._processes.get(node.ppid)
            if parent:
                return parent
            # Parent not in tree - try to add it
            try:
                self.add_parent_chain(node.ppid, max_depth=3)
                return self._processes.get(node.ppid)
            except Exception:
                pass
        return None

    def get_ancestors(self, pid: int) -> List[ProcessNode]:
        """Get all ancestors up to the root process"""
        ancestors = []
        visited = set()  # Prevent infinite loops
        current = self.get_parent(pid)
        while current and current.pid not in visited:
            visited.add(current.pid)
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

    def _print_node_recursive(
        self,
        node: ProcessNode,
        output_lines: List[str],
        prefix: str = "",
        is_last: bool = True,
        show_stats: bool = False,
        show_system_helpers: bool = True
    ):
        """
        Recursively print a node and its children using tree-style connectors.

        Args:
            node: ProcessNode to print
            output_lines: List to append output lines to
            prefix: String prefix for indentation
            is_last: Whether this is the last child at this level
            show_stats: If True, includes additional statistics
            show_system_helpers: If False, filters out system helper processes
        """
        # System helper processes to optionally filter out
        SYSTEM_HELPERS = {"conhost.exe", "openconsole.exe", "csrss.exe", "openconsole.ex"}

        # Filter system helpers if requested (case-insensitive)
        if not show_system_helpers and node.name.lower() in SYSTEM_HELPERS:
            return

        # Build process info line with name, PID, status, and suspicion score
        status = "ACTIVE" if node.is_active else "INACTIVE"
        process_info = f"{node.name} (PID: {node.pid} PPID:{node.ppid}) [{status}] [Score: {node.suspicion_score:.2f}]"

        # Add additional statistics if requested
        if show_stats:
            stats_parts = []
            if node.threat_level != "Low":
                stats_parts.append(f"Threat: {node.threat_level}")
            if node.files_created > 0 or node.files_deleted > 0 or node.files_modified > 0:
                stats_parts.append(f"Files: +{node.files_created}/-{node.files_deleted}/~{node.files_modified}")
            if node.high_entropy_files > 0:
                stats_parts.append(f"HighEntropy: {node.high_entropy_files}")

            if stats_parts:
                process_info += f" [{', '.join(stats_parts)}]"

        # Format with tree-style connectors
        connector = "└── " if is_last else "├── "
        output_lines.append(f"{prefix}{connector}{process_info}")
        child_prefix = prefix + ("    " if is_last else "│   ")

        # Get and sort children
        children = self.get_children(node.pid)
        children.sort(key=lambda n: n.pid)

        # Print children recursively
        for i, child in enumerate(children):
            is_last_child = (i == len(children) - 1)
            self._print_node_recursive(
                child,
                output_lines,
                prefix=child_prefix,
                is_last=is_last_child,
                show_stats=show_stats,
                show_system_helpers=show_system_helpers
            )

    def _print_node(self, node: ProcessNode, prefix: str, is_last: bool, output_lines: List[str], show_stats: bool):
        """
        Recursively print a node and its children using tree-style connectors.
        """
        self._print_node_recursive(
            node=node,
            output_lines=output_lines,
            prefix=prefix,
            is_last=is_last,
            show_stats=show_stats,
            show_system_helpers=True
        )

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
        parent-process (PID:xxxx) [ACTIVE] [Score: xx.xx]
            process-1.exe (PID:xxxx) [INACTIVE] [Score: xx.xx]
            process-2.exe (PID:xxxx) [ACTIVE] [Score: xx.xx]
                child-process-1.exe (PID:xxxx) [ACTIVE] [Score: xx.xx]
            child-process-3.exe (PID:xxxx) [INACTIVE] [Score: xx.xx]

        Args:
            show_system_helpers: If True, includes system helper processes like conhost.exe

        Returns:
            String representation of the process hierarchy
        """
        output_lines = []

        # Find all root processes (processes with no parent or parent not in tree)
        root_processes = []
        for pid, node in self._processes.items():
            if node.ppid is None or node.ppid not in self._processes:
                root_processes.append(node)

        if not root_processes:
            return "No processes in tree."

        # Sort by PID for consistent output
        root_processes.sort(key=lambda n: n.pid)

        # Print each root tree using the unified recursive function
        for root in root_processes:
            self._print_node_recursive(
                node=root,
                output_lines=output_lines,
                prefix="",
                is_last=True,
                show_stats=False,
                show_system_helpers=show_system_helpers
            )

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
            # process_operations
            if getattr(node.process_operations, "maxlen", None) and node.process_operations.maxlen and node.process_operations.maxlen > new_maxlen:
                node.process_operations = deque(list(node.process_operations)[-new_maxlen:], maxlen=new_maxlen)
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

    @staticmethod
    def serialize_datetime(dt) -> Optional[str]:
        """
        Safely serialize a datetime object to ISO format string.

        Args:
            dt: datetime object, string, or None

        Returns:
            ISO format string or None
        """
        if dt is None:
            return None
        if isinstance(dt, str):
            return dt  # Already a string
        if isinstance(dt, datetime):
            return dt.isoformat()
        return str(dt)  # Fallback for other types

    @staticmethod
    def _serialize_node(node: ProcessNode, include_events: bool = False) -> Dict:
        """
        Serialize a single ProcessNode to a JSON-compatible dictionary.

        Args:
            node: ProcessNode to serialize
            include_events: If True, includes detailed event information (can be large)

        Returns:
            Dictionary representation of the node
        """
        # Determine if this process is dismissed (by PID or path)
        dismissed_flag = False
        try:
            dismissed_pids = RedisStateManager.get().get_set("dismissed:pids")
            dismissed_paths = RedisStateManager.get().get_set("dismissed:paths")
            path_normalized = str(node.path).lower() if node.path else ""

            if node.pid in dismissed_pids:
                dismissed_flag = True
            elif path_normalized and path_normalized in dismissed_paths:
                dismissed_flag = True
        except Exception:
            dismissed_flag = False

        serialized = {
            "pid": node.pid,
            "ppid": node.ppid,
            "name": node.name,
            "path": node.path,
            "creation_time": ProcessTree.serialize_datetime(node.creation_time),
            "is_active": node.is_active,
            "termination_time": ProcessTree.serialize_datetime(node.termination_time),
            # Dismissal state (for UI labeling)
            "dismissed": dismissed_flag,

            # Statistics
            "statistics": {
                "files_created": node.files_created,
                "files_deleted": node.files_deleted,
                "files_modified": node.files_modified,
                "files_renamed": node.files_renamed,
                "high_entropy_files": node.high_entropy_files,
                "total_bytes_written": node.total_bytes_written,
                "network_uploads_bytes": node.network_uploads_bytes,
                "unsigned_modules_count": node.unsigned_modules_count,
            },

            # Collections (convert sets to lists for JSON)
            "children": list(node.children),
            "directories_accessed": list(node.directories_accessed),
            "file_extensions_modified": list(node.file_extensions_modified),
            "external_ips_contacted": list(node.external_ips_contacted),
            "loaded_modules": list(node.loaded_modules),
            "crypto_libraries_loaded": list(node.crypto_libraries_loaded),
            "suspicious_location_modules": list(node.suspicious_location_modules),

            # Process details
            "process_details": {
                "command_line": node.command_line,
                "is_signed": node.is_signed,
                "process_hash": node.process_hash,
                "integrity_level": node.integrity_level,
                "parent_command_line": node.parent_command_line,
                "user": node.user,
                "parent_image": node.parent_image,
                "signature_status": node.signature_status,
                "signature": node.signature,
            },

            # Behavioral flags
            "behavioral_flags": {
                "has_shadow_copy_deletion": node.has_shadow_copy_deletion,
                "has_ransom_note_created": node.has_ransom_note_created,
                "has_elevated_privileges": node.has_elevated_privileges,
                "spawned_from_suspicious_parent": node.spawned_from_suspicious_parent,
                "uses_obfuscated_command_line": node.uses_obfuscated_command_line,
            },

            # Threat assessment
            "threat_assessment": {
                "suspicion_score": node.suspicion_score,
                "threat_level": node.threat_level,
                "matched_rules": [
                    {
                        "rule_id": match.rule.rule_id,
                        "rule_name": match.rule.name,
                        "category": match.rule.category.value,
                        "confidence": match.rule.confidence.value,
                        "score": match.rule.score,
                        "timestamp": ProcessTree.serialize_datetime(match.timestamp),
                        "details": match.details,
                    }
                    for match in node.matched_rules
                ],
            },

            # Module hashes
            "module_hashes": node.module_hashes,

            # Temporal tracking
            "temporal": {
                "last_activity_time": ProcessTree.serialize_datetime(node.last_activity_time),
                "activity_window_start": ProcessTree.serialize_datetime(node.activity_window_start),
                "file_write_rate": len(node.file_write_timestamps),
            },
        }

        # Optionally include detailed event information
        if include_events:
            serialized["events"] = {
                "file_operations_count": len(node.file_operations),
                "process_operations_count": len(node.process_operations),
                "registry_operations_count": len(node.registry_operations),
                "network_operations_count": len(node.network_operations),
                # Include last few events as samples
                "recent_file_operations": [
                    {
                        "event_id": event.get_id(),
                        "timestamp": ProcessTree.serialize_datetime(event.metadata.timestamp),
                        "activity": event.get_payload().get("activity"),
                        "details": event.get_payload().get("details", {}),
                    }
                    for event in list(node.file_operations)[-10:]  # Last 10 events
                ],
            }

        return serialized

    def to_json(self, include_events: bool = False, pretty: bool = True) -> str:
        """
        Serialize the entire process tree to JSON format.

        Args:
            include_events: If True, includes detailed event information (warning: can be large)
            pretty: If True, formats JSON with indentation for readability

        Returns:
            JSON string representation of the process tree
        """
        import json

        tree_data = {
            "metadata": {
                "total_processes": len(self._processes),
                "orphaned_processes": len(self._orphaned_pids),
                "timestamp": datetime.now().isoformat(),
            },
            "statistics": self.get_tree_statistics(),
            "processes": {
                str(pid): ProcessTree._serialize_node(node, include_events)
                for pid, node in self._processes.items()
            },
            "orphaned_pids": list(self._orphaned_pids),
        }

        if pretty:
            return json.dumps(tree_data, indent=2, ensure_ascii=False)
        else:
            return json.dumps(tree_data, ensure_ascii=False)

    def to_dict(self, include_events: bool = False) -> Dict:
        """
        Serialize the entire process tree to a dictionary (JSON-compatible).

        Args:
            include_events: If True, includes detailed event information

        Returns:
            Dictionary representation of the process tree
        """
        tree_data = {
            "metadata": {
                "total_processes": len(self._processes),
                "orphaned_processes": len(self._orphaned_pids),
                "timestamp": datetime.now().isoformat(),
            },
            "statistics": self.get_tree_statistics(),
            "processes": {
                str(pid): ProcessTree._serialize_node(node, include_events)
                for pid, node in self._processes.items()
            },
            "orphaned_pids": list(self._orphaned_pids),
        }

        return tree_data

    def export_subtree_json(self, root_pid: int, include_events: bool = False, pretty: bool = True) -> str:
        """
        Export a subtree starting from a specific process as JSON.

        Args:
            root_pid: Root process PID to start from
            include_events: If True, includes detailed event information
            pretty: If True, formats JSON with indentation

        Returns:
            JSON string representation of the subtree, or None if root not found
        """
        import json

        root_node = self.get_process(root_pid)
        if not root_node:
            return json.dumps({"error": f"Process {root_pid} not found"}, indent=2)

        # Get all descendants
        descendants = self.get_descendants(root_pid)
        all_nodes = [root_node] + descendants

        subtree_data = {
            "metadata": {
                "root_pid": root_pid,
                "root_name": root_node.name,
                "total_processes": len(all_nodes),
                "timestamp": datetime.now().isoformat(),
            },
            "processes": {
                str(node.pid): ProcessTree._serialize_node(node, include_events)
                for node in all_nodes
            },
        }

        if pretty:
            return json.dumps(subtree_data, indent=2, ensure_ascii=False)
        else:
            return json.dumps(subtree_data, ensure_ascii=False)


class DetectionEngine(BaseTask, ABC):
    """Main detection engine that analyzes events and detects malicious patterns"""

    task_name = "DetectionEngine"

    def __init__(self, broker):
        super().__init__(broker)
        self.process_tree = ProcessTree()

        # Initialize detection rules
        self._rules = DetectionEngine._initialize_detection_rules()

        # Load thresholds and patterns from centralized configuration
        self.thresholds = THRESHOLDS
        self.patterns = PATTERNS
        self.confidence_scoring = CONFIDENCE_SCORING

        self._signature_checker = SignatureChecker()

        # Activity pattern tracking
        self._recent_activities: Dict[int, List[datetime]] = defaultdict(list)

        # Periodic task reference
        self._tree_print_task: Optional[asyncio.Task] = None

    # ============================================================================
    # INITIALIZATION & CONFIGURATION
    # ============================================================================

    @staticmethod
    def _initialize_detection_rules() -> Dict[str, DetectionRule]:
        """Initialize all detection rules based on DetectionRule enum"""
        rules = {}

        # Map rule keys to enum members
        # Critical Rules – Core Encryption & Sabotage
        rules['rapid_file_encryption'] = DetectionRule.RAPID_FILE_ENCRYPTION
        rules['pre_encryption_exfiltration'] = DetectionRule.PRE_ENCRYPTION_EXFILTRATION

        # High Severity – Pre-Encryption Preparation & Sabotage
        rules['recovery_system_tampering'] = DetectionRule.RECOVERY_SYSTEM_TAMPERING
        rules['dropper_payload_execution'] = DetectionRule.DROPPER_PAYLOAD_EXECUTION

        # High Severity – Defense Evasion & Stealth
        rules['process_identity_spoofing'] = DetectionRule.PROCESS_IDENTITY_SPOOFING

        # High Severity – Discovery & Lateral Movement
        rules['network_share_enumeration'] = DetectionRule.NETWORK_SHARE_ENUMERATION

        # High Severity – C2 & Malicious Networking Behavior
        rules['malicious_c2_traffic'] = DetectionRule.MALICIOUS_C2_TRAFFIC
        rules['multiport_probing_activity'] = DetectionRule.MULTIPORT_PROBING_ACTIVITY
        rules['repeated_beacon_traffic'] = DetectionRule.REPEATED_BEACON_TRAFFIC
        rules['mass_data_exfiltration'] = DetectionRule.MASS_DATA_EXFILTRATION
        rules['tor_connection_activity'] = DetectionRule.TOR_CONNECTION_ACTIVITY

        # High Severity – Impact & Extortion Signals
        rules['ransom_note_creation'] = DetectionRule.RANSOM_NOTE_CREATION
        rules['desktop_wallpaper_modification'] = DetectionRule.DESKTOP_WALLPAPER_MODIFICATION

        # Medium-High Severity – LOTL & Recon
        rules['lotl_tool_abuse'] = DetectionRule.LOTL_TOOL_ABUSE
        rules['filesystem_recon_activity'] = DetectionRule.FILESYSTEM_RECON_ACTIVITY

        # Medium Severity – Anti-Forensics
        rules['file_timestamp_tampering'] = DetectionRule.FILE_TIMESTAMP_TAMPERING

        # Low Severity – Suspicious but Not Definitive
        rules['unsigned_child_process_spawn'] = DetectionRule.UNSIGNED_CHILD_PROCESS_SPAWN
        rules['suspicious_external_connection'] = DetectionRule.SUSPICIOUS_EXTERNAL_CONNECTION


        return rules

    # ============================================================================
    # MAIN EVENT LOOP & PROCESSING
    # ============================================================================

    async def _run_impl(self) -> None:
        """Main loop: process monitor events and perform detection"""
        LogManager.get().info("Detection Engine started and listening for monitor events...", source=self.task_name)

        # Start the periodic tree printing task
        #self._tree_print_task = asyncio.create_task(self._periodic_tree_print())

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

            # Suppress processing if the user dismissed this PID or executable path
            try:
                dismissed_pids = RedisStateManager.get().get_set("dismissed:pids")
                dismissed_paths = RedisStateManager.get().get_set("dismissed:paths")
                path_normalized = str(process_path).lower() if process_path else ""

                if process_id in dismissed_pids or (path_normalized and path_normalized in dismissed_paths):
                    LogManager.get().trace(
                        f"Skipping dismissed entity: pid={process_id}, path={process_path}",
                        source=self.task_name
                    )
                    return
            except Exception:
                # Proceed normally on any unexpected error in dismissal check
                pass

            # Log received events for debugging
            LogManager.get().trace(
                f"Processing event: provider={event.get_provider()}, activity={activity}, "
                f"process={process_name} (PID: {process_id})",
                source=self.task_name
            )

            # Ensure the process is tracked in the tree
            # First try to get PPID from event details (Sysmon preserves this even after termination)
            ppid = details.get("parent_process_id")
            if not ppid:
                # Fallback to psutil (only works if process is still running)
                ppid = resolve_ppid(process_id)

            process_node = self.process_tree.add_process(
                pid=process_id,
                ppid=ppid,
                name=process_name,
                path=process_path,
                is_creation=(event.get_provider() == ProcessMonitor.task_name
                             and activity == ProcessMonitor.ActivityTypes.PROCESS_CREATION)
            )
            self._request_signature_check(process_node)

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
            elif provider == "NetworkMonitor":
                await self._handle_network_event(process_node, activity, details, event)
            elif provider == "IOMonitor":
                await self._handle_io_event(process_node, activity, details, event)
            else:
                LogManager.get().trace(
                    f"Unhandled provider: {provider} (activity: {activity})",
                    source=self.task_name
                )

            # Apply correlation rules and analyze behavior
            await self._apply_correlation_rules(process_node)

            # Update the threat level and generate alerts if needed
            await self._evaluate_and_alert(process_node)

        except Exception as e:
            LogManager.get().error(f"Error processing event: {e}", source=self.task_name)

    def _request_signature_check(self, process_node: ProcessNode) -> None:
        """Look up once, in the background, whether a process's executable is signed"""
        if process_node.signature_requested or process_node.is_signed is not None or not process_node.path:
            return

        def store_result(signed: bool) -> None:
            process_node.is_signed = signed

        process_node.signature_requested = self._signature_checker.request(process_node.path, store_result)

    # ============================================================================
    # EVENT HANDLERS (by event type)
    # ============================================================================

    async def _handle_filesystem_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle filesystem monitoring events"""
        process_node.file_operations.append(event)

        if activity == FilesystemMonitor.ActivityTypes.FILE_CREATION:
            process_node.files_created += 1
            process_node.file_write_timestamps.append(datetime.now())

            # Track file extension
            file_path = details.get("file_path", "")
            if file_path and '.' in file_path:
                ext = '.' + file_path.rsplit('.', 1)[-1].lower()  # Add dot prefix for comparison
                process_node.file_extensions_modified.add(ext)

                # Check for ransomware extensions (case-insensitive using centralized patterns)
                # PATTERNS.suspicious_new_extensions contains extensions like '.encrypted', '.locked', etc.
                if ext in PATTERNS.suspicious_new_extensions:
                    process_node.suspicion_score += 15.0
                    LogManager.get().warning(
                        f"Ransomware extension detected: {file_path} by {process_node.name} (PID: {process_node.pid})",
                        source=self.task_name
                    )

                    # Propagate suspicion to the parent process (ransomware often uses child processes)
                    # The parent is likely the ransomware launcher/orchestrator
                    self._propagate_score_to_ancestors(process_node, 10.0, f"Child created ransomware file: {ext}")

        elif activity == FilesystemMonitor.ActivityTypes.FILE_DELETION:
            process_node.files_deleted += 1

        elif activity == FilesystemMonitor.ActivityTypes.FILE_MODIFICATION:
            process_node.files_modified += 1
            process_node.file_write_timestamps.append(datetime.now())
            _, ext = ntpath.splitext(details.get("file_path") or "")
            if ext:
                process_node.file_extensions_modified.add(ext.lower())

        elif activity == "FileRenameExtensionChange":
            process_node.files_renamed += 1

        elif activity == "DirectoryAccess":
            dir_path = details.get("directory_path", "")
            if dir_path:
                process_node.directories_accessed.add(dir_path)

        elif activity == "BytesWritten":
            bytes_written = details.get("total_bytes_written", 0)
            process_node.total_bytes_written += bytes_written

        elif activity == "ShadowCopyDeleted":
            process_node.has_shadow_copy_deletion = True
            process_node.suspicion_score += 25.0
            LogManager.get().warning(
                f"Shadow copy deletion detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )
            # Shadow copy deletion is a strong ransomware indicator - propagate to parents
            self._propagate_score_to_ancestors(process_node, 20.0, "Child deleted shadow copies")

        elif activity == "RansomNoteCreated":
            process_node.has_ransom_note_created = True
            process_node.suspicion_score += 30.0
            LogManager.get().warning(
                f"Ransom note creation detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )
            # Ransom note is a critical ransomware indicator - propagate heavily to parents
            self._propagate_score_to_ancestors(process_node, 25.0, "Child created ransom note")

        # Check for high-entropy files and add an immediate suspicion score
        entropy = details.get("entropy", -1)
        if isinstance(entropy, (int, float)) and entropy > self.thresholds.high_entropy_threshold:
            process_node.high_entropy_files += 1
            # Add a suspicion score for each high-entropy file
            process_node.suspicion_score += 2.5

            # Extra score if we're seeing a pattern (multiple high-entropy files)
            if process_node.high_entropy_files >= 3:
                process_node.suspicion_score += 5.0

            if process_node.high_entropy_files >= 5:
                LogManager.get().warning(
                    f"Multiple high-entropy files detected: {process_node.high_entropy_files} files by {process_node.name} (PID: {process_node.pid})",
                    source=self.task_name
                )
                # Multiple high-entropy files indicate encryption - propagate to parents
                self._propagate_score_to_ancestors(process_node, 8.0, f"Child created {process_node.high_entropy_files} high-entropy files")

    async def _handle_registry_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle registry monitoring events"""
        process_node.registry_operations.append(event)

        # Check for registry persistence mechanisms
        target_object = details.get("target_object", "")

        # Check for Run key modifications (persistence mechanism)
        persistence_keys = [
            r"CurrentVersion\Run",
            r"CurrentVersion\RunOnce",
            r"CurrentVersion\RunServices",
            r"CurrentVersion\RunServicesOnce"
        ]

        if any(key in target_object for key in persistence_keys):
            process_node.suspicion_score += 20.0
            LogManager.get().warning(
                f"Registry persistence detected: {process_node.name} (PID: {process_node.pid}) modified {target_object}",
                source=self.task_name
            )
            # Propagate to parents - persistence is a strong malware indicator
            self._propagate_score_to_ancestors(process_node, 15.0, "Child modified registry persistence keys")

        # Check for wallpaper change
        if "Desktop\\Wallpaper" in target_object or "Control Panel\\Desktop" in target_object:
            process_node.suspicion_score += 15.0
            LogManager.get().warning(
                f"Wallpaper registry modification detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )
            # Propagate to parents - wallpaper change is ransomware behavior
            self._propagate_score_to_ancestors(process_node, 12.0, "Child modified desktop wallpaper")

        # Check for Windows Defender disabling
        defender_keys = [
            r"Windows Defender\Real-Time Protection",
            r"Windows Defender\DisableAntiSpyware",
            r"Windows Defender\DisableAntiVirus"
        ]

        if any(key in target_object for key in defender_keys):
            process_node.suspicion_score += 30.0
            LogManager.get().warning(
                f"Windows Defender tampering detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )
            # Propagate to parents - disabling AV is critical malware behavior
            self._propagate_score_to_ancestors(process_node, 25.0, "Child disabled Windows Defender")

    async def _handle_network_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle network monitoring events from NetworkMonitor"""
        process_node.network_operations.append(event)

        # Extract common network details
        remote_ip = details.get("remote_ip", "Unknown")
        remote_port = details.get("remote_port", 0)
        local_ip = details.get("local_ip", "Unknown")
        local_port = details.get("local_port", 0)
        size = details.get("size", 0)
        suspicious_indicators = details.get("suspicious_indicators", [])
        is_suspicious = details.get("is_suspicious", False)
        connection_count = details.get("connection_count", 0)

        # Track external IPs contacted
        if remote_ip and remote_ip != "Unknown":
            process_node.external_ips_contacted.add(remote_ip)

        # Handle different network activity types
        if activity == NetworkMonitor.ActivityTypes.TCP_CONNECT:
            # TCP connection established
            LogManager.get().trace(
                f"TCP connection: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                source=self.task_name
            )

            # Check for suspicious indicators from NetworkMonitor
            if is_suspicious and suspicious_indicators:
                for indicator in suspicious_indicators:
                    if indicator == "port_scan":
                        process_node.suspicion_score += 20.0
                        LogManager.get().warning(
                            f"Port scanning detected: {process_node.name} (PID: {process_node.pid})",
                            source=self.task_name
                        )
                        # Propagate to parents - port scanning indicates reconnaissance
                        self._propagate_score_to_ancestors(process_node, 15.0, "Child performed port scanning")
                    elif indicator == "high_frequency":
                        process_node.suspicion_score += 15.0
                        LogManager.get().warning(
                            f"High-frequency beaconing detected: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                            source=self.task_name
                        )
                        # Propagate to parents - beaconing indicates C2 communication
                        self._propagate_score_to_ancestors(process_node, 12.0, "Child performed C2 beaconing")
                    elif indicator.startswith("suspicious_port_"):
                        port_num = indicator.split("_")[-1]
                        process_node.suspicion_score += 18.0
                        LogManager.get().warning(
                            f"Connection to suspicious port {port_num}: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                            source=self.task_name
                        )
                        # Propagate to parents - suspicious port usage
                        self._propagate_score_to_ancestors(process_node, 14.0, f"Child connected to suspicious port {port_num}")

            # Check for connections to multiple unique IPs (potential C2 or lateral movement)
            if len(process_node.external_ips_contacted) > 10:
                process_node.suspicion_score += 8.0
                # Propagate to parents - multiple connections indicate scanning/lateral movement
                self._propagate_score_to_ancestors(process_node, 6.0, f"Child connected to {len(process_node.external_ips_contacted)} unique IPs")

        elif activity == NetworkMonitor.ActivityTypes.TCP_SEND:
            # TCP data sent - track for potential exfiltration
            if size > 0:
                process_node.network_uploads_bytes += size

                # Check for large data transfers
                if size > 10_000_000:  # 10 MB in single send
                    process_node.suspicion_score += 12.0
                    LogManager.get().warning(
                        f"Large data transfer: {process_node.name} (PID: {process_node.pid}) sent {size / (1024*1024):.2f} MB to {remote_ip}:{remote_port}",
                        source=self.task_name
                    )
                    # Propagate to parents - large transfer may indicate exfiltration
                    self._propagate_score_to_ancestors(process_node, 10.0, f"Child transferred {size / (1024*1024):.2f} MB")

                # Check for data exfiltration pattern (large cumulative uploads)
                total_mb = process_node.network_uploads_bytes / (1024 * 1024)
                if total_mb > 100:  # More than 100 MB total
                    process_node.suspicion_score += 15.0
                    LogManager.get().warning(
                        f"Potential data exfiltration: {process_node.name} (PID: {process_node.pid}) uploaded {total_mb:.2f} MB total",
                        source=self.task_name
                    )
                    # Propagate to parents - cumulative exfiltration is critical
                    self._propagate_score_to_ancestors(process_node, 12.0, f"Child exfiltrated {total_mb:.2f} MB total")

        elif activity == NetworkMonitor.ActivityTypes.UDP_SEND:
            # UDP send - less common for ransomware but can be used for DNS exfiltration
            if size > 0:
                process_node.network_uploads_bytes += size

            # Check for unusual UDP traffic patterns
            if remote_port == 53 and size > 512:  # Large DNS queries (potential DNS tunneling)
                process_node.suspicion_score += 10.0
                LogManager.get().warning(
                    f"Potential DNS tunneling: {process_node.name} (PID: {process_node.pid}) large UDP to port 53",
                    source=self.task_name
                )
                # Propagate to parents - DNS tunneling indicates data exfiltration
                self._propagate_score_to_ancestors(process_node, 8.0, "Child used DNS tunneling")

        elif activity == NetworkMonitor.ActivityTypes.TCP_DISCONNECT:
            # TCP disconnection - log for forensics
            LogManager.get().trace(
                f"TCP disconnect: {process_node.name} (PID: {process_node.pid}) from {remote_ip}:{remote_port}",
                source=self.task_name
            )

        # Check for Tor connections (ports 9001, 9050, 9051)
        tor_ports = {9001, 9050, 9051}
        if remote_port in tor_ports:
            process_node.suspicion_score += 25.0
            LogManager.get().warning(
                f"Tor network connection detected: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                source=self.task_name
            )
            # Propagate to parents - Tor usage indicates anonymization attempt
            self._propagate_score_to_ancestors(process_node, 20.0, "Child used Tor network")

        # Check for connections from unsigned/suspicious processes
        if process_node.is_signed is False and is_suspicious:
            process_node.suspicion_score += 10.0
            LogManager.get().warning(
                f"Unsigned process with suspicious network activity: {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )
            # Propagate to parents - unsigned process with network activity
            self._propagate_score_to_ancestors(process_node, 8.0, "Child is unsigned with suspicious network activity")

    async def _handle_io_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle I/O monitoring events (file and registry)"""
        # For now, treat I/O events as file events (can be refined later)
        if activity.startswith("IO"):
            # Extract operation type
            operation = details.get("operation", "")
            if operation == "Write":
                process_node.total_bytes_written += details.get("bytes_transferred", 0)
        else:
            await self._handle_filesystem_event(process_node, activity, details, event)

    async def _handle_process_event(self, process_node: ProcessNode, activity: str, details: dict, event: Event) -> None:
        """Handle process monitoring events"""
        if activity == ProcessMonitor.ActivityTypes.PROCESS_CREATION:
            process_node.is_active = True

            # Extract the command line if available
            command_line = details.get("command_line")
            if command_line:
                process_node.command_line = command_line

                # Check for command line obfuscation
                if DetectionEngine._is_obfuscated_command_line(command_line):
                    process_node.uses_obfuscated_command_line = True
                    process_node.suspicion_score += 15.0
                    # Propagate to parents - obfuscated commands indicate malicious intent
                    self._propagate_score_to_ancestors(process_node, 12.0, "Child used obfuscated command line")

                # Check for .NET crypto API usage in PowerShell command lines
                # This detects fileless encryption that doesn't load external crypto DLLs
                if process_node.name and 'powershell' in process_node.name.lower():
                    cmd_lower = command_line.lower()
                    crypto_patterns_found = []

                    for pattern in self.patterns.dotnet_crypto_api_patterns:
                        if pattern in cmd_lower:
                            crypto_patterns_found.append(pattern)

                    if crypto_patterns_found:
                        # Mark as crypto library usage (even though no DLL was loaded)
                        for pattern in crypto_patterns_found:
                            process_node.crypto_libraries_loaded.add(f".NET:{pattern}")

                        # Add suspicion score for crypto API usage
                        crypto_score = min(len(crypto_patterns_found) * 8.0, 30.0)  # Cap at 30
                        process_node.suspicion_score += crypto_score

                        LogManager.get().warning(
                            f".NET crypto API usage detected in PowerShell: {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid}) - "
                            f"Patterns: {', '.join(crypto_patterns_found[:3])} (Score: +{crypto_score})",
                            source=self.task_name
                        )

                        # Propagate to parents - crypto API usage indicates encryption
                        # Use higher multiplier (0.85) since crypto is critical behavior
                        LogManager.get().debug(
                            f"Attempting to propagate {crypto_score * 0.85:.1f} points from {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid})",
                            source=self.task_name
                        )
                        self._propagate_score_to_ancestors(
                            process_node,
                            crypto_score * 0.85,
                            f"Child used .NET crypto APIs: {', '.join(crypto_patterns_found[:2])}"
                        )

            # Extract Sysmon-specific fields from Sysmon Event ID 1
            if "hashes" in details:
                # Extract SHA256 hash from hashes string (format: "SHA256=...")
                hashes_str = details.get("hashes", "")
                if "SHA256=" in hashes_str:
                    process_node.process_hash = hashes_str.split("SHA256=")[-1].split(",")[0].strip()

            # Integrity level from Sysmon
            if "integrity_level" in details:
                process_node.integrity_level = details.get("integrity_level")
                # Check for elevated privileges
                if process_node.integrity_level in ["High", "System"]:
                    process_node.has_elevated_privileges = True
                    LogManager.get().warning(
                        f"Process with elevated privileges: {process_node.name} (PID: {process_node.pid}, Level: {process_node.integrity_level})",
                        source=self.task_name
                    )

            # Parent process information
            if "parent_command_line" in details:
                process_node.parent_command_line = details.get("parent_command_line")

            if "parent_image" in details:
                process_node.parent_image = details.get("parent_image")

                # Check if spawned from the suspicious parent
                parent = self.process_tree.get_parent(process_node.pid)
                if parent and parent.suspicion_score > 50:
                    process_node.spawned_from_suspicious_parent = True
                    process_node.suspicion_score += 20.0
                    # Propagate back to parent - child inherits parent's suspicion
                    self._propagate_score_to_ancestors(process_node, 15.0, "Child spawned from suspicious parent")

            # User context
            if "user" in details:
                process_node.user = details.get("user")

            # Update parent info from event details if available
            parent_pid = details.get("parent_process_id")
            if parent_pid and parent_pid != process_node.ppid:
                # Update parent PID if event provides better info
                process_node.ppid = parent_pid
                # Re-link to parent in the tree
                if parent_pid in self.process_tree.get_all_processes():
                    self.process_tree.get_process(parent_pid).children.add(process_node.pid)
                else:
                    self.process_tree.add_parent_chain(parent_pid)
                    if parent_pid in self.process_tree.get_all_processes():
                        self.process_tree.get_process(parent_pid).children.add(process_node.pid)

            LogManager.get().debug(
                f"Process created: {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid})",
                source=self.task_name
            )

        elif activity == ProcessMonitor.ActivityTypes.PROCESS_TERMINATION:
            # Process terminated - update process state in the tree
            if process_node:
                process_node.is_active = False
                process_node.termination_time = datetime.now()

                # Extract termination details
                if "utc_time" in details:
                    process_node.termination_time = details.get("utc_time")

                LogManager.get().debug(
                    f"Process terminated: {process_node.name} (PID: {process_node.pid})",
                    source=self.task_name
                )

                # Note: Keep the process in the tree for forensic analysis
                # Don't remove it immediately as it may be necessary for correlation

        elif activity == ProcessMonitor.ActivityTypes.MODULE_LOAD:
            # Module (DLL/EXE) load event from Sysmon Event ID 7
            module_name = details.get("module_name", "").lower()
            module_path = details.get("module_path", "")
            is_signed = details.get("is_signed", False)
            is_crypto_library = details.get("is_crypto_library", False)
            signature_status = details.get("signature_status", "Unknown")
            signature = details.get("signature", "")

            # Log module load event
            process_node.process_operations.append(event)

            # Extract module hash if available
            if "hashes" in details:
                hashes_str = details.get("hashes", "")
                if "SHA256=" in hashes_str:
                    module_hash = hashes_str.split("SHA256=")[-1].split(",")[0].strip()
                    process_node.module_hashes[module_path] = module_hash

            # Track module loading
            process_node.loaded_modules.add(module_path)

            # Track cryptographic libraries
            if is_crypto_library:
                process_node.crypto_libraries_loaded.add(module_name)
                LogManager.get().debug(
                    f"Crypto library loaded: {module_name} by {process_node.name} (PID: {process_node.pid})",
                    source=self.task_name
                )

            # Detect whether a module is suspicious or not
            suspicion_indicators = self._analyze_module_suspicion(
                process_node=process_node,
                module_name=module_name,
                module_path=module_path,
                is_signed=is_signed,
                signature_status=signature_status,
                signature=signature
            )

            if suspicion_indicators["is_suspicious"]:
                process_node.suspicious_location_modules.add(module_path)
                if not is_signed:
                    process_node.unsigned_modules_count += 1

                # Add weighted suspicion score based on indicators
                suspicion_weight = suspicion_indicators["suspicion_weight"]
                process_node.suspicion_score += suspicion_weight

                # Log with detailed reasoning
                LogManager.get().warning(
                    f"Suspicious module loaded: {module_name} by {process_node.name} (PID: {process_node.pid}) - "
                    f"Reasons: {', '.join(suspicion_indicators['reasons'])} (Score: +{suspicion_weight})",
                    source=self.task_name
                )

                # Propagate to parents if significant suspicion weight (crypto + suspicious location)
                if suspicion_weight >= 10.0:
                    self._propagate_score_to_ancestors(
                        process_node,
                        suspicion_weight * 0.5,
                        f"Child loaded suspicious module: {module_name}"
                    )

    # ============================================================================
    # MODULE SUSPICION ANALYSIS
    # ============================================================================

    def _analyze_module_suspicion(
        self,
        process_node: ProcessNode,
        module_name: str,
        module_path: str,
        is_signed: bool,
        signature_status: str,
        signature: str
    ) -> Dict:
        """
        Intelligently analyze if a module load is suspicious based on multiple factors.

        Returns:
            Dict with keys:
                - is_suspicious: bool
                - suspicion_weight: float (0-20)
                - reasons: List[str]
        """
        reasons = []
        suspicion_weight = 0.0

        # Factor 1: Location analysis (weighted)
        location_score = 0.0
        is_temp = 'temp' in module_path.lower() or 'tmp' in module_path.lower()
        is_appdata = 'appdata' in module_path.lower()
        is_downloads = 'downloads' in module_path.lower()
        is_recycle = 'recycle' in module_path.lower() or '$recycle.bin' in module_path.lower()
        is_system_dir = module_path.lower().startswith('c:\\windows\\system32') or module_path.lower().startswith('c:\\windows\\syswow64')
        is_program_files = 'program files' in module_path.lower()

        if is_temp:
            location_score += 8.0
            reasons.append("loaded from TEMP directory")
        if is_appdata and not is_signed:
            location_score += 5.0
            reasons.append("unsigned module from AppData")
        if is_downloads:
            location_score += 7.0
            reasons.append("loaded from Downloads folder")
        if is_recycle:
            location_score += 10.0
            reasons.append("loaded from Recycle Bin")

        # Use centralized whitelists from PATTERNS
        is_legitimate_process = process_node.name.lower() in self.patterns.legitimate_system_processes if process_node.name else False
        is_legitimate_runtime = module_name.lower() in self.patterns.legitimate_runtime_dlls

        # Factor 2: Signature analysis (weighted)
        signature_score = 0.0
        if not is_signed:
            # Skip scoring for legitimate system processes loading runtime DLLs
            if is_legitimate_process and is_legitimate_runtime:
                pass  # No penalty for legitimate scenario
            elif not is_system_dir and not is_program_files:
                signature_score += 4.0
                reasons.append("unsigned from non-standard location")

        if signature_status == "Invalid":
            signature_score += 8.0
            reasons.append("invalid signature")
        elif signature_status == "Unavailable" and not is_system_dir:
            # Don't penalize if it's a legitimate runtime DLL
            if not is_legitimate_runtime:
                signature_score += 2.0

        # Factor 3: Process context analysis
        context_score = 0.0

        # Check if a parent process is suspicious
        parent = self.process_tree.get_parent(process_node.pid)
        if parent and parent.suspicion_score > 50:
            context_score += 5.0
            reasons.append(f"parent process ({parent.name}) is suspicious")

        # Check if a process itself already has high suspicion
        if process_node.suspicion_score > 60:
            context_score += 3.0
            reasons.append("process already flagged as suspicious")

        # Check if this process has unusual behavior
        if process_node.high_entropy_files > 5:
            context_score += 4.0
            reasons.append("process created high-entropy files")

        # Factor 4: Module name analysis
        name_score = 0.0

        # Use centralized suspicious name patterns from PATTERNS
        for suspicious_keyword in self.patterns.suspicious_module_name_patterns:
            if suspicious_keyword in module_name.lower():
                name_score += 6.0
                reasons.append(f"suspicious name pattern: '{suspicious_keyword}'")
                break

        # Check for random-looking names (heuristic)
        if len(module_name) > 8 and not any(c in module_name.lower() for c in ['.dll', '.exe']):
            # Count vowels vs consonants ratio as basic randomness check
            vowels = sum(1 for c in module_name.lower() if c in 'aeiou')
            if vowels < len(module_name) * 0.15:  # Very few vowels = possibly random
                name_score += 3.0
                reasons.append("random-looking module name")

        # Factor 5: Timing and behavioral context
        behavior_score = 0.0

        # Check if a crypto library was recently loaded by the same process
        if process_node.crypto_libraries_loaded and not is_signed:
            behavior_score += 5.0
            reasons.append("unsigned module after crypto library load")

        # Check if a process made shadow copy deletions
        if process_node.has_shadow_copy_deletion:
            behavior_score += 6.0
            reasons.append("process deleted shadow copies")

        # Factor 6: Malicious crypto library usage patterns
        crypto_score = 0.0

        # Check if this module is a commonly abused crypto library (use centralized patterns)
        if module_name.lower() in self.patterns.malware_common_crypto_dlls:
            crypto_lib_name = self.patterns.malware_common_crypto_dlls[module_name.lower()]

            # Higher score if unsigned from the non-standard location
            if not is_signed and not is_system_dir and not is_program_files:
                crypto_score += 7.0
                reasons.append(f"unsigned {crypto_lib_name} from non-standard location")

            # Additional score if loaded from temp/appdata/downloads
            if is_temp or is_appdata or is_downloads:
                crypto_score += 5.0
                reasons.append(f"{crypto_lib_name} loaded from suspicious location")

            # Check if process already shows malicious behavior
            if process_node.high_entropy_files > 0:
                crypto_score += 6.0
                reasons.append(f"{crypto_lib_name} loaded by process creating encrypted files")

            # Check if process has suspicious characteristics
            if not is_signed and (process_node.suspicion_score > 30 or process_node.spawned_from_suspicious_parent):
                crypto_score += 4.0
                reasons.append(f"suspicious process using {crypto_lib_name}")

            # Multiple crypto libraries loaded (crypto library stacking - very suspicious)
            if len(process_node.crypto_libraries_loaded) > 0:
                crypto_score += 5.0
                reasons.append(f"multiple crypto libraries loaded (stacking detected)")

        # Check for embedded/statically linked crypto indicators (use centralized patterns)
        for pattern in self.patterns.crypto_algorithm_patterns:
            if pattern in module_name.lower() and not is_signed:
                if not is_system_dir and not is_program_files:
                    crypto_score += 4.0
                    reasons.append(f"unsigned module with crypto pattern: '{pattern}'")
                    break

        # Calculate total suspicion
        suspicion_weight = location_score + signature_score + context_score + name_score + behavior_score + crypto_score

        # Consider suspicious if weight is above threshold
        is_suspicious = suspicion_weight >= 5.0

        return {
            "is_suspicious": is_suspicious,
            "suspicion_weight": min(suspicion_weight, 20.0),  # Cap at 20
            "reasons": reasons
        }

    # ============================================================================
    # CORRELATION RULES & DETECTION
    # ============================================================================

    async def _apply_correlation_rules(self, process_node: ProcessNode) -> None:
        """Apply all correlation rules to detect ransomware patterns"""
        now = datetime.now()

        # Critical Rules – Core Encryption & Sabotage
        if await self._check_rapid_file_encryption(process_node, now):
            self._add_rule_match(process_node, 'rapid_file_encryption', {
                'high_entropy_files': process_node.high_entropy_files,
                'diverse_extensions': len(process_node.file_extensions_modified),
                'files_per_second': DetectionEngine._calculate_file_write_rate(process_node)
            })

        if await self._check_pre_encryption_exfiltration(process_node, now):
            self._add_rule_match(process_node, 'pre_encryption_exfiltration', {
                'data_uploaded_mb': process_node.network_uploads_bytes / (1024 * 1024),
                'followed_by_encryption': True
            })

        # High Severity – Pre-Encryption Preparation & Sabotage
        if await DetectionEngine._check_recovery_system_tampering(process_node, now):
            self._add_rule_match(process_node, 'recovery_system_tampering', {
                'shadow_copy_deletion': True,
                'subsequent_encryption': True
            })

        if await self._check_dropper_payload_execution(process_node, now):
            self._add_rule_match(process_node, 'dropper_payload_execution', {
                'unsigned_child': True,
                'rapid_encryption': True
            })

        # High Severity – Defense Evasion & Stealth
        spoofing_result = await DetectionEngine._check_process_identity_spoofing(process_node, now)
        if spoofing_result['detected']:
            details = spoofing_result['details']
            self._add_rule_match(process_node, 'process_identity_spoofing', {
                'process_name': details.get('process_name', process_node.name),
                'actual_path': details.get('actual_path', process_node.path),
                'expected_paths': details.get('expected_paths', []),
                'reason': details.get('reason', 'Process identity spoofing detected')
            })

        # High Severity – Discovery & Lateral Movement
        if await self._check_network_share_enumeration(process_node, now):
            self._add_rule_match(process_node, 'network_share_enumeration', {
                'network_shares_accessed': len(process_node.directories_accessed),
                'simultaneous_encryption': True
            })

        # High Severity – C2 & Malicious Networking Behavior
        if await self._check_malicious_c2_traffic(process_node, now):
            self._add_rule_match(process_node, 'malicious_c2_traffic', {
                'suspicious_connections': len(process_node.external_ips_contacted),
                'unusual_ports': True
            })

        if await DetectionEngine._check_multiport_probing_activity(process_node, now):
            self._add_rule_match(process_node, 'multiport_probing_activity', {
                'port_scan_detected': True,
                'target_count': len(process_node.external_ips_contacted)
            })

        if await DetectionEngine._check_repeated_beacon_traffic(process_node, now):
            self._add_rule_match(process_node, 'repeated_beacon_traffic', {
                'beaconing_detected': True,
                'frequency': 'high'
            })

        if await self._check_mass_data_exfiltration(process_node, now):
            self._add_rule_match(process_node, 'mass_data_exfiltration', {
                'data_uploaded_mb': process_node.network_uploads_bytes / (1024 * 1024),
                'unusual_destination': True
            })

        if await DetectionEngine._check_tor_connection_activity(process_node, now):
            self._add_rule_match(process_node, 'tor_connection_activity', {
                'tor_connection': True,
                'anonymized_traffic': True
            })

        # High Severity – Impact & Extortion Signals
        if await self._check_ransom_note_creation(process_node, now):
            self._add_rule_match(process_node, 'ransom_note_creation', {
                'ransom_note_created': True,
                'multiple_directories': True
            })

        if await self._check_desktop_wallpaper_modification(process_node, now):
            self._add_rule_match(process_node, 'desktop_wallpaper_modification', {
                'wallpaper_modified': True,
                'high_risk_score': True
            })

        # Medium-High Severity – LOTL & Recon
        lotl_result = await self._check_lotl_tool_abuse(process_node, now)
        if lotl_result['detected']:
            details = lotl_result['details']
            self._add_rule_match(process_node, 'lotl_tool_abuse', {
                'tool': details.get('tool', 'Unknown'),
                'suspicious_pattern': details.get('pattern', 'Unknown'),
                'reason': details.get('reason', 'Suspicious command detected'),
                'command': details.get('command', process_node.command_line),
                'system_tool_abuse': True
            })

        if await self._check_filesystem_recon_activity(process_node, now):
            self._add_rule_match(process_node, 'filesystem_recon_activity', {
                'read_operations': 'high',
                'followed_by_writes': True
            })

        # Medium Severity – Anti-Forensics
        if await DetectionEngine._check_file_timestamp_tampering(process_node, now):
            self._add_rule_match(process_node, 'file_timestamp_tampering', {
                'timestamp_modifications': True
            })

        # Low Severity – Suspicious but Not Definitive
        if await self._check_unsigned_child_process_spawn(process_node, now):
            self._add_rule_match(process_node, 'unsigned_child_process_spawn', {
                'unsigned_child': True,
                'parent_signed': process_node.is_signed
            })

        if await DetectionEngine._check_suspicious_external_connection(process_node, now):
            self._add_rule_match(process_node, 'suspicious_external_connection', {
                'unknown_destination': True,
                'low_reputation': True
            })

    # ============================================================================
    # DETECTION RULE CHECK METHODS
    # ============================================================================

    async def _check_rapid_file_encryption(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects rapid file encryption - a critical indicator of ransomware.
        Looks for: high-speed file writes, high-entropy files, diverse extensions.
        """
        # Check if a process has created sufficient high-entropy files
        if process_node.high_entropy_files < self.thresholds.rapid_encryption_file_count:
            return False

        # Check if file extensions are diverse (ransomware typically encrypts many types)
        if len(process_node.file_extensions_modified) < self.thresholds.rapid_encryption_min_extensions:
            return False

        # TODO Calculate file write rate (files per second)
        write_rate = 0
        #write_rate = DetectionEngine._calculate_file_write_rate(process_node)
        #if write_rate < self.thresholds.rapid_file_write_rate:
        #    return False

        # Check for crypto library usage (strong indicator)
        has_crypto = len(process_node.crypto_libraries_loaded) > 0

        return has_crypto or write_rate > (self.thresholds.rapid_file_write_rate * 2)

    async def _check_pre_encryption_exfiltration(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects data exfiltration before encryption (double-extortion ransomware).
        Looks for: large uploads followed by file encryption activity.
        """
        # Check for significant data upload
        upload_mb = process_node.network_uploads_bytes / (1024 * 1024)
        if upload_mb < self.thresholds.exfiltration_mb_threshold:
            return False

        # Check if followed by encryption activity
        has_encryption = process_node.high_entropy_files > 5

        # Check if data was sent to external IPs
        has_external_connections = len(process_node.external_ips_contacted) > 0

        return has_encryption and has_external_connections

    @staticmethod
    async def _check_recovery_system_tampering(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects attempts to disable recovery mechanisms.
        Looks for: shadow copy deletion, backup tampering.
        """
        # Direct flag from filesystem monitor
        if process_node.has_shadow_copy_deletion:
            return True

        # Check for vssadmin usage in a command line
        if process_node.command_line:
            cmd = process_node.command_line.lower()
            if 'vssadmin' in cmd and 'delete' in cmd:
                return True
            if 'wbadmin' in cmd and 'delete' in cmd:
                return True
            if 'bcdedit' in cmd and ('recoveryenabled' in cmd or 'bootstatuspolicy' in cmd):
                return True

        return False

    async def _check_dropper_payload_execution(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects two-stage attacks where a dropper launches an encryption payload.
        Looks for: unsigned child processes with rapid encryption.
        """
        # Check if this process has unsigned children
        children = self.process_tree.get_children(process_node.pid)
        unsigned_children = [c for c in children if c.is_signed is False]

        if not unsigned_children:
            return False

        # Check if any child shows rapid encryption behavior
        for child in unsigned_children:
            if child.high_entropy_files > 10 or child.suspicion_score > 60:
                return True

        return False

    @staticmethod
    async def _check_process_identity_spoofing(process_node: ProcessNode, now: datetime) -> dict:
        """
        Detects malware disguising as legitimate system processes.
        Looks for: mismatched paths, unsigned system process names.

        Returns:
            dict with 'detected' (bool) and 'details' (dict) containing specific reason
        """
        # Import PATTERNS to use centralized system process paths
        from backend.core.detection_thresholds import PATTERNS

        # Use centralized system process legitimate paths
        system_processes = PATTERNS.system_process_legitimate_paths

        process_name_lower = process_node.name.lower() if process_node.name else ''

        if process_name_lower in system_processes:
            # Get expected paths for this system process
            allowed_paths = system_processes[process_name_lower]

            # Check path mismatch (only if we have a path)
            if process_node.path:
                # Normalize path separators: convert all forward slashes to backslashes
                # and then lowercase for case-insensitive comparison
                process_path_normalized = process_node.path.replace('/', '\\').lower()

                # Normalize allowed paths as well (they already use backslashes, but ensure consistency)
                allowed_paths_normalized = [path.replace('/', '\\') for path in allowed_paths]

                # Check if the process path starts with any of the allowed paths
                is_legitimate_path = any(
                    process_path_normalized.startswith(allowed_path)
                    for allowed_path in allowed_paths_normalized
                )

                if not is_legitimate_path:
                    # Running from suspicious location
                    return {
                        'detected': True,
                        'details': {
                            'process_name': process_node.name,
                            'actual_path': process_node.path,
                            'expected_paths': allowed_paths,
                            'reason': f'System process running from non-standard location (expected: {", ".join(allowed_paths)})'
                        }
                    }
                else:
                    # Process is in the correct location (System32/SysWOW64)
                    # Do NOT flag as spoofing even if signature check failed
                    # Legitimate Windows processes should be trusted when in correct location
                    return {'detected': False, 'details': {}}

            # If we don't have a path to verify, check signature
            # Only flag if explicitly unsigned (False), not if unknown (None)
            if hasattr(process_node, 'is_signed') and process_node.is_signed is False and process_node.path:
                # Additional check: only flag if not from System32/SysWOW64
                process_path_lower = process_node.path.lower()
                if not (process_path_lower.startswith('c:\\windows\\system32') or
                        process_path_lower.startswith('c:\\windows\\syswow64')):
                    return {
                        'detected': True,
                        'details': {
                            'process_name': process_node.name,
                            'actual_path': process_node.path or 'Unknown',
                            'expected_paths': allowed_paths,  # Include expected paths
                            'reason': 'System process is not digitally signed and not in System32/SysWOW64 (likely malware disguise)'
                        }
                    }

        return {'detected': False, 'details': {}}

    async def _check_network_share_enumeration(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects the network share scanning for lateral movement.
        Looks for: SMB share enumeration, network drive access patterns.
        """
        # Check for network path access patterns
        network_paths = [d for d in process_node.directories_accessed if d.startswith('\\\\')]
        if len(network_paths) > self.thresholds.network_share_access_threshold:
            return True

        # Check the command line for net commands
        if process_node.command_line:
            # Whole words only: "dotnet user-secrets" is not "net use"
            if re.search(r'(?<![\w.])net1?(\.exe)?"?\s+(view|use|share)\b', process_node.command_line, re.IGNORECASE):
                return True

        return False

    async def _check_malicious_c2_traffic(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects command-and-control communication patterns.
        Looks for: suspicious ports, unusual destinations, C2 indicators.
        """
        # Check for connections to suspicious ports
        suspicious_ports_detected = False
        for event in process_node.network_operations:
            payload = event.get_payload()
            remote_port = payload.get('details', {}).get('remote_port', 0)

            # Common C2 ports
            if remote_port in self.thresholds.c2_suspicious_ports:
                suspicious_ports_detected = True
                break

        # Check for multiple external connections
        if len(process_node.external_ips_contacted) > 5 and suspicious_ports_detected:
            return True

        # Check if unsigned process with network activity
        if process_node.is_signed is False and len(process_node.external_ips_contacted) > 3:
            return True

        return False

    @staticmethod
    async def _check_multiport_probing_activity(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects port scanning and network reconnaissance.
        Looks for: rapid connection attempts across multiple ports.
        """
        # Track unique port connections
        ports_contacted = set()
        connection_timestamps = []

        for event in process_node.network_operations:
            payload = event.get_payload()
            details = payload.get('details', {})

            if 'suspicious_indicators' in details:
                if 'port_scan' in details['suspicious_indicators']:
                    return True

            remote_port = details.get('remote_port', 0)
            if remote_port:
                ports_contacted.add(remote_port)
                connection_timestamps.append(event.metadata.timestamp)

        # Check if multiple ports contacted in a short time
        if len(ports_contacted) > 10 and len(connection_timestamps) > 0:
            time_span = (max(connection_timestamps) - min(connection_timestamps)).total_seconds()
            if time_span < 60:  # 10+ ports in under 60 seconds
                return True

        return False

    @staticmethod
    async def _check_repeated_beacon_traffic(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects periodic beaconing to C2 servers.
        Looks for: repetitive connections at regular intervals.
        """
        # Track connections to same destination
        destination_timestamps = defaultdict(list)

        for event in process_node.network_operations:
            payload = event.get_payload()
            details = payload.get('details', {})

            if 'suspicious_indicators' in details:
                if 'high_frequency' in details['suspicious_indicators']:
                    return True

            remote_ip = details.get('remote_ip', '')
            remote_port = details.get('remote_port', 0)
            if remote_ip:
                destination = f"{remote_ip}:{remote_port}"
                destination_timestamps[destination].append(event.metadata.timestamp)

        # Check for periodic patterns
        for destination, timestamps in destination_timestamps.items():
            if len(timestamps) >= 5:
                # Check if connections are roughly periodic
                intervals = []
                sorted_times = sorted(timestamps)
                for i in range(1, len(sorted_times)):
                    interval = (sorted_times[i] - sorted_times[i-1]).total_seconds()
                    intervals.append(interval)

                if intervals:
                    avg_interval = sum(intervals) / len(intervals)
                    # If an average interval is consistent (between 10s and 300s) = beaconing
                    if 10 < avg_interval < 300:
                        return True

        return False

    async def _check_mass_data_exfiltration(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects large-scale data exfiltration.
        Looks for: massive outbound data transfers.
        """
        upload_mb = process_node.network_uploads_bytes / (1024 * 1024)

        # High threshold for mass exfiltration
        if upload_mb > self.thresholds.mass_exfiltration_mb_threshold:
            return True

        # Check for rapid upload rate
        if len(process_node.network_operations) > 0:
            upload_events = [e for e in process_node.network_operations
                           if 'SEND' in e.get_payload().get('activity', '')]
            if upload_events:
                time_span = (max(e.metadata.timestamp for e in upload_events) -
                           min(e.metadata.timestamp for e in upload_events)).total_seconds()
                if time_span > 0:
                    upload_rate_mbps = (upload_mb / time_span) if time_span > 0 else 0
                    if upload_rate_mbps > 5:  # More than 5 MB/s
                        return True

        return False

    @staticmethod
    async def _check_tor_connection_activity(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects Tor network usage for anonymized communication.
        Looks for: connections to Tor ports, Tor process execution.
        """
        # Import PATTERNS for static method
        from backend.core.detection_thresholds import PATTERNS

        # Use centralized Tor ports from PATTERNS
        tor_ports = PATTERNS.tor_network_ports

        for event in process_node.network_operations:
            payload = event.get_payload()
            remote_port = payload.get('details', {}).get('remote_port', 0)
            if remote_port in tor_ports:
                return True

        # Check for Tor executable: "tor" as a separate word, so not monitor.exe or editor.exe
        if process_node.name and re.search(r'(?<![a-z])tor(?![a-z])', process_node.name.lower()):
            return True

        return False

    async def _check_ransom_note_creation(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects creation of ransom notes.
        Looks for: ransom note file patterns across directories.
        """
        if process_node.has_ransom_note_created:
            return True

        # Check for ransom note patterns in file operations
        encrypted_files = process_node.high_entropy_files >= self.thresholds.ransom_note_min_encrypted_files
        patterns = [p for p in self.patterns.ransom_note_patterns
                    if encrypted_files or p not in self.patterns.generic_ransom_note_patterns]

        for event in process_node.file_operations:
            payload = event.get_payload()
            if payload.get('activity') != FilesystemMonitor.ActivityTypes.FILE_CREATION:
                continue
            file_name = ntpath.basename(payload.get('details', {}).get('file_path') or '')
            if ntpath.splitext(file_name)[1].lower() not in self.patterns.ransom_note_extensions:
                continue
            if any(re.search(pattern, file_name, re.IGNORECASE) for pattern in patterns):
                return True

        return False

    async def _check_desktop_wallpaper_modification(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects unauthorized wallpaper changes (extortion tactic).
        Looks for: wallpaper registry or file modifications.
        """
        # Check registry operations for wallpaper changes
        for event in process_node.registry_operations:
            payload = event.get_payload()
            target = payload.get('details', {}).get('target_object', '').lower()

            if 'wallpaper' in target or ('control panel' in target and 'desktop' in target):
                # People change their wallpaper too, so other suspicious behaviour is needed
                return process_node.suspicion_score >= self.thresholds.wallpaper_min_suspicion_score

        return False

    async def _check_lotl_tool_abuse(self, process_node: ProcessNode, now: datetime) -> dict:
        """
        Detects abuse of Living Off The Land (LOTL) tools.
        Looks for: suspicious PowerShell, certutil, wmic, rundll32, bcdedit, bitsadmin, wbadmin, schtasks usage.

        Returns:
            dict with 'detected' (bool) and 'details' (dict) containing specific pattern info
        """
        lotl_tools = self.patterns.lotl_binaries

        if not process_node.name:
            return {'detected': False, 'details': {}}

        process_name_lower = process_node.name.lower()

        # Check if it's a legitimate developer tool - exclude from LOTL detection
        if process_name_lower in self.patterns.legitimate_developer_tools:
            return {'detected': False, 'details': {}}

        # Check if a process is a LOTL tool
        if process_name_lower not in lotl_tools:
            return {'detected': False, 'details': {}}

        # Check for suspicious command line patterns
        if not process_node.command_line:
            return {'detected': False, 'details': {}}

        cmd = process_node.command_line.lower()
        cmd_truncated = process_node.command_line[:200] if process_node.command_line else ''

        # Use centralized LOTL tool patterns from detection_thresholds
        tool_patterns = self.patterns.lotl_tool_patterns

        # Check which tool is being used and scan for its suspicious patterns
        for tool_name, patterns in tool_patterns.items():
            if tool_name in process_name_lower:
                for pattern, description in patterns.items():
                    if description and pattern in cmd:
                        return {
                            'detected': True,
                            'details': {
                                'tool': tool_name.capitalize(),
                                'pattern': pattern,
                                'reason': description,
                                'command': cmd_truncated
                            }
                        }

        return {'detected': False, 'details': {}}

    async def _check_filesystem_recon_activity(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects extensive filesystem reconnaissance before encryption.
        Looks for: high-volume directory enumeration, file scanning.
        """
        # Check if many directories accessed
        if len(process_node.directories_accessed) > self.thresholds.directory_enumeration_threshold:
            return True

        # Many file operations are normal for installers and build tools, so encrypted files are needed too
        if len(process_node.file_operations) > 100 and process_node.high_entropy_files > 0:
            # Check if followed by write operations
            write_ops = sum(1 for e in process_node.file_operations
                          if 'modification' in e.get_payload().get('activity', '').lower() or
                             'creation' in e.get_payload().get('activity', '').lower())
            read_ratio = write_ops / len(process_node.file_operations) if len(process_node.file_operations) > 0 else 0

            # If lots of reads followed by writes = recon then attack
            if read_ratio > 0.3:
                return True

        return False

    @staticmethod
    async def _check_file_timestamp_tampering(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects timestamp tampering to hide malicious activity.
        Looks for: SetFileTime API calls, timestomping patterns.
        """
        # This would require API monitoring, which may not be available
        # For now, check if a process modifies files in suspicious ways

        # Check for tools known for timestomping
        if process_node.name and process_node.name.lower() in ['timestomp.exe', 'powershell.exe']:
            if process_node.command_line and 'creationtime' in process_node.command_line.lower():
                return True

        return False

    async def _check_unsigned_child_process_spawn(self, process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects signed processes spawning unsigned children (potential compromise).
        Looks for: trusted parent with untrusted child.
        """
        # Check if this is a signed process
        if not process_node.is_signed:
            return False

        # Check if it has unsigned children
        children = self.process_tree.get_children(process_node.pid)
        unsigned_children = [c for c in children if c.is_signed is False]

        return len(unsigned_children) > 0

    @staticmethod
    async def _check_suspicious_external_connection(process_node: ProcessNode, now: datetime) -> bool:
        """
        Detects connections to unknown/low-reputation destinations.
        Looks for: unusual external connections.
        """
        # Check if a process has external connections
        if len(process_node.external_ips_contacted) == 0:
            return False

        # Check if an unsigned process making connections
        if process_node.is_signed is False and len(process_node.external_ips_contacted) > 0:
            return True

        # Check for connections from unusual processes
        unusual_networking_processes = ['notepad.exe', 'calc.exe', 'mspaint.exe']
        if process_node.name and process_node.name.lower() in unusual_networking_processes:
            return True

        return False

    # ============================================================================
    # HELPER METHODS
    # ============================================================================

    def _propagate_score_to_ancestors(self, process_node: ProcessNode, base_score: float, reason: str, max_depth: int = 3) -> None:
        """
        Propagate suspicion score to parent/ancestor processes.

        Ransomware often uses child processes (cmd.exe, powershell.exe, openssl.exe) to perform
        encryption. The parent process (ransomware launcher) should accumulate suspicion from
        its children to properly identify the attack orchestrator.

        This function also tracks BEHAVIOR PATTERNS across children. If multiple children
        exhibit the same suspicious behavior (e.g., all creating encrypted files), the parent
        gets additional bonus points as this indicates coordinated malicious activity.

        Args:
            process_node: The child process that triggered the suspicious activity
            base_score: Base score to add to ancestors (decays with distance)
            reason: Description of why the score is being propagated (used as behavior category)
            max_depth: Maximum number of ancestor levels to propagate (default: 3)
        """
        # First, ensure the parent chain exists in the process tree
        # This is critical - if parents aren't in the tree, propagation won't work!
        if process_node.ppid and process_node.ppid not in self.process_tree.get_all_processes():
            self.process_tree.add_parent_chain(process_node.ppid, max_depth=5)

        ancestors = self.process_tree.get_ancestors(process_node.pid)

        # Debug logging if no ancestors found
        if not ancestors and process_node.ppid:
            LogManager.get().debug(
                f"No ancestors found for {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid}) - "
                f"Parent may not be in process tree",
                source=self.task_name
            )
            # Try to add parent and get ancestors again
            self.process_tree.add_parent_chain(process_node.ppid, max_depth=5)
            ancestors = self.process_tree.get_ancestors(process_node.pid)

        if not ancestors:
            LogManager.get().trace(
                f"Still no ancestors for {process_node.name} (PID: {process_node.pid}) after adding parent chain",
                source=self.task_name
            )
            return

        # Log successful ancestor discovery
        ancestor_info = [(a.name, a.pid) for a in ancestors[:max_depth]]
        LogManager.get().debug(
            f"Found {len(ancestors)} ancestors for {process_node.name} (PID: {process_node.pid}): {ancestor_info}",
            source=self.task_name
        )

        # Extract behavior category from reason (e.g., "Child created ransomware file" -> "ransomware_file")
        behavior_category = self._extract_behavior_category(reason)

        # Critical behaviors get higher propagation multiplier
        critical_behaviors = {
            'crypto_usage', 'ransomware_extension', 'shadow_copy_deletion',
            'ransom_note', 'av_tampering', 'data_exfiltration', 'tor_usage'
        }
        is_critical = behavior_category in critical_behaviors

        for i, ancestor in enumerate(ancestors[:max_depth]):
            # Score decays with distance, but critical behaviors decay slower
            if is_critical:
                decay_factor = 0.85 ** i  # 85% retention for critical behaviors
            else:
                decay_factor = 0.7 ** i   # 70% retention for normal behaviors

            propagated_score = base_score * decay_factor

            if propagated_score < 1.0:
                break  # Stop if the score becomes negligible

            # Add base propagated score
            old_score = ancestor.suspicion_score
            ancestor.suspicion_score += propagated_score

            # HARD CAP: Limit maximum suspicion score
            if ancestor.suspicion_score > MAX_SUSPICION_SCORE:
                ancestor.suspicion_score = MAX_SUSPICION_SCORE

            # Log every score propagation for debugging
            LogManager.get().info(
                f"Score propagated to {ancestor.name} (PID: {ancestor.pid}): "
                f"+{propagated_score:.1f} (was {old_score:.1f}, now {ancestor.suspicion_score:.1f}) - {reason[:50]}",
                source=self.task_name
            )

            # Skip further processing if already at max score
            if old_score >= MAX_SUSPICION_SCORE:
                continue

            # Track this child as suspicious
            ancestor.suspicious_children_pids.add(process_node.pid)
            ancestor.suspicious_children_count = len(ancestor.suspicious_children_pids)

            # Track behavior pattern: which children did what
            if behavior_category not in ancestor.children_behavior_patterns:
                ancestor.children_behavior_patterns[behavior_category] = {}

            if process_node.pid not in ancestor.children_behavior_patterns[behavior_category]:
                ancestor.children_behavior_patterns[behavior_category][process_node.pid] = 0
            ancestor.children_behavior_patterns[behavior_category][process_node.pid] += 1

            # Calculate pattern-based bonuses (higher for critical behaviors)
            # Skip if already at max score
            if ancestor.suspicion_score < MAX_SUSPICION_SCORE:
                pattern_bonus = self._calculate_pattern_bonus(ancestor, behavior_category, process_node.pid, is_critical)
                if pattern_bonus > 0:
                    ancestor.suspicion_score += pattern_bonus
                    # Apply cap after bonus
                    if ancestor.suspicion_score > MAX_SUSPICION_SCORE:
                        ancestor.suspicion_score = MAX_SUSPICION_SCORE
                    LogManager.get().warning(
                        f"Coordinated attack pattern detected for {ancestor.name} (PID: {ancestor.pid}) - "
                        f"Behavior: {behavior_category}, Children involved: {len(ancestor.children_behavior_patterns[behavior_category])}, "
                        f"Pattern bonus: +{pattern_bonus:.1f}",
                        source=self.task_name
                    )

            # Log significant propagations
            if propagated_score >= 5.0:
                LogManager.get().debug(
                    f"Propagated {propagated_score:.1f} points to ancestor {ancestor.name} (PID: {ancestor.pid}) - {reason}",
                    source=self.task_name
                )

            # Check for multiple suspicious children (general bonus)
            self._check_multiple_children_bonus(ancestor)

            # NEW: Also propagate a portion of the child's TOTAL suspicion score
            # This ensures high-scoring children properly elevate their parent
            self._propagate_child_total_score(ancestor, process_node, i)

            # Update the ancestor's threat level after score change
            self._update_threat_level(ancestor)

    def _extract_behavior_category(self, reason: str) -> str:
        """
        Extract a normalized behavior category from the reason string.
        This allows grouping similar behaviors for pattern detection.
        """
        reason_lower = reason.lower()

        # Map common reasons to behavior categories
        category_mappings = {
            'ransomware': 'ransomware_extension',
            'encrypted': 'encryption',
            'crypto': 'crypto_usage',
            'shadow': 'shadow_copy_deletion',
            'ransom note': 'ransom_note',
            'high-entropy': 'high_entropy_files',
            'persistence': 'persistence',
            'defender': 'av_tampering',
            'wallpaper': 'wallpaper_change',
            'port scan': 'port_scanning',
            'beacon': 'c2_beaconing',
            'exfiltrat': 'data_exfiltration',
            'tor': 'tor_usage',
            'dns tunnel': 'dns_tunneling',
            'obfuscat': 'obfuscation',
            'suspicious module': 'suspicious_module',
            'unsigned': 'unsigned_process',
            'network': 'suspicious_network',
        }

        for keyword, category in category_mappings.items():
            if keyword in reason_lower:
                return category

        # Default: use first few words as category
        return reason_lower.replace(' ', '_')[:30]

    def _calculate_pattern_bonus(self, ancestor: ProcessNode, behavior_category: str, child_pid: int, is_critical: bool = False) -> float:
        """
        Calculate bonus points when multiple children exhibit the same behavior.

        This is critical for detecting coordinated attacks where the parent spawns
        multiple children that each do "low score" activities, but together they
        indicate malicious orchestration.

        Args:
            ancestor: The parent process receiving the bonus
            behavior_category: The type of behavior exhibited
            child_pid: The child process that triggered this
            is_critical: Whether this is a critical security behavior (higher bonuses)
        """
        pattern_data = ancestor.children_behavior_patterns.get(behavior_category, {})
        unique_children_with_behavior = len(pattern_data)

        # Bonus tiers based on number of unique children with same behavior
        # Critical behaviors get 1.5x bonus
        multiplier = 1.5 if is_critical else 1.0
        bonus = 0.0

        if unique_children_with_behavior == 2:
            # First pattern match - 2 children doing same thing
            bonus = 20.0 * multiplier
        elif unique_children_with_behavior == 3:
            # 3 children - strong pattern
            bonus = 30.0 * multiplier
        elif unique_children_with_behavior == 4:
            # 4 children - very suspicious
            bonus = 40.0 * multiplier
        elif unique_children_with_behavior >= 5:
            # 5+ children - definitely coordinated attack
            bonus = (50.0 + (unique_children_with_behavior - 5) * 10.0) * multiplier

        # Cap the bonus at 100 for critical, 75 for normal
        max_bonus = 100.0 if is_critical else 75.0
        bonus = min(bonus, max_bonus)

        # Only give bonus once per threshold crossing
        # Track what bonuses we've already given
        if not hasattr(ancestor, '_pattern_bonuses_given'):
            ancestor._pattern_bonuses_given = {}

        bonus_key = f"{behavior_category}_{unique_children_with_behavior}"
        if bonus_key in ancestor._pattern_bonuses_given:
            return 0.0  # Already gave this bonus

        if bonus > 0:
            ancestor._pattern_bonuses_given[bonus_key] = True

        return bonus

    def _propagate_child_total_score(self, ancestor: ProcessNode, child: ProcessNode, depth: int) -> None:
        """
        Propagate a portion of the child's TOTAL suspicion score to the parent.

        This ensures that if a child accumulates a high score (e.g., 48 points),
        the parent also receives a significant portion of that score, not just
        the individual event scores.

        This is called periodically as child scores accumulate.
        """
        # Skip if already at max score
        if ancestor.suspicion_score >= MAX_SUSPICION_SCORE:
            return

        # Track which children's scores we've already propagated at which level
        if not hasattr(ancestor, '_child_score_propagation_levels'):
            ancestor._child_score_propagation_levels = {}

        child_key = child.pid

        # Define score thresholds that trigger additional propagation
        thresholds = [20, 30, 40, 50, 75, 100]

        for threshold in thresholds:
            if child.suspicion_score >= threshold:
                propagation_key = f"{child_key}_{threshold}"

                if propagation_key not in ancestor._child_score_propagation_levels:
                    # Calculate how much to propagate based on threshold and depth
                    # Higher thresholds = more propagation
                    propagation_percent = {
                        20: 0.15,   # 15% of child score at 20+ threshold
                        30: 0.20,   # 20% at 30+
                        40: 0.25,   # 25% at 40+
                        50: 0.30,   # 30% at 50+
                        75: 0.35,   # 35% at 75+
                        100: 0.40,  # 40% at 100+
                    }

                    percent = propagation_percent.get(threshold, 0.15)
                    decay = 0.8 ** depth  # Less decay for total score propagation

                    additional_score = child.suspicion_score * percent * decay

                    if additional_score >= 5.0:  # Only propagate if significant
                        ancestor.suspicion_score += additional_score
                        # Apply cap after propagation
                        if ancestor.suspicion_score > MAX_SUSPICION_SCORE:
                            ancestor.suspicion_score = MAX_SUSPICION_SCORE
                        ancestor._child_score_propagation_levels[propagation_key] = True

                        LogManager.get().warning(
                            f"High-scoring child detected for {ancestor.name} (PID: {ancestor.pid}) - "
                            f"Child {child.name} (PID: {child.pid}) score: {child.suspicion_score:.1f}, "
                            f"Additional propagation: +{additional_score:.1f}",
                            source=self.task_name
                        )

    def _check_multiple_children_bonus(self, ancestor: ProcessNode) -> None:
        """
        Give bonus for having multiple unique suspicious children,
        regardless of behavior type.
        """
        # Skip if already at max score
        if ancestor.suspicion_score >= MAX_SUSPICION_SCORE:
            return

        if not hasattr(ancestor, '_children_count_bonuses_given'):
            ancestor._children_count_bonuses_given = set()

        unique_children = ancestor.suspicious_children_count

        # Bonus tiers for total unique suspicious children
        bonuses = {
            3: 10.0,   # 3 suspicious children
            5: 15.0,   # 5 suspicious children
            10: 25.0,  # 10 suspicious children
            20: 40.0,  # 20 suspicious children
        }

        for threshold, bonus in bonuses.items():
            if unique_children >= threshold and threshold not in ancestor._children_count_bonuses_given:
                ancestor.suspicion_score += bonus
                # Apply cap after bonus
                if ancestor.suspicion_score > MAX_SUSPICION_SCORE:
                    ancestor.suspicion_score = MAX_SUSPICION_SCORE
                ancestor._children_count_bonuses_given.add(threshold)
                LogManager.get().warning(
                    f"Multiple suspicious children for {ancestor.name} (PID: {ancestor.pid}) - "
                    f"Unique suspicious children: {unique_children}, Bonus: +{bonus:.1f}",
                    source=self.task_name
                )


    def _update_threat_level(self, process_node: ProcessNode) -> None:
        """
        Update threat level based on the current suspicion score.
        This is called after score propagation to ensure parent processes
        have their threat level updated even when they didn't directly trigger events.
        Also schedules alert generation if the threat level becomes significant.
        """
        old_threat_level = process_node.threat_level

        if process_node.suspicion_score >= self.thresholds.threat_critical_threshold:
            process_node.threat_level = "Critical"
        elif process_node.suspicion_score >= self.thresholds.threat_high_threshold:
            process_node.threat_level = "High"
        elif process_node.suspicion_score >= self.thresholds.threat_medium_threshold:
            process_node.threat_level = "Medium"
        else:
            process_node.threat_level = "Low"

        # Check if the threat level changed (escalated)
        threat_escalated = self._has_threat_escalated(old_threat_level, process_node.threat_level)

        # Log if threat level changed
        if threat_escalated:
            LogManager.get().warning(
                f"Threat level escalated: {process_node.name} (PID: {process_node.pid}) "
                f"{old_threat_level} -> {process_node.threat_level} (Score: {process_node.suspicion_score:.1f})",
                source=self.task_name
            )

            # Generate alert for a parent process if threat level is significant
            # Use asyncio.create_task to schedule the async alert generation
            if process_node.threat_level in ["Critical", "High", "Medium"]:
                try:
                    loop = asyncio.get_event_loop()
                    if loop.is_running():
                        asyncio.create_task(self._generate_alert(process_node, escalated=True))
                    else:
                        loop.run_until_complete(self._generate_alert(process_node, escalated=True))
                except RuntimeError:
                    # No event loop running, create a new one
                    asyncio.run(self._generate_alert(process_node, escalated=True))

    @staticmethod
    def _calculate_file_write_rate(process_node: ProcessNode) -> float:
        """Calculate files written per second"""
        if len(process_node.file_write_timestamps) < 2:
            return 0.0

        timestamps = sorted(process_node.file_write_timestamps)
        time_span = (timestamps[-1] - timestamps[0]).total_seconds()

        if time_span <= 0:
            return 0.0

        return len(timestamps) / time_span

    def _add_rule_match(self, process_node: ProcessNode, rule_key: str, details: Dict) -> None:
        """Add a rule match to the process node"""
        if rule_key not in self._rules:
            LogManager.get().warning(f"Unknown rule key: {rule_key}", source=self.task_name)
            return

        rule = self._rules[rule_key]

        # Check if this rule has already been matched for this process
        for existing_match in process_node.matched_rules:
            if existing_match.rule.rule_id == rule.rule_id:
                # Rule already matched, just update the details and timestamp
                existing_match.details = details
                existing_match.timestamp = datetime.now()
                return

        # Create rule match
        match = RuleMatch(
            rule=rule,
            timestamp=datetime.now(),
            process_id=process_node.pid,
            details=details
        )

        process_node.matched_rules.append(match)

        # Each rule counts once per process
        points = self.confidence_scoring.get_score(rule.confidence)
        process_node.suspicion_score = max(
            process_node.suspicion_score, min(process_node.suspicion_score + points, MAX_SUSPICION_SCORE))

        LogManager.get().warning(
            f"Detection rule triggered: {rule.rule_name} for {process_node.name} (PID: {process_node.pid}) details: {details} (Score: +{points})",
            source=self.task_name
        )

    # ============================================================================
    # THREAT EVALUATION & ALERTING
    # ============================================================================

    async def _evaluate_and_alert(self, process_node: ProcessNode) -> None:
        """
        Evaluate the process threat level and generate alerts if necessary.
        Updates threat level based on suspicion score and matched rules.
        """
        # Calculate threat level based on suspicion score
        old_threat_level = process_node.threat_level

        if process_node.suspicion_score >= self.thresholds.threat_critical_threshold:
            process_node.threat_level = "Critical"
        elif process_node.suspicion_score >= self.thresholds.threat_high_threshold:
            process_node.threat_level = "High"
        elif process_node.suspicion_score >= self.thresholds.threat_medium_threshold:
            process_node.threat_level = "Medium"
        else:
            process_node.threat_level = "Low"

        # Check if the threat level has escalated
        threat_escalated = DetectionEngine._has_threat_escalated(old_threat_level, process_node.threat_level)

        # Generate alert if the threat level is significant or has escalated
        # Include Medium level for early warning (ransomware often starts with medium indicators)
        if process_node.threat_level in ["Critical", "High", "Medium"] or threat_escalated:
            await self._generate_alert(process_node, threat_escalated)

    @staticmethod
    def _has_threat_escalated(old_level: str, new_level: str) -> bool:
        """Check if threat level has escalated"""
        threat_levels = ["Low", "Medium", "High", "Critical"]
        try:
            old_index = threat_levels.index(old_level)
            new_index = threat_levels.index(new_level)
            return new_index > old_index
        except ValueError:
            return False

    def _should_skip_alert_due_to_parent(self, process_node: ProcessNode) -> bool:
        """
        Check if any ancestor process already has an alert with higher or equal threat level.
        Returns True if the alert should be skipped.
        """
        threat_levels = ["Low", "Medium", "High", "Critical"]

        try:
            current_threat_index = threat_levels.index(process_node.threat_level)
        except ValueError:
            current_threat_index = 0

        # Get all ancestor processes
        ancestors = self.process_tree.get_ancestors(process_node.pid)

        for ancestor in ancestors:
            # Check if ancestor has an alert generated
            if ancestor.alert_generated and ancestor.alert_threat_level:
                try:
                    ancestor_threat_index = threat_levels.index(ancestor.alert_threat_level)

                    # Skip if ancestor has higher or equal threat level
                    if ancestor_threat_index >= current_threat_index:
                        LogManager.get().info(
                            f"Parent process {ancestor.name} (PID: {ancestor.pid}) already has "
                            f"{ancestor.alert_threat_level} alert. Skipping {process_node.threat_level} alert "
                            f"for child {process_node.name} (PID: {process_node.pid})",
                            source=self.task_name
                        )
                        return True
                except ValueError:
                    continue

        return False

    async def _generate_alert(self, process_node: ProcessNode, escalated: bool = False) -> None:
        """Generate and publish alert event for a suspicious process"""

        # Check if any ancestor process already has an alert with a higher or equal threat level
        if self._should_skip_alert_due_to_parent(process_node):
            LogManager.get().debug(
                f"Skipping alert for {process_node.name} (PID: {process_node.pid}) - "
                f"parent process already has alert with higher/equal threat level",
                source=self.task_name
            )
            return

        # Build alert details
        alert_details = {
            "process_id": process_node.pid,
            "process_name": process_node.name,
            "process_path": process_node.path,
            "threat_level": process_node.threat_level,
            "suspicion_score": process_node.suspicion_score,
            "escalated": escalated,

            # Process statistics
            "statistics": {
                "files_created": process_node.files_created,
                "files_deleted": process_node.files_deleted,
                "files_modified": process_node.files_modified,
                "high_entropy_files": process_node.high_entropy_files,
                "diverse_extensions": len(process_node.file_extensions_modified),
                "total_bytes_written": process_node.total_bytes_written,
                "network_uploads_bytes": process_node.network_uploads_bytes,
                "external_ips_contacted": len(process_node.external_ips_contacted),
            },

            # Behavioral flags
            "flags": {
                "has_shadow_copy_deletion": process_node.has_shadow_copy_deletion,
                "has_ransom_note_created": process_node.has_ransom_note_created,
                "has_elevated_privileges": process_node.has_elevated_privileges,
                "spawned_from_suspicious_parent": process_node.spawned_from_suspicious_parent,
                "uses_obfuscated_command_line": process_node.uses_obfuscated_command_line,
            },

            # Matched detection rules
            "matched_rules": [
                {
                    "rule_name": match.rule.rule_name,
                    "description": match.rule.description,
                    "timestamp": ProcessTree.serialize_datetime(match.timestamp),
                    "details": match.details,
                }
                for match in process_node.matched_rules
            ],

            # Command line for analysis
            "command_line": process_node.command_line,
            "parent_command_line": process_node.parent_command_line,
        }

        # Collect related events from the process node
        related_events = []

        # Limit the number of events to avoid overwhelming the alert
        MAX_EVENTS_PER_TYPE = 20

        # Add recent file operations
        file_ops = list(process_node.file_operations)[-MAX_EVENTS_PER_TYPE:]
        for event in file_ops:
            related_events.append({
                "event_id": event.get_id(),
                "type": event.get_type().value,
                "timestamp": event.metadata.timestamp,
                "activity": event.get_payload().get("activity"),
                "details": event.get_payload().get("details")
            })

        # Add recent process operations
        process_ops = list(process_node.process_operations)[-MAX_EVENTS_PER_TYPE:]
        for event in process_ops:
            related_events.append({
                "event_id": event.get_id(),
                "type": event.get_type().value,
                "timestamp": event.metadata.timestamp,
                "activity": event.get_payload().get("activity"),
                "details": event.get_payload().get("details")
            })

        # Add recent registry operations
        registry_ops = list(process_node.registry_operations)[-MAX_EVENTS_PER_TYPE:]
        for event in registry_ops:
            related_events.append({
                "event_id": event.get_id(),
                "type": event.get_type().value,
                "timestamp": event.metadata.timestamp,
                "activity": event.get_payload().get("activity"),
                "details": event.get_payload().get("details")
            })

        # Add recent network operations
        network_ops = list(process_node.network_operations)[-MAX_EVENTS_PER_TYPE:]
        for event in network_ops:
            related_events.append({
                "event_id": event.get_id(),
                "type": event.get_type().value,
                "timestamp": event.metadata.timestamp,
                "activity": event.get_payload().get("activity"),
                "details": event.get_payload().get("details")
            })

        # Sort events by timestamp (newest first)
        related_events.sort(key=lambda x: x["timestamp"], reverse=True)

        description = (f"Suspicious process detected: {process_node.name} (PID: {process_node.pid}) - "
                       f"Score: {process_node.suspicion_score:.2f}")
        if process_node.matched_rules:
            description += f" - Rules: {', '.join(match.rule.rule_name for match in process_node.matched_rules)}"

        # Create an alert event with correct parameters
        alert_event = create_alert_event(
            alert_id=f"ALERT-{process_node.pid}-{datetime.now().timestamp()}",
            severity=process_node.threat_level,
            description=description,
            involved_process_name=process_node.name,
            involved_process_id=process_node.pid,
            involved_process_path=process_node.path,
            related_events=related_events,
            score=int(process_node.suspicion_score),
            response_plan="ISOLATE" if process_node.threat_level == "Critical" else "MONITOR",
            detection_details=alert_details
        )

        # Publish the raw alert to AlertHandler, which revises it and forwards it to the ALERT channel
        await self._broker.publish(Channel.DETECTION_ENGINE, alert_event)

        # Mark that alert was generated for this process
        process_node.alert_generated = True
        process_node.alert_threat_level = process_node.threat_level

        LogManager.get().warning(
            f"Alert generated for {process_node.name} (PID: {process_node.pid}) - "
            f"Threat Level: {process_node.threat_level}, Score: {process_node.suspicion_score:.2f}, "
            f"Matched Rules: {len(process_node.matched_rules)}, Related Events: {len(related_events)}",
            source=self.task_name
        )

    @staticmethod
    def _is_obfuscated_command_line(command_line: str) -> bool:
        """
        Detect if the command line contains obfuscation patterns.
        Common in malware to evade detection.
        """
        if not command_line:
            return False

        cmd_lower = command_line.lower()

        # Check for encoded commands
        obfuscation_patterns = [
            # PowerShell encoding
            '-encodedcommand', '-enc', '-e ',
            'frombase64string', 'convert]::frombase64string',

            # Character substitution and concatenation
            '^', '`', '+' * 3,  # Multiple concatenations

            # String obfuscation
            '[char]', '[byte]',

            # Unusual whitespace or formatting
            '  ' * 5,  # Excessive spacing

            # Environment variable abuse
            '%' * 3,

            # Common obfuscation keywords
            'invoke-expression', 'iex', 'invoke-command', 'icm',
            'invoke-webrequest', 'iwr',
        ]

        # Count obfuscation indicators
        indicator_count = sum(1 for pattern in obfuscation_patterns if pattern in cmd_lower)

        # Check for suspicious character density
        special_chars = sum(1 for c in command_line if c in '^`|&<>;')
        char_density = special_chars / len(command_line) if len(command_line) > 0 else 0

        # Consider obfuscated if multiple indicators or high special char density
        return indicator_count >= 2 or char_density > 0.1

    # ============================================================================
    # PERIODIC TASKS & CLEANUP
    # ============================================================================

    async def _periodic_tree_print(self) -> None:
        """Periodically print process tree for debugging"""
        while self.should_continue():
            await asyncio.sleep(30)  # Print every 30 seconds

            try:
                tree_stats = self.process_tree.get_tree_statistics()
                LogManager.get().info(
                    f"Process Tree Statistics: {tree_stats['total_processes']} processes, "
                    f"Threats - Critical: {tree_stats['threat_distribution']['Critical']}, "
                    f"High: {tree_stats['threat_distribution']['High']}, "
                    f"Medium: {tree_stats['threat_distribution']['Medium']}, "
                    f"Low: {tree_stats['threat_distribution']['Low']}",
                    source=self.task_name
                )
            except Exception as e:
                LogManager.get().error(f"Error printing tree stats: {e}", source=self.task_name)

    async def _cleanup_impl(self) -> None:
        """Cleanup when the detection engine stops"""
        LogManager.get().info("Detection Engine stopping...", source=self.task_name)

        # Cancel periodic tasks
        if self._tree_print_task:
            self._tree_print_task.cancel()
            try:
                await self._tree_print_task
            except asyncio.CancelledError:
                pass

        # Cleanup old processes
        removed = self.process_tree.cleanup_dead_processes()
        LogManager.get().info(f"Cleaned up {removed} dead processes", source=self.task_name)

