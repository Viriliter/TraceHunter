"""
Detection Engine - Core component for analyzing events and detecting malicious patterns
"""
import asyncio
import heapq
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Deque, Tuple
from dataclasses import dataclass, field
from enum import Enum
import psutil

from backend.monitors.filesystem_monitor import FilesystemMonitor
from backend.monitors.registery_monitor import RegistryMonitor
from backend.monitors.process_monitor import ProcessMonitor
from backend.monitors.network_monitor import NetworkMonitor
from backend.core.base_task import BaseTask
from backend.core.channel import Channel
from backend.core.event import Event, EventType, create_alert_event
from backend.utils.logging import LogManager
from backend.utils.utility import  resolve_ppid

class RuleConfidence(Enum):
    """Confidence levels for detection rules"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM_HIGH = "MEDIUM-HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RuleCategory(Enum):
    """Categories for detection rules"""
    CORE_ENCRYPTION_SABOTAGE = "Core Encryption & Sabotage"
    DEFENSE_EVASION_STEALTH = "Defense Evasion & Stealth"
    DISCOVERY_LATERAL_MOVEMENT = "Discovery & Lateral Movement"
    IMPACT_EXTORTION = "Impact & Extortion"
    BEHAVIORAL_ANOMALIES = "Behavioral Anomalies"


@dataclass
class DetectionRule:
    """Represents a detection rule with scoring"""
    rule_id: str
    name: str
    description: str
    category: RuleCategory
    confidence: RuleConfidence
    score: int
    time_window_seconds: int = 60


@dataclass
class RuleMatch:
    """Represents a triggered rule match"""
    rule: DetectionRule
    timestamp: datetime
    process_id: int
    details: Dict
    related_event_ids: List[str] = field(default_factory=list)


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
    is_signed: bool = False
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
            # registry_operations
            if getattr(node.registry_operations, "maxlen", None) and node.registry_operations.maxlen and node.registry_operations.maxlen > new_maxlen:
                node.registry_operations = deque(list(node.registry_operations)[-new_maxlen:], maxlen=new_maxlen)
                updated += 1
            # network_operations
            if getattr(node.network_operations, "maxlen", None) and node.network_operations.maxlen and node.network_operations.maxlen > new_maxlen:
                node.network_operations = deque(list(node.network_operations)[-new_maxlen:], maxlen=new_maxlen)
                updated += 1
        return updated

    def _serialize_datetime(self, dt) -> Optional[str]:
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

    def _serialize_node(self, node: ProcessNode, include_events: bool = False) -> Dict:
        """
        Serialize a single ProcessNode to a JSON-compatible dictionary.

        Args:
            node: ProcessNode to serialize
            include_events: If True, includes detailed event information (can be large)

        Returns:
            Dictionary representation of the node
        """
        serialized = {
            "pid": node.pid,
            "ppid": node.ppid,
            "name": node.name,
            "path": node.path,
            "creation_time": self._serialize_datetime(node.creation_time),
            "is_active": node.is_active,
            "termination_time": self._serialize_datetime(node.termination_time),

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
                        "timestamp": self._serialize_datetime(match.timestamp),
                        "details": match.details,
                    }
                    for match in node.matched_rules
                ],
            },

            # Module hashes
            "module_hashes": node.module_hashes,

            # Temporal tracking
            "temporal": {
                "last_activity_time": self._serialize_datetime(node.last_activity_time),
                "activity_window_start": self._serialize_datetime(node.activity_window_start),
                "file_write_rate": len(node.file_write_timestamps),
            },
        }

        # Optionally include detailed event information
        if include_events:
            serialized["events"] = {
                "file_operations_count": len(node.file_operations),
                "registry_operations_count": len(node.registry_operations),
                "network_operations_count": len(node.network_operations),
                # Include last few events as samples
                "recent_file_operations": [
                    {
                        "event_id": event.get_id(),
                        "timestamp": self._serialize_datetime(event.metadata.timestamp),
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
                str(pid): self._serialize_node(node, include_events)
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
                str(pid): self._serialize_node(node, include_events)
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
                str(node.pid): self._serialize_node(node, include_events)
                for node in all_nodes
            },
        }

        if pretty:
            return json.dumps(subtree_data, indent=2, ensure_ascii=False)
        else:
            return json.dumps(subtree_data, ensure_ascii=False)


class DetectionEngine(BaseTask):
    """Main detection engine that analyzes events and detects malicious patterns"""

    task_name = "DetectionEngine"

    def __init__(self, broker):
        super().__init__(broker)
        self.process_tree = ProcessTree()

        # Initialize detection rules
        self._rules = self._initialize_detection_rules()

        # Detection thresholds (can be loaded from config)
        self.thresholds = {
            # Blitzkrieg Encryption thresholds
            'blitzkrieg_file_count': 100,
            'blitzkrieg_time_window': 60,
            'blitzkrieg_files_per_second': 10,
            'blitzkrieg_sustained_seconds': 5,

            # General thresholds
            'high_entropy_threshold': 7.0,
            'diverse_extensions_threshold': 5,
            'mass_deletion_threshold': 20,
            'time_window_seconds': 60,
            'suspicion_score_alert_threshold': 70.0,

            # Network thresholds
            'data_exfiltration_mb': 100,
            'data_exfiltration_window': 300,  # 5 minutes

            # Reconnaissance thresholds
            'high_volume_read_operations': 50,
            'reconnaissance_time_window': 180,

            # Multi-category requirement
            'multi_category_threshold': 2,  # Require hits from 2+ categories for high-impact actions
        }

        # Rule score mapping based on confidence
        self.confidence_scores = {
            RuleConfidence.CRITICAL: 100,
            RuleConfidence.HIGH: 50,
            RuleConfidence.MEDIUM_HIGH: 35,
            RuleConfidence.MEDIUM: 25,
            RuleConfidence.LOW: 10,
        }

        # Suspicious command-line patterns
        self.suspicious_cmd_patterns = [
            r'-EncodedCommand',
            r'Invoke-WebRequest',
            r'Delete\s+Shadows',
            r'shadowcopy',
            r'vssadmin\s+delete\s+shadows',
            r'wmic\s+shadowcopy\s+delete',
            r'bcdedit.*recoveryenabled.*no',
            r'certutil.*-decode',
        ]

        # Known ransom note filenames
        self.ransom_note_patterns = [
            r'README\.txt',
            r'HOW_TO_DECRYPT',
            r'DECRYPT_INSTRUCTIONS',
            r'YOUR_FILES_ARE_ENCRYPTED',
            r'RECOVERY_INSTRUCTIONS',
            r'.*_ENCRYPTED.*\.txt',
            r'.*_RANSOM.*\.txt',
        ]

        # System processes that should not run from unusual locations
        self.system_process_names = {
            'lsass.exe', 'csrss.exe', 'svchost.exe', 'smss.exe', 'winlogon.exe'
        }

        # Living off the Land binaries
        self.lotl_binaries = {
            'powershell.exe', 'cmd.exe', 'wmic.exe', 'bcdedit.exe',
            'certutil.exe', 'bitsadmin.exe', 'regsvr32.exe', 'mshta.exe'
        }

        # Standard system directories
        self.standard_system_dirs = [
            r'C:\\Windows\\System32',
            r'C:\\Windows\\SysWOW64',
        ]

        # Activity pattern tracking
        self._recent_activities: Dict[int, List[datetime]] = defaultdict(list)

        # Periodic task reference
        self._tree_print_task: Optional[asyncio.Task] = None

    # ============================================================================
    # INITIALIZATION & CONFIGURATION
    # ============================================================================

    def _initialize_detection_rules(self) -> Dict[str, DetectionRule]:
        """Initialize all detection rules based on OVERVIEW.md specification"""
        rules = {}

        # Rule Category 1: Core Encryption & Sabotage
        rules['blitzkrieg_encryption'] = DetectionRule(
            rule_id='1.1',
            name='Blitzkrieg Encryption',
            description='Catches ransomware that encrypts files as fast as possible',
            category=RuleCategory.CORE_ENCRYPTION_SABOTAGE,
            confidence=RuleConfidence.CRITICAL,
            score=100,
            time_window_seconds=60
        )

        rules['early_stage_encryption'] = DetectionRule(
            rule_id='1.1b',
            name='Early-Stage Encryption Detection',
            description='Catches ransomware in early stages with fewer encrypted files',
            category=RuleCategory.CORE_ENCRYPTION_SABOTAGE,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=30
        )

        rules['silent_preparation'] = DetectionRule(
            rule_id='1.2',
            name='Silent Preparation',
            description='Detects disabling of system recovery before encryption',
            category=RuleCategory.CORE_ENCRYPTION_SABOTAGE,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=120
        )

        rules['bootstrap_destroy'] = DetectionRule(
            rule_id='1.3',
            name='Bootstrap & Destroy',
            description='Catches staged ransomware where dropper launches payload',
            category=RuleCategory.CORE_ENCRYPTION_SABOTAGE,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=30
        )

        # Rule Category 2: Defense Evasion & Stealth
        rules['lotl_ransomware'] = DetectionRule(
            rule_id='2.1',
            name='Living Off the Land Ransomware',
            description='Detects ransomware using built-in system tools',
            category=RuleCategory.DEFENSE_EVASION_STEALTH,
            confidence=RuleConfidence.MEDIUM_HIGH,
            score=35,
            time_window_seconds=60
        )

        rules['process_masquerading'] = DetectionRule(
            rule_id='2.2',
            name='Process Masquerading',
            description='Catches ransomware mimicking legitimate system processes',
            category=RuleCategory.DEFENSE_EVASION_STEALTH,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=60
        )

        rules['timestomping'] = DetectionRule(
            rule_id='2.3',
            name='Timestomping Indicator',
            description='Detects file timestamp modification to hide tracks',
            category=RuleCategory.DEFENSE_EVASION_STEALTH,
            confidence=RuleConfidence.MEDIUM,
            score=25,
            time_window_seconds=60
        )

        # Rule Category 3: Discovery & Lateral Movement
        rules['reconnaissance'] = DetectionRule(
            rule_id='3.1',
            name='Reconnaissance before the Storm',
            description='Detects file enumeration before encryption',
            category=RuleCategory.DISCOVERY_LATERAL_MOVEMENT,
            confidence=RuleConfidence.MEDIUM_HIGH,
            score=35,
            time_window_seconds=180
        )

        rules['network_spider'] = DetectionRule(
            rule_id='3.2',
            name='Network Spider',
            description='Catches ransomware encrypting network drives',
            category=RuleCategory.DISCOVERY_LATERAL_MOVEMENT,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=60
        )

        # Rule Category 4: Impact & Extortion
        rules['double_extortion'] = DetectionRule(
            rule_id='4.1',
            name='Double Extortion Fulfillment',
            description='Detects data exfiltration before encryption',
            category=RuleCategory.IMPACT_EXTORTION,
            confidence=RuleConfidence.CRITICAL,
            score=100,
            time_window_seconds=600  # 10 minutes
        )

        rules['ransom_note_deployment'] = DetectionRule(
            rule_id='4.2',
            name='Ransom Note Deployment',
            description='Detects ransom note creation',
            category=RuleCategory.IMPACT_EXTORTION,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=60
        )

        rules['wallpaper_change'] = DetectionRule(
            rule_id='4.3',
            name='Wallpaper Change',
            description='Catches ransomware changing desktop wallpaper',
            category=RuleCategory.IMPACT_EXTORTION,
            confidence=RuleConfidence.HIGH,
            score=50,
            time_window_seconds=60
        )

        return rules

    # ============================================================================
    # MAIN EVENT LOOP & PROCESSING
    # ============================================================================

    async def _run_impl(self) -> None:
        """Main loop: process monitor events and perform detection"""
        LogManager.get().info("Detection Engine started and listening for monitor events...", source=self.task_name)

        # Start periodic tree printing task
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

            # Log received events for debugging
            LogManager.get().trace(
                f"Processing event: provider={event.get_provider()}, activity={activity}, "
                f"process={process_name} (PID: {process_id})",
                source=self.task_name
            )

            # Ensure process is tracked in tree
            ppid = resolve_ppid(process_id)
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

            # Update threat level and generate alerts if needed
            await self._evaluate_and_alert(process_node)

        except Exception as e:
            LogManager.get().error(f"Error processing event: {e}", source=self.task_name)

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
                ext = file_path.rsplit('.', 1)[-1].lower()
                process_node.file_extensions_modified.add(ext)

                # Check for ransomware extensions
                ransomware_extensions = [
                    'encrypted', 'locked', 'crypto', 'crypt', 'enc',
                    'locky', 'cerber', 'zepto', 'wannacry', 'ryuk'
                ]
                if ext in ransomware_extensions:
                    process_node.suspicion_score += 15.0
                    LogManager.get().warning(
                        f"Ransomware extension detected: {file_path} by {process_node.name} (PID: {process_node.pid})",
                        source=self.task_name
                    )

        elif activity == FilesystemMonitor.ActivityTypes.FILE_DELETION:
            process_node.files_deleted += 1

        elif activity == FilesystemMonitor.ActivityTypes.FILE_MODIFICATION:
            process_node.files_modified += 1
            process_node.file_write_timestamps.append(datetime.now())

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

        elif activity == "RansomNoteCreated":
            process_node.has_ransom_note_created = True
            process_node.suspicion_score += 30.0
            LogManager.get().warning(
                f"Ransom note creation detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )

        # Check for high entropy files and add immediate suspicion score
        entropy = details.get("entropy", -1)
        if isinstance(entropy, (int, float)) and entropy > self.thresholds['high_entropy_threshold']:
            process_node.high_entropy_files += 1
            # Add suspicion score for each high-entropy file
            process_node.suspicion_score += 2.5

            # Extra score if we're seeing a pattern (multiple high-entropy files)
            if process_node.high_entropy_files >= 3:
                process_node.suspicion_score += 5.0

            if process_node.high_entropy_files >= 5:
                LogManager.get().warning(
                    f"Multiple high-entropy files detected: {process_node.high_entropy_files} files by {process_node.name} (PID: {process_node.pid})",
                    source=self.task_name
                )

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

        # Check for wallpaper change
        if "Desktop\\Wallpaper" in target_object or "Control Panel\\Desktop" in target_object:
            process_node.suspicion_score += 15.0
            LogManager.get().warning(
                f"Wallpaper registry modification detected by {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )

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
                    elif indicator == "high_frequency":
                        process_node.suspicion_score += 15.0
                        LogManager.get().warning(
                            f"High-frequency beaconing detected: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                            source=self.task_name
                        )
                    elif indicator.startswith("suspicious_port_"):
                        port_num = indicator.split("_")[-1]
                        process_node.suspicion_score += 18.0
                        LogManager.get().warning(
                            f"Connection to suspicious port {port_num}: {process_node.name} (PID: {process_node.pid}) -> {remote_ip}:{remote_port}",
                            source=self.task_name
                        )

            # Check for connections to multiple unique IPs (potential C2 or lateral movement)
            if len(process_node.external_ips_contacted) > 10:
                process_node.suspicion_score += 8.0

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

                # Check for data exfiltration pattern (large cumulative uploads)
                total_mb = process_node.network_uploads_bytes / (1024 * 1024)
                if total_mb > 100:  # More than 100 MB total
                    process_node.suspicion_score += 15.0
                    LogManager.get().warning(
                        f"Potential data exfiltration: {process_node.name} (PID: {process_node.pid}) uploaded {total_mb:.2f} MB total",
                        source=self.task_name
                    )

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

        # Check for connections from unsigned/suspicious processes
        if not process_node.is_signed and is_suspicious:
            process_node.suspicion_score += 10.0
            LogManager.get().warning(
                f"Unsigned process with suspicious network activity: {process_node.name} (PID: {process_node.pid})",
                source=self.task_name
            )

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

            # Extract command line if available
            command_line = details.get("command_line")
            if command_line:
                process_node.command_line = command_line

                # Check for command line obfuscation
                if self._is_obfuscated_command_line(command_line):
                    process_node.uses_obfuscated_command_line = True
                    process_node.suspicion_score += 15.0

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

                # Check if spawned from suspicious parent
                parent = self.process_tree.get_parent(process_node.pid)
                if parent and parent.suspicion_score > 50:
                    process_node.spawned_from_suspicious_parent = True
                    process_node.suspicion_score += 20.0

            # User context
            if "user" in details:
                process_node.user = details.get("user")

            # Update parent info from event details if available
            parent_pid = details.get("parent_process_id")
            if parent_pid and parent_pid != process_node.ppid:
                # Update parent PID if event provides better info
                process_node.ppid = parent_pid
                # Re-link to parent in tree
                if parent_pid in self.process_tree._processes:
                    self.process_tree._processes[parent_pid].children.add(process_node.pid)
                else:
                    self.process_tree._add_parent_chain(parent_pid)
                    if parent_pid in self.process_tree._processes:
                        self.process_tree._processes[parent_pid].children.add(process_node.pid)

            LogManager.get().debug(
                f"Process created: {process_node.name} (PID: {process_node.pid}, PPID: {process_node.ppid})",
                source=self.task_name
            )

        elif activity == ProcessMonitor.ActivityTypes.PROCESS_TERMINATION:
            # Process terminated - update process state in tree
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

                # Note: Keep process in tree for forensic analysis
                # Don't remove it immediately as it may be needed for correlation

        elif activity == ProcessMonitor.ActivityTypes.MODULE_LOAD:
            # Module (DLL/EXE) load event from Sysmon Event ID 7
            module_name = details.get("module_name", "").lower()
            module_path = details.get("module_path", "")
            is_signed = details.get("is_signed", False)
            is_crypto_library = details.get("is_crypto_library", False)
            signature_status = details.get("signature_status", "Unknown")
            signature = details.get("signature", "")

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

            # Detect whether module is suspicious or not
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

        # Factor 2: Signature analysis (weighted)
        signature_score = 0.0
        if not is_signed:
            if not is_system_dir and not is_program_files:
                signature_score += 4.0
                reasons.append("unsigned from non-standard location")

        if signature_status == "Invalid":
            signature_score += 8.0
            reasons.append("invalid signature")
        elif signature_status == "Unavailable" and not is_system_dir:
            signature_score += 2.0

        # Factor 3: Process context analysis
        context_score = 0.0

        # Check if parent process is suspicious
        parent = self.process_tree.get_parent(process_node.pid)
        if parent and parent.suspicion_score > 50:
            context_score += 5.0
            reasons.append(f"parent process ({parent.name}) is suspicious")

        # Check if process itself already has high suspicion
        if process_node.suspicion_score > 60:
            context_score += 3.0
            reasons.append("process already flagged as suspicious")

        # Check if this process has unusual behavior
        if process_node.high_entropy_files > 5:
            context_score += 4.0
            reasons.append("process created high-entropy files")

        # Factor 4: Module name analysis
        name_score = 0.0
        suspicious_names = [
            'inject', 'loader', 'payload', 'stub', 'dropper',
            'crypt', 'lock', 'ransom', 'encrypt'
        ]

        for suspicious_keyword in suspicious_names:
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

        # Check if crypto library was recently loaded by same process
        if process_node.crypto_libraries_loaded and not is_signed:
            behavior_score += 5.0
            reasons.append("unsigned module after crypto library load")

        # Check if process made shadow copy deletions
        if process_node.has_shadow_copy_deletion:
            behavior_score += 6.0
            reasons.append("process deleted shadow copies")

        # Factor 6: Malicious crypto library usage patterns
        crypto_score = 0.0

        # Common crypto DLLs used by ransomware and malware
        # These are legitimate crypto libraries, but suspicious when used by non-signed executables
        # from unusual locations
        malware_common_crypto_dlls = {
            # OpenSSL variants (heavily used by ransomware)
            'libeay32.dll': 'OpenSSL crypto library',
            'ssleay32.dll': 'OpenSSL SSL library',
            'libcrypto-1_1.dll': 'OpenSSL 1.1 crypto',
            'libcrypto-1_1-x64.dll': 'OpenSSL 1.1 crypto (x64)',
            'libssl-1_1.dll': 'OpenSSL 1.1 SSL',
            'libssl-1_1-x64.dll': 'OpenSSL 1.1 SSL (x64)',
            'libcrypto-3.dll': 'OpenSSL 3.0 crypto',
            'libcrypto-3-x64.dll': 'OpenSSL 3.0 crypto (x64)',

            # Crypto++ library
            'cryptopp.dll': 'Crypto++ library',
            'cryptlib.dll': 'Crypto++ library variant',

            # Botan crypto library
            'botan.dll': 'Botan crypto library',
            'botan-2.dll': 'Botan crypto library v2',

            # libsodium (modern crypto library, used by some ransomware)
            'libsodium.dll': 'libsodium crypto library',
            'libsodium-23.dll': 'libsodium crypto library',

            # Mbed TLS (formerly PolarSSL)
            'mbedtls.dll': 'Mbed TLS library',
            'mbedcrypto.dll': 'Mbed crypto library',

            # LibTomCrypt
            'libtomcrypt.dll': 'LibTomCrypt library',

            # GnuTLS
            'libgnutls.dll': 'GnuTLS library',
            'libgcrypt.dll': 'GnuTLS crypto component',

            # WolfSSL (formerly CyaSSL)
            'wolfssl.dll': 'WolfSSL library',
            'cyassl.dll': 'CyaSSL (old WolfSSL)',

            # ChaCha20/Poly1305 implementations
            'chacha20.dll': 'ChaCha20 cipher',
            'poly1305.dll': 'Poly1305 MAC',
        }

        # Check if this module is a commonly abused crypto library
        if module_name.lower() in malware_common_crypto_dlls:
            crypto_lib_name = malware_common_crypto_dlls[module_name.lower()]

            # Higher score if unsigned from non-standard location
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

        # Check for embedded/statically linked crypto indicators
        crypto_related_patterns = [
            'aes', 'rsa', 'chacha', 'salsa', 'serpent', 'twofish',
            'blowfish', 'rc4', 'rc6', 'des', '3des', 'sha256', 'sha512',
            'x25519', 'ed25519', 'curve25519'
        ]

        for pattern in crypto_related_patterns:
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

        # Rule 1.1: Blitzkrieg Encryption
        if await self._check_blitzkrieg_encryption(process_node, now):
            self._add_rule_match(process_node, 'blitzkrieg_encryption', {
                'high_entropy_files': process_node.high_entropy_files,
                'diverse_extensions': len(process_node.file_extensions_modified),
                'files_per_second': self._calculate_file_write_rate(process_node)
            })

        # Rule 1.1b: Early-Stage Encryption Detection
        if await self._check_early_stage_encryption(process_node, now):
            self._add_rule_match(process_node, 'early_stage_encryption', {
                'high_entropy_files': process_node.high_entropy_files,
                'diverse_extensions': len(process_node.file_extensions_modified),
                'files_per_second': self._calculate_file_write_rate(process_node)
            })

        # Rule 1.2: Silent Preparation
        if await self._check_silent_preparation(process_node, now):
            self._add_rule_match(process_node, 'silent_preparation', {
                'shadow_copy_deletion': True,
                'subsequent_encryption': True
            })

        # Rule 1.3: Bootstrap & Destroy
        if await self._check_bootstrap_destroy(process_node, now):
            self._add_rule_match(process_node, 'bootstrap_destroy', {
                'unsigned_child': True,
                'rapid_encryption': True
            })

        # Rule 2.1: Living Off the Land
        if await self._check_lotl_ransomware(process_node, now):
            self._add_rule_match(process_node, 'lotl_ransomware', {
                'suspicious_command': process_node.command_line,
                'system_tool_abuse': True
            })

        # Rule 2.2: Process Masquerading
        if await self._check_process_masquerading(process_node, now):
            self._add_rule_match(process_node, 'process_masquerading', {
                'process_name': process_node.name,
                'unusual_path': process_node.path
            })

        # Rule 2.3: Timestomping
        if await self._check_timestomping(process_node, now):
            self._add_rule_match(process_node, 'timestomping', {
                'timestamp_modifications': True
            })

        # Rule 3.1: Reconnaissance
        if await self._check_reconnaissance(process_node, now):
            self._add_rule_match(process_node, 'reconnaissance', {
                'read_operations': 'high',
                'followed_by_writes': True
            })

        # Rule 3.2: Network Spider
        if await self._check_network_spider(process_node, now):
            self._add_rule_match(process_node, 'network_spider', {
                'network_shares_accessed': len(process_node.directories_accessed),
                'simultaneous_encryption': True
            })

        # Rule 4.1: Double Extortion
        if await self._check_double_extortion(process_node, now):
            self._add_rule_match(process_node, 'double_extortion', {
                'data_uploaded_mb': process_node.network_uploads_bytes / (1024 * 1024),
                'followed_by_encryption': True
            })

        # Rule 4.2: Ransom Note Deployment
        if await self._check_ransom_note_deployment(process_node, now):
            self._add_rule_match(process_node, 'ransom_note_deployment', {
                'ransom_note_created': True,
                'multiple_directories': True
            })

        # Rule 4.3: Wallpaper Change
        if await self._check_wallpaper_change(process_node, now):
            self._add_rule_match(process_node, 'wallpaper_change', {
                'wallpaper_modified': True,
                'high_risk_score': True
            })

    # ============================================================================
    # RULE CHECKING METHODS (organized by rule category)
    # ============================================================================

    # Category 1: Core Encryption & Sabotage
    async def _check_blitzkrieg_encryption(self, node: ProcessNode, now: datetime) -> bool:
        """Check for rapid high-entropy file encryption pattern"""
        time_window = timedelta(seconds=self.thresholds['blitzkrieg_time_window'])

        # Check if we have >100 high-entropy files
        if node.high_entropy_files < self.thresholds['blitzkrieg_file_count']:
            return False

        # Check diverse file extensions
        if len(node.file_extensions_modified) < self.thresholds['diverse_extensions_threshold']:
            return False

        # Check file write rate (10 files/second sustained for 5 seconds)
        rate = self._calculate_file_write_rate(node)
        if rate >= self.thresholds['blitzkrieg_files_per_second']:
            return True

        return False

    async def _check_early_stage_encryption(self, node: ProcessNode, now: datetime) -> bool:
        """Check for early-stage encryption with fewer encrypted files"""
        # Check if we have >10 high-entropy files (early detection)
        if node.high_entropy_files < 10:
            return False

        # Check diverse file extensions (at least 3 different extensions)
        if len(node.file_extensions_modified) < 3:
            return False

        # Check file write rate (2 files/second sustained for 10 seconds)
        rate = self._calculate_file_write_rate(node)
        if rate >= 2.0:
            return True

        return False

    async def _check_silent_preparation(self, node: ProcessNode, now: datetime) -> bool:
        """Check for shadow copy deletion followed by encryption"""
        if not node.has_shadow_copy_deletion:
            return False

        # Check if process or its children have high-entropy writes within 120 seconds
        descendants = self.process_tree.get_descendants(node.pid)
        for desc in descendants + [node]:
            if desc.high_entropy_files > 10:
                return True

        return False

    async def _check_bootstrap_destroy(self, node: ProcessNode, now: datetime) -> bool:
        """Check for dropper spawning unsigned child that encrypts files"""
        children = self.process_tree.get_children(node.pid)

        for child in children:
            # Check if child is unsigned and has blitzkrieg pattern
            if not child.is_signed and child.high_entropy_files > 50:
                # Check timing: within 30 seconds
                time_diff = (child.creation_time - node.creation_time).total_seconds()
                if 0 < time_diff < 30:
                    return True

        return False

    # Category 2: Defense Evasion & Stealth
    async def _check_lotl_ransomware(self, node: ProcessNode, now: datetime) -> bool:
        """Check for Living off the Land binary abuse"""
        # Check if process is a LotL binary
        if node.name.lower() not in self.lotl_binaries:
            return False

        # Check for suspicious command line
        if node.command_line:
            for pattern in self.suspicious_cmd_patterns:
                if re.search(pattern, node.command_line, re.IGNORECASE):
                    # Check if related process has high-entropy writes within 60s
                    children = self.process_tree.get_children(node.pid)
                    for child in children:
                        if child.high_entropy_files > 5:
                            return True

        return False

    async def _check_process_masquerading(self, node: ProcessNode, now: datetime) -> bool:
        """Check for process name mimicking system process from unusual location"""
        if node.name.lower() not in self.system_process_names:
            return False

        if not node.path:
            return False

        # Check if running from non-standard location
        is_standard_location = any(
            node.path.startswith(std_dir) for std_dir in self.standard_system_dirs
        )

        if not is_standard_location:
            # Check if performing file operations
            if node.files_created > 10 or node.high_entropy_files > 0:
                return True

        return False

    async def _check_timestomping(self, node: ProcessNode, now: datetime) -> bool:
        """Check for timestamp modification combined with high-entropy writes"""
        # This would require tracking timestamp modifications from filesystem events
        # For now, check if high entropy writes are present
        if node.high_entropy_files > 10:
            # Check if files_modified is disproportionately high
            if node.files_modified > node.files_created * 2:
                return True

        return False

    # Category 3: Discovery & Lateral Movement
    async def _check_reconnaissance(self, node: ProcessNode, now: datetime) -> bool:
        """Check for file enumeration followed by encryption"""
        # Would require tracking read-only operations vs write operations
        # Check for large directory access followed by writes
        if len(node.directories_accessed) > 10 and node.files_modified > 20:
            return True

        return False

    async def _check_network_spider(self, node: ProcessNode, now: datetime) -> bool:
        """Check for network share encryption"""
        # Check if accessing multiple network shares (paths starting with \\)
        network_shares = [d for d in node.directories_accessed if d.startswith('\\\\')]

        if len(network_shares) >= 2 and node.high_entropy_files > 20:
            return True

        return False

    # Category 4: Impact & Extortion
    async def _check_double_extortion(self, node: ProcessNode, now: datetime) -> bool:
        """Check for data exfiltration followed by encryption"""
        # Check if large data upload followed by encryption
        uploaded_mb = node.network_uploads_bytes / (1024 * 1024)

        if uploaded_mb > self.thresholds['data_exfiltration_mb']:
            # Check if encryption follows within 10 minutes
            if node.high_entropy_files > 50:
                return True

        return False

    async def _check_ransom_note_deployment(self, node: ProcessNode, now: datetime) -> bool:
        """Check for ransom note creation"""
        if not node.has_ransom_note_created:
            return False

        # Check if also performing encryption
        if node.high_entropy_files > 5:
            return True

        return False

    async def _check_wallpaper_change(self, node: ProcessNode, now: datetime) -> bool:
        """Check for wallpaper change by high-risk process"""
        # Check if registry operations include wallpaper change
        for event in node.registry_operations:
            payload = event.get_payload()
            activity = payload.get("activity")
            details = payload.get("details", {})

            if activity == "RegistryWrite":
                registry_path = details.get("RegistryPath", "")
                if "Desktop\\Wallpaper" in registry_path:
                    # Check if process has high risk score
                    if node.suspicion_score > 40:
                        return True

        return False

    # ============================================================================
    # SCORING & THREAT EVALUATION
    # ============================================================================

    def _calculate_file_write_rate(self, node: ProcessNode) -> float:
        """Calculate files written per second in recent window"""
        if not node.file_write_timestamps:
            return 0.0

        now = datetime.now()
        recent_window = timedelta(seconds=5)

        recent_writes = [ts for ts in node.file_write_timestamps if (now - ts) < recent_window]

        if len(recent_writes) < 2:
            return 0.0

        return len(recent_writes) / 5.0

    def _add_rule_match(self, node: ProcessNode, rule_key: str, details: Dict) -> None:
        """Add a rule match and update suspicion score"""
        rule = self._rules.get(rule_key)
        if not rule:
            return

        # Check if rule already matched recently (avoid duplicates)
        now = datetime.now()
        for match in node.matched_rules:
            if match.rule.rule_id == rule.rule_id:
                time_diff = (now - match.timestamp).total_seconds()
                if time_diff < 30:  # Don't re-trigger same rule within 30s
                    return

        # Create rule match
        match = RuleMatch(
            rule=rule,
            timestamp=now,
            process_id=node.pid,
            details=details
        )

        node.matched_rules.append(match)
        node.suspicion_score += rule.score

        LogManager.get().warning(
            f"Rule matched: [{rule.confidence.value}] {rule.name} - "
            f"PID {node.pid} ({node.name}) - Score +{rule.score}",
            source=self.task_name
        )

    async def _evaluate_and_alert(self, process_node: ProcessNode) -> None:
        """Evaluate process threat and generate alerts if needed"""
        # Use raw suspicion score for threat level calculation
        # Child processes should be evaluated on their own merit, not diminished by parent innocence
        raw_score = process_node.suspicion_score

        # Update threat level based on raw score
        self._update_threat_level_by_score(process_node, raw_score)

        # Check multi-category requirement for high-impact alerts
        categories_hit = set(match.rule.category for match in process_node.matched_rules)

        LogManager.get().trace(f"Evaluating thread... PID {process_node.pid} Score:{raw_score}", source=self.task_name)

        # Generate alert if threshold exceeded (using raw score)
        if raw_score >= self.thresholds['suspicion_score_alert_threshold']:
            # For critical/high severity, require multiple category hits
            if process_node.threat_level in ["Critical", "High"]:
                if len(categories_hit) >= self.thresholds['multi_category_threshold']:
                    LogManager.get().trace(f"Generating alert for PID {process_node.pid} ({process_node.name}) - hit multiple category", source=self.task_name)
                    await self._generate_alert(process_node, raw_score, categories_hit)
                else:
                    LogManager.get().trace(
                        f"No alert for PID {process_node.pid} ({process_node.name}) - "
                        f"Insufficient category hits ({len(categories_hit)}) for high severity.",
                        source=self.task_name
                    )
                    await self._generate_alert(process_node, raw_score, categories_hit)
            else:
                LogManager.get().trace(f"Generating alert for PID {process_node.pid} ({process_node.name})", source=self.task_name)
                await self._generate_alert(process_node, raw_score, categories_hit)
        else:
            LogManager.get().trace(
                f"No alert generated for PID {process_node.pid} ({process_node.name}) - "
                f"Score {raw_score:.1f} below threshold.",
                source=self.task_name
            )

    def _compute_innocence_multiplier(self, process_node: ProcessNode, min_multiplier: float = 0.5) -> float:
        """
        Compute an innocence multiplier based on ancestor suspicion scores.
        Implements: "Every child process is as innocent as its parent"

        Logic: If parents are MALICIOUS (high score), children inherit suspicion (multiplier increases).
               If parents are INNOCENT (low score), children get benefit of doubt (multiplier decreases).
        """
        ancestors = self.process_tree.get_ancestors(process_node.pid)
        if not ancestors:
            return 1.0

        # Calculate average parent maliciousness
        total_maliciousness = 0.0
        for ancestor in ancestors:
            anc_score = max(0.0, min(ancestor.suspicion_score, 100.0))
            maliciousness = anc_score / 100.0  # 0.0 = innocent, 1.0 = malicious
            total_maliciousness += maliciousness

        avg_maliciousness = total_maliciousness / len(ancestors)

        # If parents are malicious, increase multiplier (up to 1.3x)
        # If parents are innocent, decrease multiplier (down to 0.5x)
        if avg_maliciousness > 0.5:
            # Malicious parents: boost child score
            multiplier = 1.0 + (avg_maliciousness - 0.5) * 0.6  # Range: 1.0 to 1.3
        else:
            # Innocent parents: reduce child score
            multiplier = 0.5 + avg_maliciousness  # Range: 0.5 to 1.0

        return max(min_multiplier, min(multiplier, 1.3))

    def _update_threat_level_by_score(self, process_node: ProcessNode, effective_score: float) -> None:
        """
        Update threat level based on effective suspicion score with detailed severity labels.

        Severity Levels:
        - Critical (90+): Immediate ransomware activity detected
        - High (70-89): Strong indicators of malicious behavior
        - Medium (50-69): Suspicious activity requiring investigation
        - Low-Medium (30-49): Minor suspicious indicators
        - Low (0-29): Normal or minimal risk behavior

        Note: Scores above 100 are treated as Critical (100+)
        """

        # Capture old threat level before updating
        old_level = process_node.threat_level

        if effective_score >= 90:
            process_node.threat_level = "Critical"
        elif effective_score >= 70:
            process_node.threat_level = "High"
        elif effective_score >= 50:
            process_node.threat_level = "Medium"
        elif effective_score >= 30:
            process_node.threat_level = "Low-Medium"
        else:
            process_node.threat_level = "Low"

        # Log threat level changes for important transitions
        if old_level != process_node.threat_level and process_node.threat_level in ["Critical", "High", "Medium"]:
            LogManager.get().warning(
                f"Threat level changed for {process_node.name} (PID: {process_node.pid}): "
                f"{old_level} -> {process_node.threat_level} "
                f"(Effective Score: {effective_score:.1f}, Raw Score: {process_node.suspicion_score:.1f})",
                source=self.task_name
            )

    async def _generate_alert(self, process_node: ProcessNode, effective_score: float, categories: Set[RuleCategory]) -> None:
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

        # Build description with matched rules
        matched_rules_desc = ", ".join([
            f"{match.rule.name} ({match.rule.confidence.value})"
            for match in process_node.matched_rules[-5:]  # Last 5 rules
        ])

        description = (
            f"RANSOMWARE ACTIVITY DETECTED - Process {process_node.name} (PID: {process_node.pid}). "
            f"Suspicion Score: {effective_score:.1f}. "
            f"Matched Rules: {matched_rules_desc}. "
            f"File Operations: {process_node.files_created} created, "
            f"{process_node.files_modified} modified, {process_node.files_deleted} deleted. "
            f"High-entropy files: {process_node.high_entropy_files}. "
            f"Categories affected: {', '.join([cat.value for cat in categories])}."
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
        LogManager.get().trace("Publishing alert.....", source=self.task_name)

        # Publish alert to DETECTION_ENGINE channel (AlertHandler will process and forward to frontend)
        await self._broker.publish(Channel.DETECTION_ENGINE, alert)

        LogManager.get().critical(
            f"ALERT GENERATED: {process_node.threat_level} severity - {description}",
            source=self.task_name
        )

        # Reduce score after alert to avoid spam (but don't reset completely)
        process_node.suspicion_score = process_node.suspicion_score * 0.3

    # ============================================================================
    # UTILITY METHODS
    # ============================================================================

    @staticmethod
    def _is_obfuscated_command_line(command_line: str) -> bool:
        """Check if command line contains obfuscation patterns"""
        obfuscation_patterns = [
            r'-e[ncodema]{0,7}\s',  # -enc, -encode, -encoded
            r'frombase64',
            r'[A-Za-z0-9+/]{50,}==',  # Base64 encoded strings
            r'\^',  # Caret obfuscation (e.g., p^o^w^e^r^s^h^e^l^l)
            r'`',  # Backtick obfuscation
            r'"{2,}',  # Multiple quotes
            r'\$\w+\[\d+\]',  # Character substitution ($var[0])
        ]

        for pattern in obfuscation_patterns:
            if re.search(pattern, command_line, re.IGNORECASE):
                return True

        return False

    # ============================================================================
    # LIFECYCLE & CLEANUP
    # ============================================================================

    async def cleanup(self) -> None:
        """Cleanup resources"""
        # Cancel periodic tree print task if running
        if self._tree_print_task and not self._tree_print_task.done():
            self._tree_print_task.cancel()
            try:
                await self._tree_print_task
            except asyncio.CancelledError:
                pass

        LogManager.get().info("Detection Engine stopped.", source=self.task_name)

    async def _periodic_tree_print(self) -> None:
        """Periodically print the simple process hierarchy every 5 seconds"""
        while not self.is_stopped():
            try:
                # Print the simple process hierarchy
                tree_str = self.process_tree.print_simple_hierarchy()
                LogManager.get().trace(f"Process Hierarchy:\n{tree_str}", source=self.task_name)

                # Wait 5 seconds before next print
                await self.sleep(5)
            except Exception as e:
                LogManager.get().error(f"Error in periodic tree print: {e}", source=self.task_name)
                await self.sleep(5)  # Wait before retrying
