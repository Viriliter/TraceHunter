import asyncio
import socket
from collections import defaultdict
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime

import pywintrace

from backend import MessageBroker
from backend.core.channel import Channel
from backend.core.event import create_monitor_event
from backend.utils.logging import LogManager
from backend.utils.utility import (
    ENSURE_ADMIN_PRIVILEGES, resolve_process_name, resolve_process_path,
    create_provider
)
from backend.core.task_manager import TaskManager
from backend.monitors.base_monitor import BaseMonitor


class NetworkMonitor(BaseMonitor):
    """Monitor network activity using ETW (Event Tracing for Windows)."""

    task_name = "NetworkMonitor"

    class ActivityTypes:
        TCP_CONNECT = "TcpConnect"
        TCP_DISCONNECT = "TcpDisconnect"
        TCP_SEND = "TcpSend"
        TCP_RECEIVE = "TcpReceive"
        UDP_SEND = "UdpSend"
        UDP_RECEIVE = "UdpReceive"
        DNS_QUERY = "DnsQuery"
        DNS_RESPONSE = "DnsResponse"

    # Connection tracking configuration
    CONNECTION_TRACKER_CACHE_SIZE = 1000
    TRACKER_CLEANUP_INTERVAL = 120  # Cleanup every 2 minutes
    CONNECTION_AGGREGATION_WINDOW = 5  # Aggregate similar events within 5 seconds

    # Suspicious activity thresholds
    SUSPICIOUS_PORT_SCAN_THRESHOLD = 10  # Connections to 10+ different ports in short time
    SUSPICIOUS_PORT_SCAN_WINDOW = 30  # Within 30 seconds
    HIGH_FREQUENCY_CONNECTION_THRESHOLD = 50  # 50+ connections to same endpoint
    HIGH_FREQUENCY_WINDOW = 60  # Within 60 seconds

    # Common ransomware C2 ports (for detection)
    SUSPICIOUS_PORTS = {
        4444, 4445,  # Metasploit
        6667, 6668, 6669,  # IRC (common C2)
        1337, 31337,  # Leet ports
        8080, 8443,  # Alternative HTTP/HTTPS
        9001, 9050, 9051,  # Tor
    }

    # Known safe ports to reduce noise
    SAFE_PORTS = {
        80, 443,  # HTTP/HTTPS
        53,  # DNS
        123,  # NTP
        445, 139,  # SMB
        3389,  # RDP
    }

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.__etw_job: Optional[pywintrace.ETW] = None

        # Process name cache
        self.__process_name_cache: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
        self.__cache_max_size = 500

        # Connection tracking
        # Track connections: (pid, remote_ip, remote_port) -> {"first_seen": timestamp, "count": int, "last_activity": timestamp}
        self.__connection_tracker: Dict[Tuple[int, str, int], Dict[str, Any]] = {}

        # Port scan detection: pid -> {"ports": set(), "first_scan": timestamp}
        self.__port_scan_tracker: Dict[int, Dict[str, Any]] = {}

        # High frequency connection detection: (pid, remote_ip, remote_port) -> list of timestamps
        self.__frequency_tracker: Dict[Tuple[int, str, int], List[float]] = defaultdict(list)

        # Event aggregation to reduce noise
        self.__last_event_time: Dict[Tuple[int, str, str, int], float] = {}

        self.__last_cleanup_time = datetime.now()

        # Statistics
        self.__stats = {
            "tcp_connects": 0,
            "tcp_disconnects": 0,
            "tcp_send": 0,
            "tcp_receive": 0,
            "udp_send": 0,
            "udp_receive": 0,
            "suspicious_detected": 0,
        }

    def _get_cached_process_info(self, pid: int) -> Tuple[Optional[str], Optional[str]]:
        """Get process name and path from cache or resolve."""
        if pid in self.__process_name_cache:
            return self.__process_name_cache[pid]

        proc_name = resolve_process_name(pid)
        proc_path = resolve_process_path(pid)

        # Cache with size limit
        if len(self.__process_name_cache) < self.__cache_max_size:
            self.__process_name_cache[pid] = (proc_name, proc_path)

        return proc_name, proc_path

    def _cleanup_old_trackers(self) -> None:
        """Periodically cleanup old entries from tracking dictionaries."""
        current_time = datetime.now()

        # Only cleanup periodically
        if (current_time - self.__last_cleanup_time).total_seconds() < self.TRACKER_CLEANUP_INTERVAL:
            return

        self.__last_cleanup_time = current_time
        cutoff_time = current_time.timestamp() - (self.TRACKER_CLEANUP_INTERVAL * 2)

        # Cleanup connection tracker
        keys_to_remove = [
            key for key, data in self.__connection_tracker.items()
            if data.get("last_activity", 0) < cutoff_time
        ]
        for key in keys_to_remove:
            del self.__connection_tracker[key]

        # Cleanup port scan tracker
        port_scan_cutoff = current_time.timestamp() - self.SUSPICIOUS_PORT_SCAN_WINDOW
        pids_to_remove = [
            pid for pid, data in self.__port_scan_tracker.items()
            if data.get("first_scan", 0) < port_scan_cutoff
        ]
        for pid in pids_to_remove:
            del self.__port_scan_tracker[pid]

        # Cleanup frequency tracker
        freq_cutoff = current_time.timestamp() - self.HIGH_FREQUENCY_WINDOW
        for key, timestamps in list(self.__frequency_tracker.items()):
            # Remove old timestamps
            self.__frequency_tracker[key] = [ts for ts in timestamps if ts > freq_cutoff]
            # Remove entry if empty
            if not self.__frequency_tracker[key]:
                del self.__frequency_tracker[key]

        # Cleanup event aggregation tracker
        agg_cutoff = current_time.timestamp() - self.CONNECTION_AGGREGATION_WINDOW
        event_keys_to_remove = [
            key for key, timestamp in self.__last_event_time.items()
            if timestamp < agg_cutoff
        ]
        for key in event_keys_to_remove:
            del self.__last_event_time[key]

        if keys_to_remove or pids_to_remove:
            LogManager.get().trace(
                f"Cleaned up {len(keys_to_remove)} connections, {len(pids_to_remove)} port scan entries",
                source=self.task_name
            )

    def _should_aggregate_event(self, pid: int, activity: str, remote_ip: str, remote_port: int) -> bool:
        """Check if this event should be aggregated (to reduce noise)."""
        event_key = (pid, activity, remote_ip, remote_port)
        current_time = datetime.now().timestamp()

        if event_key in self.__last_event_time:
            time_diff = current_time - self.__last_event_time[event_key]
            if time_diff < self.CONNECTION_AGGREGATION_WINDOW:
                # Too soon, aggregate this event
                return True

        # Update last event time
        self.__last_event_time[event_key] = current_time
        return False

    def _check_port_scan(self, pid: int, remote_port: int, proc_name: str) -> bool:
        """Detect potential port scanning behavior."""
        current_time = datetime.now().timestamp()

        if pid not in self.__port_scan_tracker:
            self.__port_scan_tracker[pid] = {
                "ports": set(),
                "first_scan": current_time
            }

        tracker = self.__port_scan_tracker[pid]

        # Reset if too old
        if current_time - tracker["first_scan"] > self.SUSPICIOUS_PORT_SCAN_WINDOW:
            tracker["ports"] = set()
            tracker["first_scan"] = current_time

        tracker["ports"].add(remote_port)

        # Check if threshold exceeded
        if len(tracker["ports"]) >= self.SUSPICIOUS_PORT_SCAN_THRESHOLD:
            LogManager.get().warning(
                f"Potential port scan detected: {proc_name} (PID: {pid}) "
                f"connected to {len(tracker['ports'])} different ports in {self.SUSPICIOUS_PORT_SCAN_WINDOW}s",
                source=self.task_name
            )
            self.__stats["suspicious_detected"] += 1
            # Reset to avoid repeated alerts
            tracker["ports"] = set()
            tracker["first_scan"] = current_time
            return True

        return False

    def _check_high_frequency_connections(self, pid: int, remote_ip: str, remote_port: int, proc_name: str) -> bool:
        """Detect high-frequency connections to same endpoint."""
        current_time = datetime.now().timestamp()
        freq_key = (pid, remote_ip, remote_port)

        # Add current timestamp
        self.__frequency_tracker[freq_key].append(current_time)

        # Remove old timestamps
        cutoff_time = current_time - self.HIGH_FREQUENCY_WINDOW
        self.__frequency_tracker[freq_key] = [
            ts for ts in self.__frequency_tracker[freq_key] if ts > cutoff_time
        ]

        # Check threshold
        connection_count = len(self.__frequency_tracker[freq_key])
        if connection_count >= self.HIGH_FREQUENCY_CONNECTION_THRESHOLD:
            LogManager.get().warning(
                f"High-frequency connections detected: {proc_name} (PID: {pid}) "
                f"made {connection_count} connections to {remote_ip}:{remote_port} in {self.HIGH_FREQUENCY_WINDOW}s",
                source=self.task_name
            )
            self.__stats["suspicious_detected"] += 1
            # Reset to avoid repeated alerts
            self.__frequency_tracker[freq_key] = []
            return True

        return False

    def _is_suspicious_port(self, port: int) -> bool:
        """Check if port is commonly associated with suspicious activity."""
        return port in self.SUSPICIOUS_PORTS

    def _format_ip_address(self, ip_bytes: bytes) -> str:
        """Format IP address from bytes."""
        try:
            if len(ip_bytes) == 4:
                # IPv4
                return socket.inet_ntoa(ip_bytes)
            elif len(ip_bytes) == 16:
                # IPv6
                return socket.inet_ntop(socket.AF_INET6, ip_bytes)
            else:
                return "Unknown"
        except:
            return "Unknown"

    def _resolve_tcp_event(self, event_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Resolve TCP network event from ETW data."""
        try:
            header = event_data.get("EventHeader", {})
            pid = header.get("ProcessId", 0)

            # Skip system process
            if pid == 4:
                return None

            # Extract network information
            remote_addr = event_data.get("daddr", b"")
            local_addr = event_data.get("saddr", b"")
            remote_port = event_data.get("dport", 0)
            local_port = event_data.get("sport", 0)

            # Format IP addresses
            remote_ip = self._format_ip_address(remote_addr) if remote_addr else "Unknown"
            local_ip = self._format_ip_address(local_addr) if local_addr else "Unknown"

            # Get process info
            proc_name, proc_path = self._get_cached_process_info(pid)

            # Get event opcode to determine activity type
            opcode = header.get("EventDescriptor", {}).get("Opcode", 0)

            return {
                "pid": pid,
                "process_name": proc_name,
                "process_path": proc_path,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "local_ip": local_ip,
                "local_port": local_port,
                "opcode": opcode,
                "size": event_data.get("size", 0)
            }
        except Exception as e:
            LogManager.get().trace(f"Error resolving TCP event: {e}", source=self.task_name)
            return None

    def _resolve_udp_event(self, event_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Resolve UDP network event from ETW data."""
        try:
            header = event_data.get("EventHeader", {})
            pid = header.get("ProcessId", 0)

            # Skip system process
            if pid == 4:
                return None

            # Extract network information
            remote_addr = event_data.get("daddr", b"")
            local_addr = event_data.get("saddr", b"")
            remote_port = event_data.get("dport", 0)
            local_port = event_data.get("sport", 0)

            # Format IP addresses
            remote_ip = self._format_ip_address(remote_addr) if remote_addr else "Unknown"
            local_ip = self._format_ip_address(local_addr) if local_addr else "Unknown"

            # Get process info
            proc_name, proc_path = self._get_cached_process_info(pid)

            return {
                "pid": pid,
                "process_name": proc_name,
                "process_path": proc_path,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "local_ip": local_ip,
                "local_port": local_port,
                "size": event_data.get("size", 0)
            }
        except Exception as e:
            LogManager.get().trace(f"Error resolving UDP event: {e}", source=self.task_name)
            return None

    def _callback(self, event: Tuple[int, Any]) -> None:
        """ETW event callback handler."""
        try:
            event_id, event_data = event
            header = event_data.get("EventHeader", {})
            descriptor = header.get("EventDescriptor", {})
            task = descriptor.get("Task", 0)
            opcode = descriptor.get("Opcode", 0)

            # Periodic cleanup
            self._cleanup_old_trackers()

            resolved_event = None
            activity_type = None

            # TCP events (Task 10 for Microsoft-Windows-TCPIP)
            if task == 10:
                resolved_event = self._resolve_tcp_event(event_data)
                if not resolved_event:
                    return

                # Determine activity based on opcode
                if opcode == 10:  # Connect
                    activity_type = self.ActivityTypes.TCP_CONNECT
                    self.__stats["tcp_connects"] += 1
                elif opcode == 11:  # Disconnect
                    activity_type = self.ActivityTypes.TCP_DISCONNECT
                    self.__stats["tcp_disconnects"] += 1
                elif opcode == 10 or opcode == 12:  # Send
                    activity_type = self.ActivityTypes.TCP_SEND
                    self.__stats["tcp_send"] += 1
                elif opcode == 11 or opcode == 13:  # Receive
                    activity_type = self.ActivityTypes.TCP_RECEIVE
                    self.__stats["tcp_receive"] += 1

            # UDP events (Task 17 for Microsoft-Windows-TCPIP)
            elif task == 17:
                resolved_event = self._resolve_udp_event(event_data)
                if not resolved_event:
                    return

                if opcode == 10:  # Send
                    activity_type = self.ActivityTypes.UDP_SEND
                    self.__stats["udp_send"] += 1
                elif opcode == 11:  # Receive
                    activity_type = self.ActivityTypes.UDP_RECEIVE
                    self.__stats["udp_receive"] += 1

            if not resolved_event or not activity_type:
                return

            # Skip whitelisted processes (optional)
            # if resolved_event["process_name"] in ConfigurationManager.get().WHITE_LIST_PROCESSES:
            #     return

            # Check for aggregation (reduce noise)
            if self._should_aggregate_event(
                resolved_event["pid"],
                activity_type,
                resolved_event["remote_ip"],
                resolved_event["remote_port"]
            ):
                return

            # Track connections
            conn_key = (resolved_event["pid"], resolved_event["remote_ip"], resolved_event["remote_port"])
            current_time = datetime.now().timestamp()

            if conn_key not in self.__connection_tracker:
                self.__connection_tracker[conn_key] = {
                    "first_seen": current_time,
                    "count": 0,
                    "last_activity": current_time
                }

            self.__connection_tracker[conn_key]["count"] += 1
            self.__connection_tracker[conn_key]["last_activity"] = current_time

            # Detect suspicious behavior
            suspicious_indicators = []

            # Check for port scanning
            if activity_type == self.ActivityTypes.TCP_CONNECT:
                if self._check_port_scan(
                    resolved_event["pid"],
                    resolved_event["remote_port"],
                    resolved_event["process_name"]
                ):
                    suspicious_indicators.append("port_scan")

            # Check for high-frequency connections
            if activity_type in [self.ActivityTypes.TCP_CONNECT, self.ActivityTypes.TCP_SEND]:
                if self._check_high_frequency_connections(
                    resolved_event["pid"],
                    resolved_event["remote_ip"],
                    resolved_event["remote_port"],
                    resolved_event["process_name"]
                ):
                    suspicious_indicators.append("high_frequency")

            # Check for suspicious ports
            if self._is_suspicious_port(resolved_event["remote_port"]):
                suspicious_indicators.append(f"suspicious_port_{resolved_event['remote_port']}")

            # Process the network event
            self._process_network_event(resolved_event, activity_type, suspicious_indicators)

        except Exception as e:
            LogManager.get().trace(f"Error in network callback: {e}", source=self.task_name)

    def _process_network_event(
        self,
        resolved_event: Dict[str, Any],
        activity_type: str,
        suspicious_indicators: List[str]
    ) -> None:
        """Process and publish network event."""
        try:
            LogManager.get().trace(
                f"{activity_type} - {resolved_event['process_name']} (PID: {resolved_event['pid']}) "
                f"{resolved_event['local_ip']}:{resolved_event['local_port']} -> "
                f"{resolved_event['remote_ip']}:{resolved_event['remote_port']}",
                source=self.task_name
            )

            # Build event details
            details = {
                "remote_ip": resolved_event["remote_ip"],
                "remote_port": resolved_event["remote_port"],
                "local_ip": resolved_event["local_ip"],
                "local_port": resolved_event["local_port"],
            }

            # Add size if available
            if resolved_event.get("size", 0) > 0:
                details["size"] = resolved_event["size"]

            # Add suspicious indicators if any
            if suspicious_indicators:
                details["suspicious_indicators"] = suspicious_indicators
                details["is_suspicious"] = True

            # Add connection tracking info
            conn_key = (resolved_event["pid"], resolved_event["remote_ip"], resolved_event["remote_port"])
            if conn_key in self.__connection_tracker:
                tracker = self.__connection_tracker[conn_key]
                details["connection_count"] = tracker["count"]

            # Create and publish monitor event
            monitor_event = create_monitor_event(
                provider="NetworkMonitor",
                process_id=resolved_event["pid"],
                process_name=resolved_event["process_name"],
                activity=activity_type,
                details=details,
                process_path=resolved_event["process_path"]
            )

            # Use sync publish for callback context
            self._broker.publish_sync(Channel.MONITOR, monitor_event)

            # Increment event counter for status reporting
            self.increment_event_counter()

        except Exception as e:
            LogManager.get().error(f"Error processing network event: {e}", source=self.task_name)

    async def pre_run(self) -> int:
        """Pre-run check for NetworkMonitor."""
        try:
            ENSURE_ADMIN_PRIVILEGES()
            return 0
        except Exception as e:
            LogManager.get().error(
                f"Failed to start: Network monitor requires administrative privileges. {e}",
                source=self.task_name
            )
            return 1

    async def _run_impl(self) -> None:
        """Main monitoring loop."""
        LogManager.get().info("Started", source=self.task_name)

        # Set event loop for sync publish operations
        self._broker.set_event_loop(asyncio.get_event_loop())

        providers: List[pywintrace.ProviderInfo] = []
        try:
            # Microsoft-Windows-TCPIP provider for network events
            providers.append(create_provider(
                "Microsoft-Windows-TCPIP",
                any_keywords=0xFFFFFFFFFFFFFFFF,  # All keywords
                level=5  # Verbose
            ))
        except Exception as e:
            LogManager.get().error(
                f"Failed to start: Network monitor could not resolve provider. {e}",
                source=self.task_name
            )
            TaskManager.get().cancel(self.task_name)
            return

        # Start ETW monitoring job
        self.__etw_job = pywintrace.ETW(providers=providers, event_callback=self._callback)
        self.__etw_job.start()

        # Log statistics periodically
        last_stats_log = datetime.now()

        try:
            while not self.is_stopped():
                await asyncio.sleep(30)  # Check every 30 seconds

                # Log statistics every 5 minutes
                if (datetime.now() - last_stats_log).total_seconds() >= 300:
                    LogManager.get().info(
                        f"Network statistics - TCP: {self.__stats['tcp_connects']} connects, "
                        f"{self.__stats['tcp_disconnects']} disconnects, "
                        f"{self.__stats['tcp_send']} sends, {self.__stats['tcp_receive']} receives | "
                        f"UDP: {self.__stats['udp_send']} sends, {self.__stats['udp_receive']} receives | "
                        f"Suspicious: {self.__stats['suspicious_detected']}",
                        source=self.task_name
                    )
                    last_stats_log = datetime.now()
        except asyncio.CancelledError:
            pass

    async def cleanup(self) -> None:
        """Cleanup ETW job and tracking data."""
        if self.__etw_job is not None:
            try:
                self.__etw_job.stop()
            except Exception as e:
                # Ignore errors during ETW cleanup
                pass
            finally:
                self.__etw_job = None

        # Clear all caches
        self.__process_name_cache.clear()
        self.__connection_tracker.clear()
        self.__port_scan_tracker.clear()
        self.__frequency_tracker.clear()
        self.__last_event_time.clear()

        LogManager.get().info("Stopped and cleaned up", source=self.task_name)
