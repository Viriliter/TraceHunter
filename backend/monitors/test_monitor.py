"""
Test Monitor - Realistic event simulation for testing
Generates realistic events simulating FilesystemMonitor, ProcessMonitor, RegistryMonitor, IOMonitor, and NetworkMonitor
"""
import asyncio
import random
import os
from datetime import datetime
from typing import Dict, Any

from backend.monitors.base_monitor import BaseMonitor
from backend.core.event import create_monitor_event
from backend.core.channel import Channel
from backend.core.message_broker import MessageBroker
from backend.utils.logging import LogManager


class TestMonitor(BaseMonitor):
    """
    Test Monitor that generates realistic events simulating actual monitor behavior.
    Useful for testing detection engine, alert handler, and response systems.
    """
    task_name = "TestMonitor"

    # Realistic process names (mix of legitimate and suspicious)
    LEGITIMATE_PROCESSES = [
        ("explorer.exe", r"C:\Windows\explorer.exe"),
        ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ("firefox.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
        ("notepad.exe", r"C:\Windows\System32\notepad.exe"),
        ("Code.exe", r"C:\Program Files\Microsoft VS Code\Code.exe"),
        ("winword.exe", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
        ("excel.exe", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"),
        ("powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        ("cmd.exe", r"C:\Windows\System32\cmd.exe"),
        ("svchost.exe", r"C:\Windows\System32\svchost.exe"),
    ]

    SUSPICIOUS_PROCESSES = [
        ("crypto_locker.exe", r"C:\Temp\crypto_locker.exe"),
        ("ransomware.exe", r"C:\Users\Public\Downloads\ransomware.exe"),
        ("malware.bin", r"C:\ProgramData\malware.bin"),
        ("suspicious.exe", r"C:\Temp\suspicious.exe"),
        ("dropper.exe", r"C:\Users\Admin\AppData\Local\Temp\dropper.exe"),
        ("encryptor.exe", r"C:\Windows\Temp\encryptor.exe"),
        ("payload.exe", r"C:\Users\Public\payload.exe"),
    ]

    # Realistic file paths and extensions
    DOCUMENT_PATHS = [
        r"C:\Users\Admin\Documents",
        r"C:\Users\Admin\Desktop",
        r"D:\Backup\Documents",
        r"C:\Users\Admin\Downloads",
        r"E:\Important\Projects",
    ]

    DOCUMENT_EXTENSIONS = [
        ".docx", ".xlsx", ".pptx", ".pdf", ".txt",
        ".jpg", ".png", ".zip", ".csv", ".doc"
    ]

    RANSOMWARE_EXTENSIONS = [
        ".encrypted", ".locked", ".crypto", ".crypt", ".enc",
        ".locky", ".cerber", ".zepto", ".wannacry", ".ryuk"
    ]

    # Realistic registry keys (mix of normal and suspicious)
    NORMAL_REGISTRY_KEYS = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        r"HKCU\Control Panel\Desktop",
    ]

    SUSPICIOUS_REGISTRY_KEYS = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\SYSTEM\CurrentControlSet\Services",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    ]

    # Network destinations
    LEGITIMATE_IPS = [
        "8.8.8.8", "1.1.1.1", "142.250.185.78",  # Google, Cloudflare
        "20.190.151.134", "13.107.21.200",  # Microsoft
    ]

    SUSPICIOUS_IPS = [
        "192.168.100.50", "10.0.0.99", "172.16.50.100",  # Internal suspicious
        "185.220.101.45", "45.142.214.123", "91.219.236.218",  # Suspicious external
    ]

    # DLL Libraries - Normal and Suspicious
    NORMAL_DLLS = [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\System32\ntdll.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\advapi32.dll",
        r"C:\Windows\System32\ws2_32.dll",
        r"C:\Windows\System32\shell32.dll",
        r"C:\Windows\System32\msvcrt.dll",
        r"C:\Windows\System32\gdi32.dll",
        r"C:\Windows\System32\ole32.dll",
        r"C:\Windows\System32\comctl32.dll",
    ]

    # Cryptographic libraries that could be used for encryption
    CRYPTO_DLLS = [
        r"C:\Windows\System32\bcrypt.dll",  # Windows Cryptography API
        r"C:\Windows\System32\ncrypt.dll",  # Windows Cryptography API: Next Generation
        r"C:\Windows\System32\cryptsp.dll",  # Cryptographic Service Provider
        r"C:\Windows\System32\rsaenh.dll",  # RSA Encryption Provider
        r"C:\Windows\System32\cryptdll.dll",  # Cryptography Manager
        r"C:\Windows\System32\bcryptprimitives.dll",  # Windows Cryptographic Primitives
        r"C:\Windows\System32\cryptbase.dll",  # Base cryptographic API
        r"C:\Program Files\OpenSSL\bin\libcrypto-1_1-x64.dll",  # OpenSSL
        r"C:\Program Files\OpenSSL\bin\libssl-1_1-x64.dll",  # OpenSSL
    ]

    # Suspicious DLLs (malicious or unusual locations)
    SUSPICIOUS_DLLS = [
        r"C:\Temp\crypto.dll",
        r"C:\Users\Public\encrypt.dll",
        r"C:\ProgramData\malicious.dll",
        r"C:\Windows\Temp\injected.dll",
        r"C:\Users\Admin\AppData\Local\Temp\payload.dll",
        r"C:\Temp\bcrypt_custom.dll",  # Masquerading as legitimate crypto DLL
        r"C:\Windows\System32\drivers\malware.sys",
    ]

    def __init__(self, broker: MessageBroker):
        super().__init__(broker)
        self.event_count = 0
        self.active_processes: Dict[int, Dict[str, Any]] = {}
        self.created_files: Dict[str, Dict[str, Any]] = {}
        self.scenario_mode = None
        self.scenario_start_time = None
        self.next_pid = 1000  # Start PID counter for unique PIDs
        self.used_pids = set()  # Track used PIDs to avoid collisions
        # Persistent attack simulation state
        # Example: {
        #   'pid': 1234, 'name': 'ransomware.exe', 'path': 'C:\\Users\\Public\\Downloads\\ransomware.exe',
        #   'started': datetime, 'next_action_at': datetime,
        #   'beacon_interval_sec': (min,max)
        # }
        self._persistent_attacker: Dict[str, Any] | None = None

    async def _run_impl(self):
        """Main monitor loop - generates realistic test events"""
        LogManager.get().info(
            f"{self.task_name} started - Generating realistic test events",
            source=self.task_name
        )

        try:
            # Start with some legitimate baseline activity
            await self._generate_baseline_activity()

            while self.should_continue():
                # Occasionally create a persistent attacker if not present
                await self._maybe_start_persistent_attack()

                # Random event generation with weighted probabilities
                event_type = random.choices(
                    ["filesystem", "process", "registry", "io", "network", "scenario"],
                    weights=[40, 20, 15, 10, 10, 5],  # Filesystem most common
                    k=1
                )[0]

                if event_type == "filesystem":
                    await self._generate_filesystem_event()
                elif event_type == "process":
                    await self._generate_process_event()
                elif event_type == "registry":
                    await self._generate_registry_event()
                elif event_type == "io":
                    await self._generate_io_event()
                elif event_type == "network":
                    await self._generate_network_event()
                elif event_type == "scenario":
                    await self._generate_attack_scenario()

                # If a persistent attacker exists, let it perform a step
                await self._persistent_attack_tick()

                # Variable delay between events (0.5 to 3 seconds)
                await self.sleep(random.uniform(0.5, 3.0))

        except asyncio.CancelledError:
            LogManager.get().info(f"{self.task_name} stopped", source=self.task_name)
            raise
        except Exception as e:
            LogManager.get().error(f"{self.task_name} error: {e}", source=self.task_name)

    async def cleanup(self) -> None:
        self.active_processes.clear()
        self.created_files.clear()

    # ---------------------------------------------------------------------
    # Persistent attack simulation
    # ---------------------------------------------------------------------
    async def _maybe_start_persistent_attack(self):
        """Randomly start a persistent malicious process that keeps repeating behaviors.

        The attacker establishes persistence (e.g., Run key) and then repeatedly
        performs similar malicious activities over time with non-uniform intervals.
        """
        if self._persistent_attacker is not None:
            return

        # ~10% chance to initialize a persistent attacker on any iteration in early runtime
        if random.random() < 0.10:
            proc_name, proc_path = random.choice(self.SUSPICIOUS_PROCESSES)
            # Create a stable PID for this attacker
            pid = self._get_or_create_process(proc_name, proc_path, is_malicious=True)

            # Publish process creation with malicious-looking command line
            try:
                await self._publish_process_creation(
                    pid,
                    proc_name,
                    proc_path,
                    parent_pid=random.randint(300, 800),
                    command_line=f'"{proc_path}" -encrypt -shadowcopy-delete -run'
                )
            except Exception:
                pass

            # Establish persistence via Run key
            try:
                run_key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
                value_name = random.choice(["Updater", "WindowsSecurity", "OneDrive", "Persistence"])
                await self._publish_registry_event(
                    pid,
                    proc_name,
                    proc_path,
                    registry_key=run_key,
                    event_type="SetValue",
                    value_name=value_name,
                    value_data=f'"{proc_path}" --autorun'
                )
            except Exception:
                pass

            # Load a crypto DLL to hint encryption capability
            try:
                dll = random.choice(self.CRYPTO_DLLS)
                await self._publish_module_load(pid, proc_name, proc_path, dll)
            except Exception:
                pass

            # Schedule first action soon with jitter
            now = datetime.now()
            # Next action between 2 and 8 seconds
            jitter_sec = random.uniform(2.0, 8.0)
            self._persistent_attacker = {
                "pid": pid,
                "name": proc_name,
                "path": proc_path,
                "started": now,
                "next_action_at": now.timestamp() + jitter_sec,
                # beacon/attack interval range in seconds
                "interval_range": (3.0, 15.0)
            }

            LogManager.get().info(
                f"Persistent attacker spawned: {proc_name} (PID: {pid}) with autorun persistence",
                source=self.task_name
            )

    async def _persistent_attack_tick(self):
        """If a persistent attacker exists and its timer elapsed, perform a behavior and reschedule."""
        if not self._persistent_attacker:
            return

        now_ts = datetime.now().timestamp()
        if now_ts < float(self._persistent_attacker.get("next_action_at", now_ts + 1)):
            return

        pid = self._persistent_attacker["pid"]
        name = self._persistent_attacker["name"]
        path = self._persistent_attacker["path"]

        # Choose a repeated behavior pattern (weighted): encrypt files, beacon, touch registry
        action = random.choices(
            ["encrypt_burst", "network_beacon", "persistence_retouch", "file_delete_burst"],
            weights=[50, 25, 15, 10],
            k=1
        )[0]

        try:
            if action == "encrypt_burst":
                # Encrypt 1-3 files using same pattern each time
                for _ in range(random.randint(1, 3)):
                    base_path = random.choice(self.DOCUMENT_PATHS)
                    original_name = f"document_{random.randint(1, 999)}"
                    original_ext = random.choice(self.DOCUMENT_EXTENSIONS)
                    encrypted_ext = random.choice(self.RANSOMWARE_EXTENSIONS)
                    file_path = f"{base_path}\\{original_name}{original_ext}{encrypted_ext}"
                    entropy = random.uniform(7.3, 7.95)
                    file_size = random.randint(20000, 2000000)
                    await self._publish_file_creation(pid, name, path, file_path, entropy, file_size)

            elif action == "network_beacon":
                # Repeated, non-uniform beaconing to suspicious IPs/ports
                ip = random.choice(self.SUSPICIOUS_IPS)
                port = random.choice([80, 443, 8080, 9001, 1337])
                await self._publish_network_event(
                    pid,
                    name,
                    path,
                    ip,
                    port,
                    bytes_sent=random.randint(100, 2000)
                )

            elif action == "persistence_retouch":
                # Re-write its Run key value to simulate re-establishing persistence
                run_key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
                value_name = random.choice(["Updater", "WindowsSecurity", "OneDrive", "Persistence"])
                await self._publish_registry_event(
                    pid,
                    name,
                    path,
                    registry_key=run_key,
                    event_type="SetValue",
                    value_name=value_name,
                    value_data=f'"{path}" --autorun'
                )

            elif action == "file_delete_burst":
                # Clean up traces by deleting some files it created previously or random
                for _ in range(random.randint(1, 2)):
                    base_path = random.choice(self.DOCUMENT_PATHS)
                    file_name = f"document_{random.randint(1, 999)}"
                    file_ext = random.choice(self.DOCUMENT_EXTENSIONS + self.RANSOMWARE_EXTENSIONS)
                    file_path = f"{base_path}\\{file_name}{file_ext}"
                    await self._publish_file_deletion(pid, name, path, file_path)
        except Exception as e:
            LogManager.get().debug(f"Persistent attacker action error: {e}", source=self.task_name)

        # Reschedule next action using a non-uniform interval (jittered)
        lo, hi = self._persistent_attacker.get("interval_range", (4.0, 18.0))
        next_in = random.uniform(lo, hi)
        # Occasionally perform longer sleeps to emulate non-uniform bursts
        if random.random() < 0.15:
            next_in += random.uniform(5.0, 20.0)
        self._persistent_attacker["next_action_at"] = datetime.now().timestamp() + next_in

    async def _generate_baseline_activity(self):
        """Generate initial legitimate process activity"""
        LogManager.get().info("Generating baseline activity...", source=self.task_name)

        # Create some legitimate processes
        for _ in range(3):
            process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
            pid = random.randint(1000, 9999)

            self.active_processes[pid] = {
                "name": process_name,
                "path": process_path,
                "start_time": datetime.now(),
                "parent_pid": random.randint(500, 1000),
            }

            await self._publish_process_creation(pid, process_name, process_path)
            await self.sleep(0.2)

    async def _generate_filesystem_event(self):
        """Generate realistic filesystem event"""
        activity_type = random.choice(["creation", "modification", "deletion"])

        # Determine if this should be suspicious
        is_suspicious = random.random() < 0.15  # 15% chance of suspicious activity

        if is_suspicious and activity_type in ["creation", "modification"]:
            # Suspicious: Ransomware-like encryption
            process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
            pid = self._get_or_create_process(process_name, process_path, is_malicious=True)

            # Generate encrypted file
            original_name = f"document_{random.randint(1, 999)}"
            base_path = random.choice(self.DOCUMENT_PATHS)
            original_ext = random.choice(self.DOCUMENT_EXTENSIONS)
            encrypted_ext = random.choice(self.RANSOMWARE_EXTENSIONS)

            file_path = f"{base_path}\\{original_name}{original_ext}{encrypted_ext}"
            entropy = random.uniform(7.2, 7.9)  # High entropy indicates encryption
            file_size = random.randint(50000, 5000000)

        else:
            # Legitimate file operation
            process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
            pid = self._get_or_create_process(process_name, process_path, is_malicious=False)

            file_name = f"document_{random.randint(1, 999)}"
            base_path = random.choice(self.DOCUMENT_PATHS)
            file_ext = random.choice(self.DOCUMENT_EXTENSIONS)

            file_path = f"{base_path}\\{file_name}{file_ext}"
            entropy = random.uniform(4.5, 6.5)  # Normal entropy
            file_size = random.randint(10000, 1000000)

        # Create the event
        if activity_type == "creation":
            await self._publish_file_creation(pid, process_name, process_path, file_path, entropy, file_size)
            self.created_files[file_path] = {"pid": pid, "time": datetime.now()}

        elif activity_type == "modification":
            await self._publish_file_modification(pid, process_name, process_path, file_path, entropy, file_size)

        elif activity_type == "deletion":
            # Delete a previously created file or random file
            if self.created_files and random.random() < 0.7:
                file_path = random.choice(list(self.created_files.keys()))
                del self.created_files[file_path]
            await self._publish_file_deletion(pid, process_name, process_path, file_path)

    async def _generate_process_event(self):
        """Generate realistic process event"""
        event_type = random.choice(["creation", "termination", "module_load"])

        is_suspicious = random.random() < 0.2  # 20% suspicious

        if event_type == "creation":
            if is_suspicious:
                process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
                parent_pid = random.choice(list(self.active_processes.keys())) if self.active_processes else 4
            else:
                process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
                parent_pid = random.choice(list(self.active_processes.keys())) if self.active_processes else 4

            pid = random.randint(1000, 9999)
            await self._publish_process_creation(
                pid, process_name, process_path, parent_pid=parent_pid,
                command_line=f'"{process_path}" --arg1 --arg2' if not is_suspicious else f'"{process_path}" -encrypt -delete'
            )

            self.active_processes[pid] = {
                "name": process_name,
                "path": process_path,
                "start_time": datetime.now(),
                "parent_pid": parent_pid,
            }

        elif event_type == "termination" and self.active_processes:
            pid = random.choice(list(self.active_processes.keys()))
            process_info = self.active_processes[pid]

            await self._publish_process_termination(pid, process_info["name"], process_info["path"])
            del self.active_processes[pid]

        elif event_type == "module_load" and self.active_processes:
            pid = random.choice(list(self.active_processes.keys()))
            process_info = self.active_processes[pid]

            # Determine DLL type - normal, crypto, or suspicious
            dll_type = random.choices(
                ["normal", "crypto", "suspicious"],
                weights=[60, 30, 10],  # Most normal, some crypto, few suspicious
                k=1
            )[0]

            if dll_type == "normal":
                module_path = random.choice(self.NORMAL_DLLS)
            elif dll_type == "crypto":
                module_path = random.choice(self.CRYPTO_DLLS)
                # Crypto DLL usage by suspicious process is highly suspicious
                if process_info["name"] in [p[0] for p in self.SUSPICIOUS_PROCESSES]:
                    await self._publish_suspicious_crypto_dll_event(
                        pid, process_info["name"], process_info["path"], module_path
                    )
                    return
            else:
                module_path = random.choice(self.SUSPICIOUS_DLLS)

            await self._publish_module_load(pid, process_info["name"], process_info["path"], module_path)

    async def _generate_registry_event(self):
        """Generate realistic registry event"""
        is_suspicious = random.random() < 0.25  # 25% suspicious

        if is_suspicious:
            registry_key = random.choice(self.SUSPICIOUS_REGISTRY_KEYS)
            process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
            value_name = random.choice(["MalwareStartup", "Backdoor", "Persistence"])
            value_data = random.choice([process_path, "cmd.exe /c malicious_command"])
        else:
            registry_key = random.choice(self.NORMAL_REGISTRY_KEYS)
            process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
            value_name = random.choice(["Setting", "Config", "LastUpdate"])
            value_data = random.choice(["1", "0", "enabled", "2025-11-06"])

        pid = self._get_or_create_process(process_name, process_path, is_malicious=is_suspicious)

        event_type = random.choice(["SetValue", "CreateKey", "DeleteKey"])

        await self._publish_registry_event(
            pid, process_name, process_path, registry_key,
            event_type, value_name, value_data
        )

    async def _generate_io_event(self):
        """Generate realistic I/O event"""
        is_suspicious = random.random() < 0.1  # 10% suspicious

        if is_suspicious:
            process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
            # High I/O rate - potential mass encryption
            bytes_transferred = random.randint(5000000, 50000000)  # 5-50 MB
        else:
            process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
            bytes_transferred = random.randint(100000, 2000000)  # 100KB-2MB

        pid = self._get_or_create_process(process_name, process_path, is_malicious=is_suspicious)

        file_path = f"{random.choice(self.DOCUMENT_PATHS)}\\file_{random.randint(1, 999)}.dat"
        operation = random.choice(["Read", "Write"])

        await self._publish_io_event(pid, process_name, process_path, file_path, operation, bytes_transferred)

    async def _generate_network_event(self):
        """Generate realistic network event"""
        is_suspicious = random.random() < 0.2  # 20% suspicious

        if is_suspicious:
            process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
            destination_ip = random.choice(self.SUSPICIOUS_IPS)
            destination_port = random.choice([8080, 9999, 4444, 6667, 1337])  # Suspicious ports
            bytes_sent = random.randint(1000000, 10000000)  # Large data exfiltration
        else:
            process_name, process_path = random.choice(self.LEGITIMATE_PROCESSES)
            destination_ip = random.choice(self.LEGITIMATE_IPS)
            destination_port = random.choice([80, 443, 53, 8443])  # Normal ports
            bytes_sent = random.randint(1000, 100000)

        pid = self._get_or_create_process(process_name, process_path, is_malicious=is_suspicious)

        await self._publish_network_event(
            pid, process_name, process_path,
            destination_ip, destination_port, bytes_sent
        )

    async def _generate_attack_scenario(self):
        """Generate a coordinated attack scenario (ransomware simulation)"""
        LogManager.get().warning("Generating attack scenario simulation!", source=self.task_name)

        # Step 1: Malicious process creation
        process_name, process_path = random.choice(self.SUSPICIOUS_PROCESSES)
        pid = random.randint(5000, 9999)

        await self._publish_process_creation(
            pid, process_name, process_path,
            command_line=f'"{process_path}" --encrypt --target=documents'
        )

        self.active_processes[pid] = {
            "name": process_name,
            "path": process_path,
            "start_time": datetime.now(),
            "parent_pid": 4,
        }

        await self.sleep(0.5)

        # Step 1.5: Load cryptographic DLLs (suspicious behavior)
        crypto_dlls_to_load = random.sample(self.CRYPTO_DLLS, min(2, len(self.CRYPTO_DLLS)))
        for crypto_dll in crypto_dlls_to_load:
            await self._publish_suspicious_crypto_dll_event(
                pid, process_name, process_path, crypto_dll
            )
            await self.sleep(0.2)

        # Step 2: Registry persistence
        await self._publish_registry_event(
            pid, process_name, process_path,
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "SetValue", "Malware", process_path
        )

        await self.sleep(0.3)

        # Step 3: Mass file encryption (3-5 files rapidly)
        num_files = random.randint(3, 5)
        for i in range(num_files):
            file_name = f"important_doc_{i+1}"
            base_path = random.choice(self.DOCUMENT_PATHS)
            file_ext = random.choice(self.DOCUMENT_EXTENSIONS)
            encrypted_ext = random.choice(self.RANSOMWARE_EXTENSIONS)

            file_path = f"{base_path}\\{file_name}{file_ext}{encrypted_ext}"

            await self._publish_file_creation(
                pid, process_name, process_path,
                file_path, entropy=7.8, file_size=random.randint(100000, 500000)
            )

            await self.sleep(0.2)

        # Step 4: Network exfiltration
        await self._publish_network_event(
            pid, process_name, process_path,
            random.choice(self.SUSPICIOUS_IPS),
            4444, bytes_sent=5000000
        )

        LogManager.get().warning("Attack scenario simulation complete!", source=self.task_name)

    def _get_or_create_process(self, process_name: str, process_path: str, is_malicious: bool = False) -> int:
        """Get existing process PID or create new one"""
        # Try to find existing process with same name
        for pid, info in self.active_processes.items():
            if info["name"] == process_name:
                return pid

        # Create new process
        pid = self.next_pid
        self.next_pid += 1

        # Ensure PID is unique
        while pid in self.used_pids:
            pid = self.next_pid
            self.next_pid += 1

        self.active_processes[pid] = {
            "name": process_name,
            "path": process_path,
            "start_time": datetime.now(),
            "parent_pid": random.randint(500, 1000),
        }
        self.used_pids.add(pid)

        return pid

    # Event publishing methods
    async def _publish_file_creation(self, pid: int, process_name: str, process_path: str,
                                     file_path: str, entropy: float, file_size: int):
        """Publish FileCreation event"""
        event = create_monitor_event(
            provider="FilesystemMonitor",
            process_id=pid,
            process_name=process_name,
            activity="FileCreation",
            details={
                "file_path": file_path,
                "file_size": file_size,
                "entropy": round(entropy, 2),
                "extension": file_path.split('.')[-1] if '.' in file_path else "",
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

        LogManager.get().debug(
            f"FileCreation: {process_name} created {file_path} (entropy: {entropy:.2f})",
            source=self.task_name
        )

    async def _publish_file_modification(self, pid: int, process_name: str, process_path: str,
                                         file_path: str, entropy: float, file_size: int):
        """Publish FileModification event"""
        event = create_monitor_event(
            provider="FilesystemMonitor",
            process_id=pid,
            process_name=process_name,
            activity="FileModification",
            details={
                "file_path": file_path,
                "file_size": file_size,
                "entropy": round(entropy, 2),
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

    async def _publish_file_deletion(self, pid: int, process_name: str, process_path: str, file_path: str):
        """Publish FileDeletion event"""
        event = create_monitor_event(
            provider="FilesystemMonitor",
            process_id=pid,
            process_name=process_name,
            activity="FileDeletion",
            details={
                "file_path": file_path,
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

    async def _publish_process_creation(self, pid: int, process_name: str, process_path: str,
                                        parent_pid: int = 4, command_line: str = ""):
        """Publish ProcessCreation event"""
        event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=pid,
            process_name=process_name,
            activity="ProcessCreation",
            details={
                "parent_process_id": parent_pid,
                "command_line": command_line or f'"{process_path}"',
                "user": "TEST-USER",
                "integrity_level": "Medium",
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

        LogManager.get().debug(
            f"ProcessCreation: {process_name} (PID: {pid})",
            source=self.task_name
        )

    async def _publish_process_termination(self, pid: int, process_name: str, process_path: str):
        """Publish ProcessTermination event"""
        event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=pid,
            process_name=process_name,
            activity="ProcessTermination",
            details={
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

    async def _publish_module_load(self, pid: int, process_name: str, process_path: str, module_path: str):
        """Publish ModuleLoad event"""
        event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=pid,
            process_name=process_name,
            activity="ModuleLoad",
            details={
                "module_path": module_path,
                "module_name": module_path.split('\\')[-1],
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

    async def _publish_registry_event(self, pid: int, process_name: str, process_path: str,
                                      registry_key: str, event_type: str,
                                      value_name: str = "", value_data: str = ""):
        """Publish Registry event"""
        event = create_monitor_event(
            provider="RegistryMonitor",
            process_id=pid,
            process_name=process_name,
            activity=f"Registry{event_type}",
            details={
                "target_object": f"{registry_key}\\{value_name}" if value_name else registry_key,
                "event_type": event_type,
                "value_name": value_name,
                "value_data": value_data,
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

        if "Run" in registry_key:
            LogManager.get().warning(
                f"Registry persistence: {process_name} modified {registry_key}",
                source=self.task_name
            )

    async def _publish_io_event(self, pid: int, process_name: str, process_path: str,
                                file_path: str, operation: str, bytes_transferred: int):
        """Publish I/O event"""
        event = create_monitor_event(
            provider="IOMonitor",
            process_id=pid,
            process_name=process_name,
            activity=f"IO{operation}",
            details={
                "file_path": file_path,
                "operation": operation,
                "bytes_transferred": bytes_transferred,
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

    async def _publish_network_event(self, pid: int, process_name: str, process_path: str,
                                     destination_ip: str, destination_port: int, bytes_sent: int):
        """Publish Network event"""
        event = create_monitor_event(
            provider="NetworkMonitor",
            process_id=pid,
            process_name=process_name,
            activity="NetworkConnection",
            details={
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "protocol": "TCP",
                "bytes_sent": bytes_sent,
                "bytes_received": random.randint(1000, 10000),
                "timestamp": datetime.now().isoformat(),
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

        if destination_ip in self.SUSPICIOUS_IPS:
            LogManager.get().warning(
                f"Suspicious network: {process_name} -> {destination_ip}:{destination_port}",
                source=self.task_name
            )

    async def _publish_suspicious_crypto_dll_event(self, pid: int, process_name: str,
                                                    process_path: str, module_path: str):
        """Publish suspicious cryptographic DLL loading event with enhanced details"""
        module_name = module_path.split('\\')[-1]

        # Identify the crypto library type
        crypto_type = "Unknown"
        if "bcrypt" in module_name.lower():
            crypto_type = "Windows CNG (Cryptography Next Generation)"
        elif "ncrypt" in module_name.lower():
            crypto_type = "Windows CNG Key Storage"
        elif "crypt" in module_name.lower():
            crypto_type = "Windows Cryptographic Service Provider"
        elif "rsaenh" in module_name.lower():
            crypto_type = "RSA Encryption Provider"
        elif "openssl" in module_path.lower() or "libcrypto" in module_name.lower():
            crypto_type = "OpenSSL Cryptographic Library"

        event = create_monitor_event(
            provider="ProcessMonitor",
            process_id=pid,
            process_name=process_name,
            activity="ModuleLoad",
            details={
                "module_name": module_name,
                "module_path": module_path,
                "is_signed": True,
                "signature_status": "Valid",
                "is_crypto_library": True
            },
            process_path=process_path,
            subject_domain_name=os.environ.get('COMPUTERNAME', 'TEST-COMPUTER')
        )

        await self._broker.publish(Channel.MONITOR, event)
        self.event_count += 1

        LogManager.get().warning(
            f"SUSPICIOUS CRYPTO DLL: {process_name} (PID: {pid}) loaded {module_name} ({crypto_type})",
            source=self.task_name
        )
