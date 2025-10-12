from collections import deque
from datetime import datetime
from typing import Optional, Deque

import psutil

from backend.core.event import Event, EventType
from backend.core.messages import MessageType

from backend.core.session_manager import SessionManager


MAX_PROFILE_COUNT_PER_PROCESS: int = 500

class ThreatLevel:
    UNDEFINED = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class ProcessEvent:
    def __init__(self, pid: int, event: Event = None, timestamp: datetime = None):
        self.__pid = pid
        self.event = event
        self.__timestamp = timestamp or datetime.now()
        # Initial score and threat level are set to defaults
        self.__score = 0
        self.__threat_level = ThreatLevel.UNDEFINED

    def get_pid(self) -> int:
        return self.__pid

    def get_event(self) -> Optional[Event]:
        return self.event

    def get_timestamp(self) -> datetime:
        return self.__timestamp

    def get_score(self) -> int:
        return self.__score

    def set_score(self, score: int) -> None:
        self.__score = score

    def get_threat_level(self) -> int:
        return self.__threat_level

    def set_threat_level(self, level: int) -> None:
        self.__threat_level = level

    def __str__(self):
        return f"ProcessEvent(pid={self.__pid}, event={self.event}, timestamp={self.__timestamp}, score={self.__score}, threat_level={self.__threat_level})"

class ProcessMetadata:
    def __init__(self, pid: int, ppid=None, image_path=None, session_id=None):
        self.__pid = pid
        self.__ppid = ppid or ProcessMetadata.resolve_ppid(ppid)
        self.__image_path = image_path or ProcessMetadata.resolve_image_path(pid)
        self.__session_id = session_id or SessionManager().get_session_id()
        self.__events: Deque[ProcessEvent] = deque(maxlen=MAX_PROFILE_COUNT_PER_PROCESS)

    @staticmethod
    def resolve_ppid(pid: int) -> Optional[int]:
        try:
            process = psutil.Process(pid)
            return process.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

    @staticmethod
    def resolve_image_path(pid: int) -> Optional[str]:
        try:
            proc = psutil.Process(pid)
            return proc.exe()  # Full path to the executable
        except psutil.NoSuchProcess:
            return None

    def to_dict(self) -> dict:
        return {
            "pid": self.__pid,
            "ppid": self.__ppid,
            "image_path": self.__image_path,
            "session_id": self.__session_id,
            "events_size": len(self.__events)
        }

    def __str__(self):
        return f"ProcessProfile(pid={self.__pid}, ppid={self.__ppid}, image_path='{self.__image_path}', session_id={self.__session_id}, events_size={len(self.__events)})"

    def get_pid(self) -> int:
        return self.__pid

    def get_ppid(self) -> int:
        return self.__ppid

    def get_image_path(self) -> str:
        return self.__image_path

    def get_session_id(self) -> str:
        return self.__session_id

    def add_event(self, event: ProcessEvent) -> None:
        if event:
            self.__events.append(event)

    def get_events(self) -> deque:
        return self.__events

    def get_last_event(self) -> Optional[ProcessEvent]:
        return self.__events[-1] if self.__events else None

    def get_event_size(self) -> int:
        return len(self.__events)

class ProcessEventTable:
    def __init__(self):
        self.__process_table = {}

    def fetch_process_metadata(self, pid: int) -> Optional[ProcessMetadata]:
        if pid not in self.__process_table:
            try:
                process_metadata = ProcessMetadata(pid=pid)
                self.__process_table[pid] = process_metadata
                return process_metadata
            except Exception:
                return None
        else:
            return self.__process_table[pid]

    def add_event(self, process_event: ProcessEvent) -> None:
        if process_event.get_pid() is None:
            return None

        process_metadata = self.fetch_process_metadata(pid=process_event.get_pid())

        if process_metadata:
            process_metadata.add_event(process_event)

    def get_process_metadata(self, pid: int) -> ProcessMetadata:
        return self.__process_table.get(pid)

    def remove_process(self, pid: int) -> None:
        if pid in self.__process_table:
            del self.__process_table[pid]

    def list_processes(self) -> list:
        return list(self.__process_table.values())

class ProcessScore:
    def __init__(self, score: int = 0):
        self.__score = score

    def increment(self, points: int = 1) -> None:
        self.__score += points

    def decrement(self, points: int = 1) -> None:
        self.__score -= points

    def get_score(self) -> int:
        return self.__score

    def reset(self) -> None:
        self.__score = 0

class ProcessEvaluator:
    @staticmethod
    def is_system_process(process_metadata: ProcessMetadata) -> bool:
        system_process_names = {"System", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe"}
        process_name = process_metadata.get_image_path()
        if process_name:
            process_name = process_name.split("\\")[-1].lower()
            return process_name in (name.lower() for name in system_process_names)
        return False

    @staticmethod
    def is_running_as_admin(process_metadata: ProcessMetadata) -> bool:
        try:
            proc = psutil.Process(process_metadata.get_pid())
            return proc.username() == 'SYSTEM' or proc.uids().real == 0
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    @staticmethod
    def has_high_cpu_usage(process_metadata: ProcessMetadata, threshold: float = 80.0) -> bool:
        try:
            proc = psutil.Process(process_metadata.get_pid())
            cpu_usage = proc.cpu_percent(interval=1.0)
            return cpu_usage > threshold
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    @staticmethod
    def evaluate_profile(process_metadata: ProcessMetadata) -> ProcessMetadata:
        score = ProcessScore()

        if ProcessEvaluator.is_system_process(process_metadata):
            score.increment(5)

        if ProcessEvaluator.is_running_as_admin(process_metadata):
            score.increment(3)

        if ProcessEvaluator.has_high_cpu_usage(process_metadata):
            score.increment(2)

        # Additional evaluation criteria can be added here

        # Attach the score as metadata to the profile
        metadata = Event(
            event_type=EventType.INFO,
            message_type=MessageType.PROCESS_EVALUATION,
            payload={"score": score.get_score()}
        )
        profile_with_metadata = ProcessMetadata(
            pid=process_metadata.get_pid(),
            ppid=process_metadata.get_ppid(),
            image_path=process_metadata.get_image_path(),
            session_id=process_metadata.get_session_id(),
            timestamp=process_metadata.get_timestamp(),
            event=metadata
        )

        return profile_with_metadata