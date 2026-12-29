"""
Tests for FilesystemMonitor: which file activity reaches the detection engine
"""
import os
from unittest.mock import MagicMock, patch

import pytest

from backend.core.configuration_manager import ConfigurationManager
from backend.monitors import filesystem_monitor
from backend.monitors.filesystem_monitor import FilesystemMonitor

PID = 4242


@pytest.fixture
def monitor():
    monitor = FilesystemMonitor(MagicMock())
    with patch.object(filesystem_monitor, "resolve_process_name", return_value="app.exe"), \
            patch.object(filesystem_monitor, "resolve_process_path", return_value="C:\\app.exe"), \
            patch.object(monitor, "_is_in_whitelisted_directory", return_value=False):
        yield monitor


def etw(event_id, pid=PID, **data):
    """An event the way pywintrace delivers it"""
    header = {"EventDescriptor": {"Id": event_id}, "ProcessId": pid, "ThreadId": 1}
    return event_id, {"EventHeader": header, "Task Name": "", **data}


def reported(monitor):
    """(activity, file name, entropy) of every event sent to the engine"""
    payloads = [call.args[1].get_payload() for call in monitor._broker.publish_sync.call_args_list]
    return [(p["activity"], os.path.basename(p["details"]["file_path"]), p["details"]["entropy"]) for p in payloads]


def create_and_delete(monitor, count):
    for i in range(count):
        monitor._callback(etw(10, FileName=f"C:\\t\\{i}.tmp", FileKey=f"0x{i}"))
        monitor._callback(etw(11, FileName=f"C:\\t\\{i}.tmp", FileKey=f"0x{i}"))


def test_subscribes_to_the_events_it_handles():
    # NameCreate/NameDelete, Create, Write and RenamePath of Microsoft-Windows-Kernel-File
    for keyword in (0x10, 0x80, 0x200, 0x800):
        assert FilesystemMonitor.ETW_KEYWORDS & keyword


@pytest.mark.parametrize("handle", ["FileObject", "FileKey"])
def test_encrypting_a_file_in_place_is_reported_once(monitor, tmp_path, handle):
    file = tmp_path / "report.docx"
    file.write_bytes(os.urandom(20000))
    opened = 12 if handle == "FileObject" else 10
    with patch.object(monitor, "_handle_file_creation_sampled"):
        monitor._callback(etw(opened, FileName=str(file), **{handle: "0xA"}))
    for _ in range(50):
        monitor._callback(etw(16, **{handle: "0xA"}))
    monitor._flush_modifications()
    assert reported(monitor) == []  # Still being written

    monitor._flush_modifications(force=True)
    [(activity, name, entropy)] = reported(monitor)
    assert (activity, name) == ("FileModification", "report.docx")
    assert entropy > 7.0


def test_modification_is_reported_when_writing_pauses(monitor, tmp_path):
    file = tmp_path / "a.txt"
    file.write_text("hello")
    monitor._callback(etw(12, FileName=str(file), FileObject="0xA"))
    monitor._callback(etw(16, FileObject="0xA"))
    with patch.object(FilesystemMonitor, "MODIFICATION_QUIET_SECONDS", 0):
        monitor._flush_modifications()
    assert len(reported(monitor)) == 1


def test_file_renamed_after_encryption_is_still_measured(monitor, tmp_path):
    renamed = tmp_path / "photo.jpg.xyz"
    renamed.write_bytes(os.urandom(20000))
    monitor._callback(etw(12, FileName=str(tmp_path / "photo.jpg"), FileObject="0xA"))
    monitor._callback(etw(16, FileObject="0xA"))
    monitor._callback(etw(27, FileObject="0xA", FilePath=str(renamed)))
    monitor._flush_modifications(force=True)
    [(activity, name, entropy)] = reported(monitor)
    assert (activity, name) == ("FileModification", "photo.jpg.xyz")
    assert entropy > 7.0


@pytest.mark.parametrize("name,header", [
    ("a.docx", b"PK\x03\x04"), ("a.zip", b"PK\x03\x04"), ("a.jpg", b"\xff\xd8\xff\xe0"),
    ("a.png", b"\x89PNG\r\n\x1a\n"), ("a.pdf", b"\n%PDF-1.7"),
])
def test_saving_a_healthy_compressed_file_is_not_high_entropy(monitor, tmp_path, name, header):
    file = tmp_path / name
    file.write_bytes(header + os.urandom(20000))
    monitor._callback(etw(12, FileName=str(file), FileObject="0xA"))
    monitor._callback(etw(16, FileObject="0xA"))
    monitor._flush_modifications(force=True)
    assert [entropy for _, _, entropy in reported(monitor)] == [-1]


def test_writes_without_known_path_or_by_system_are_ignored(monitor):
    monitor._callback(etw(16, FileObject="0xB"))
    monitor._callback(etw(12, FileName="C:\\a.txt", FileObject="0xA"))
    monitor._callback(etw(16, pid=4, FileObject="0xA"))
    monitor._flush_modifications(force=True)
    assert reported(monitor) == []


def test_whitelisted_directory_is_not_reported():
    monitor = FilesystemMonitor(MagicMock())
    folder = ConfigurationManager.get().WHITE_LIST_DIRS[0]
    monitor._callback(etw(12, FileName=folder + "a.txt", FileObject="0xA"))
    monitor._callback(etw(16, FileObject="0xA"))
    monitor._flush_modifications(force=True)
    assert reported(monitor) == []


def test_flood_of_writes_loses_no_file(monitor):
    with patch.object(FilesystemMonitor, "MAX_PENDING_MODIFICATIONS", 3):
        for i in range(10):
            monitor._callback(etw(12, FileName=f"C:\\d\\{i}.txt", FileObject=f"0x{i}"))
            monitor._callback(etw(16, FileObject=f"0x{i}"))
        monitor._flush_modifications(force=True)
    assert {name for _, name, _ in reported(monitor)} == {f"{i}.txt" for i in range(10)}


def test_temp_files_do_not_hide_later_encrypted_files(monitor):
    create_and_delete(monitor, 5)
    assert monitor._is_safe_process(PID)
    monitor._broker.publish_sync.reset_mock()

    for i in range(20):
        monitor._callback(etw(10, FileName=f"C:\\d\\{i}.locked", FileKey=f"0xB{i}"))
    assert len(reported(monitor)) == 20
    assert not monitor._is_safe_process(PID)


def test_safe_process_files_are_reported_unless_deleted_quickly(monitor):
    create_and_delete(monitor, 5)
    monitor._broker.publish_sync.reset_mock()

    create_and_delete(monitor, 3)
    for name in ("HOW_TO_DECRYPT.txt", "a.xyz", "b.xyz"):
        monitor._callback(etw(10, FileName=f"C:\\d\\{name}", FileKey=name))
    monitor._flush_deferred_creations()
    assert reported(monitor) == []  # Too early to tell

    with patch.object(FilesystemMonitor, "SHORT_LIVED_FILE_THRESHOLD_SECONDS", -1):
        monitor._flush_deferred_creations()
    assert [name for _, name, _ in reported(monitor)] == ["HOW_TO_DECRYPT.txt", "a.xyz", "b.xyz"]
    assert not monitor._is_safe_process(PID)


def test_process_name_is_looked_up_again_after_pid_reuse(monitor):
    assert monitor._get_cached_process_info(PID)[0] == "app.exe"
    with patch.object(filesystem_monitor, "resolve_process_name", return_value="new.exe"):
        assert monitor._get_cached_process_info(PID)[0] == "app.exe"
        with patch.object(FilesystemMonitor, "PROCESS_CACHE_SECONDS", 0):
            assert monitor._get_cached_process_info(PID)[0] == "new.exe"


def test_name_of_exited_process_is_kept(monitor):
    monitor._get_cached_process_info(PID)
    with patch.object(FilesystemMonitor, "PROCESS_CACHE_SECONDS", 0), \
            patch.object(filesystem_monitor, "resolve_process_name", return_value="Unknown"), \
            patch.object(filesystem_monitor, "resolve_process_path", return_value=None):
        assert monitor._get_cached_process_info(PID) == ("app.exe", "C:\\app.exe")
