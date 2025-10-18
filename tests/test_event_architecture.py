"""
Test suite for the new event architecture as specified in OVERVIEW.md
Tests the metadata/payload structure and all event types (MONITOR, ALERT, SYSTEM, USER)
"""
import json
from datetime import datetime

from backend.core.event import (
    Event, EventType, Metadata, Payload,
    create_monitor_event, create_alert_event,
    create_system_event, create_user_event
)


def test_event_type_enum():
    """Test that EventType enum has all required types"""
    assert EventType.MONITOR.value == "MONITOR"
    assert EventType.ALERT.value == "ALERT"
    assert EventType.SYSTEM.value == "SYSTEM"
    assert EventType.USER.value == "USER"
    print("✓ EventType enum test passed")


def test_metadata_structure():
    """Test Metadata class structure"""
    metadata = Metadata(
        event_type=EventType.MONITOR,
        provider="FilesystemMonitor",
        schema_version="v1"
    )

    assert metadata.event_type == EventType.MONITOR
    assert metadata.provider == "FilesystemMonitor"
    assert metadata.schema_version == "v1"
    assert metadata.event_id is not None
    assert metadata.timestamp is not None

    # Test to_dict method
    metadata_dict = metadata.to_dict()
    assert metadata_dict["event_type"] == "MONITOR"
    assert metadata_dict["provider"] == "FilesystemMonitor"
    assert metadata_dict["schema_version"] == "v1"
    assert "event_id" in metadata_dict
    assert "timestamp" in metadata_dict

    print("✓ Metadata structure test passed")


def test_payload_structure():
    """Test Payload class structure"""
    # Test with dict
    payload = Payload({"key": "value", "number": 42})
    assert payload["key"] == "value"
    assert payload["number"] == 42

    # Test with JSON string
    payload_json = Payload('{"test": "data"}')
    assert payload_json["test"] == "data"

    # Test with plain string
    payload_str = Payload("plain text")
    assert payload_str["data"] == "plain text"

    print("✓ Payload structure test passed")


def test_event_structure():
    """Test Event class structure"""
    metadata = Metadata(
        event_type=EventType.MONITOR,
        provider="FilesystemMonitor"
    )
    payload = Payload({
        "process_id": 1234,
        "activity": "FileCreation",
        "details": {"file_path": "C:\\test.txt"}
    })

    event = Event(metadata, payload)

    assert event.get_type() == EventType.MONITOR
    assert event.get_provider() == "FilesystemMonitor"
    assert event.get_id() is not None
    assert event.get_payload() == payload

    # Test to_dict method
    event_dict = event.to_dict()
    assert "metadata" in event_dict
    assert "payload" in event_dict
    assert event_dict["metadata"]["event_type"] == "MONITOR"
    assert event_dict["payload"]["process_id"] == 1234

    # Test to_json method
    event_json = event.to_json()
    parsed = json.loads(event_json)
    assert parsed["metadata"]["event_type"] == "MONITOR"
    assert parsed["payload"]["activity"] == "FileCreation"

    print("✓ Event structure test passed")


def test_create_monitor_event():
    """Test create_monitor_event helper function"""
    event = create_monitor_event(
        provider="FilesystemMonitor",
        process_id=1384,
        process_name="test_process.exe",
        activity="FileCreation",
        details={
            "file_path": "C:\\Users\\User\\Documents\\test_file.txt",
            "file_size": 2048,
            "entropy": 7.5
        },
        thread_id=1508,
        subject_domain_name="DESKTOP-TEST"
    )

    assert event.get_type() == EventType.MONITOR
    assert event.get_provider() == "FilesystemMonitor"

    payload = event.get_payload()
    assert payload["process_id"] == 1384
    assert payload["process_name"] == "test_process.exe"
    assert payload["activity"] == "FileCreation"
    assert payload["thread_id"] == 1508
    assert payload["subject_domain_name"] == "DESKTOP-TEST"
    assert payload["details"]["file_path"] == "C:\\Users\\User\\Documents\\test_file.txt"
    assert payload["details"]["file_size"] == 2048
    assert payload["details"]["entropy"] == 7.5

    print("✓ create_monitor_event test passed")


def test_create_alert_event():
    """Test create_alert_event helper function"""
    event = create_alert_event(
        alert_id="alert-123456",
        severity="High",
        description="Ransomware activity detected involving process malware.exe",
        involved_process_name="malware.exe",
        involved_process_id=1384,
        related_events=[{"event_id": "test-event-1"}]
    )

    assert event.get_type() == EventType.ALERT
    assert event.get_provider() == "AlertHandler"

    payload = event.get_payload()
    assert payload["alert_id"] == "alert-123456"
    assert payload["severity"] == "High"
    assert payload["description"] == "Ransomware activity detected involving process malware.exe"
    assert payload["involved_process_name"] == "malware.exe"
    assert payload["involved_process_id"] == 1384
    assert len(payload["related_events"]) == 1

    print("✓ create_alert_event test passed")


def test_create_system_event():
    """Test create_system_event helper function"""
    event = create_system_event(
        provider="DetectionEngine",
        event_type_detail="CorrelationComplete",
        details={
            "events_analyzed": 150,
            "alerts_generated": 3,
            "processing_time_ms": 42
        }
    )

    assert event.get_type() == EventType.SYSTEM
    assert event.get_provider() == "DetectionEngine"

    payload = event.get_payload()
    assert payload["event_detail"] == "CorrelationComplete"
    assert payload["details"]["events_analyzed"] == 150
    assert payload["details"]["alerts_generated"] == 3

    print("✓ create_system_event test passed")


def test_create_user_event():
    """Test create_user_event helper function"""
    event = create_user_event(
        provider="WebUI",
        action="AcknowledgeAlert",
        details={
            "alert_id": "alert-123456",
            "user": "admin",
            "timestamp": datetime.now().isoformat()
        }
    )

    assert event.get_type() == EventType.USER
    assert event.get_provider() == "WebUI"

    payload = event.get_payload()
    assert payload["action"] == "AcknowledgeAlert"
    assert payload["details"]["alert_id"] == "alert-123456"
    assert payload["details"]["user"] == "admin"

    print("✓ create_user_event test passed")


def test_filesystem_monitor_events():
    """Test FileSystem Monitor event examples from OVERVIEW.md"""

    # Test FileCreation activity
    event = create_monitor_event(
        provider="FilesystemMonitor",
        process_id=1384,
        process_name="malware.exe",
        activity="FileCreation",
        details={
            "file_path": "C:\\Users\\User\\Documents\\important_file.txt",
            "file_size": 2048,
            "entropy": 7.5
        }
    )
    assert event.get_payload()["activity"] == "FileCreation"

    # Test FileModification activity
    event = create_monitor_event(
        provider="FilesystemMonitor",
        process_id=1384,
        process_name="malware.exe",
        activity="FileModification",
        details={
            "file_path": "C:\\Users\\User\\Documents\\important_file.txt",
            "previous_file_size": 2048,
            "new_file_size": 4096,
            "previous_entropy": 6.0,
            "new_entropy": 7.8
        }
    )
    assert event.get_payload()["activity"] == "FileModification"

    # Test FileEntropyChange activity
    event = create_monitor_event(
        provider="FilesystemMonitor",
        process_id=1384,
        process_name="malware.exe",
        activity="FileEntropyChange",
        details={
            "file_path": "C:\\Users\\User\\Documents\\important_file.txt",
            "previous_entropy": 6.0,
            "new_entropy": 7.8
        }
    )
    assert event.get_payload()["activity"] == "FileEntropyChange"

    print("✓ Filesystem Monitor events test passed")


def test_process_monitor_events():
    """Test Process Monitor event examples from OVERVIEW.md"""

    # Test ProcessCreation activity
    event = create_monitor_event(
        provider="ProcessMonitor",
        process_id=4567,
        process_name="suspicious.exe",
        activity="ProcessCreation",
        details={
            "process_name": "ransomware.exe",
            "process_id_": 4567,
            "parent_process_name": "explorer.exe",
            "parent_process_id_": 1234
        }
    )
    assert event.get_payload()["activity"] == "ProcessCreation"
    assert event.get_payload()["details"]["parent_process_name"] == "explorer.exe"

    print("✓ Process Monitor events test passed")


def test_io_monitor_events():
    """Test IO Monitor event examples from OVERVIEW.md"""

    # Test HighCPUUtilization activity
    event = create_monitor_event(
        provider="IOMonitor",
        process_id=5555,
        process_name="heavy_process.exe",
        activity="HighCPUUtilization",
        details={
            "cpu_usage_percent": 95.5
        }
    )
    assert event.get_payload()["activity"] == "HighCPUUtilization"

    # Test HighDiskIO activity
    event = create_monitor_event(
        provider="IOMonitor",
        process_id=5555,
        process_name="heavy_process.exe",
        activity="HighDiskIO",
        details={
            "disk_read_bytes_per_sec": 10485760,
            "disk_write_bytes_per_sec": 20971520
        }
    )
    assert event.get_payload()["activity"] == "HighDiskIO"

    print("✓ IO Monitor events test passed")


def test_event_serialization_deserialization():
    """Test that events can be serialized and deserialized correctly"""

    # Create an event
    original_event = create_monitor_event(
        provider="FilesystemMonitor",
        process_id=1234,
        process_name="test.exe",
        activity="FileCreation",
        details={"file_path": "C:\\test.txt"}
    )

    # Serialize to JSON
    json_str = original_event.to_json()

    # Parse JSON
    parsed = json.loads(json_str)

    # Reconstruct event
    metadata = Metadata(
        event_type=EventType[parsed["metadata"]["event_type"]],
        provider=parsed["metadata"]["provider"],
        event_id=parsed["metadata"]["event_id"],
        schema_version=parsed["metadata"]["schema_version"],
        timestamp=parsed["metadata"]["timestamp"]
    )
    payload = Payload(parsed["payload"])
    reconstructed_event = Event(metadata, payload)

    # Verify
    assert reconstructed_event.get_type() == original_event.get_type()
    assert reconstructed_event.get_provider() == original_event.get_provider()
    assert reconstructed_event.get_id() == original_event.get_id()
    assert reconstructed_event.get_payload()["activity"] == original_event.get_payload()["activity"]

    print("✓ Event serialization/deserialization test passed")


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("Testing Event Architecture (OVERVIEW.md compliance)")
    print("=" * 60 + "\n")

    test_event_type_enum()
    test_metadata_structure()
    test_payload_structure()
    test_event_structure()
    test_create_monitor_event()
    test_create_alert_event()
    test_create_system_event()
    test_create_user_event()
    test_filesystem_monitor_events()
    test_process_monitor_events()
    test_io_monitor_events()
    test_event_serialization_deserialization()

    print("\n" + "=" * 60)
    print("✓ ALL TESTS PASSED - Event architecture is compliant!")
    print("=" * 60 + "\n")

