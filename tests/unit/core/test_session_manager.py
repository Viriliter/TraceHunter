"""
Unit tests for SessionManager class
Tests singleton pattern, monitor registration, and session management
"""
import pytest
import threading
from unittest.mock import MagicMock

from backend.core.session_manager import SessionManager


@pytest.fixture(autouse=True)
def reset_singleton():
    """Reset SessionManager singleton before and after each test"""
    # Reset before test
    SessionManager._SessionManager__instance = None

    yield

    # Reset after test
    SessionManager._SessionManager__instance = None


class TestSessionManagerSingleton:
    """Test SessionManager singleton pattern"""

    def test_singleton_returns_same_instance(self):
        """Test that multiple calls return the same instance"""
        sm1 = SessionManager()
        sm2 = SessionManager()
        sm3 = SessionManager.get()

        assert sm1 is sm2
        assert sm1 is sm3

    def test_singleton_thread_safe(self):
        """Test that singleton is thread-safe"""
        instances = []

        def create_instance():
            instances.append(SessionManager())

        threads = [threading.Thread(target=create_instance) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All instances should be the same
        assert all(inst is instances[0] for inst in instances)

    def test_get_class_method(self):
        """Test get() class method returns singleton"""
        sm = SessionManager.get()
        assert sm is SessionManager()


class TestSessionManagerInit:
    """Test SessionManager initialization"""

    def test_session_id_generated(self):
        """Test that session ID is generated on init"""
        sm = SessionManager()

        assert sm.session_id is not None
        assert len(sm.session_id) == 36  # UUID format

    def test_initial_state(self):
        """Test initial state after creation"""
        sm = SessionManager()

        assert sm._core_tasks == {}
        assert sm._core_task_classes == {}
        assert sm._broker is None
        assert sm._restart_enabled is True
        assert sm._available_monitors == {}
        assert sm._monitor_status == {}
        assert sm._user_stopped_monitors == set()

    def test_initialization_happens_once(self):
        """Test that initialization only happens once"""
        sm1 = SessionManager()
        original_session_id = sm1.session_id

        # Create "new" instance (should return same singleton)
        sm2 = SessionManager()

        assert sm2.session_id == original_session_id


class TestSessionManagement:
    """Test session management methods"""

    def test_get_session_id(self):
        """Test get_session_id returns the session ID"""
        sm = SessionManager()

        assert sm.get_session_id() == sm.session_id

    def test_set_broker(self):
        """Test setting message broker"""
        sm = SessionManager()
        mock_broker = MagicMock()

        sm.set_broker(mock_broker)

        assert sm._broker == mock_broker


class TestMonitorRegistration:
    """Test monitor registration functionality"""

    def test_register_available_monitor(self):
        """Test registering a monitor"""
        sm = SessionManager()
        mock_monitor_class = MagicMock()

        sm.register_available_monitor("TestMonitor", mock_monitor_class)

        assert "TestMonitor" in sm._available_monitors
        assert sm._available_monitors["TestMonitor"] == mock_monitor_class

    def test_get_available_monitors(self):
        """Test getting all available monitors"""
        sm = SessionManager()
        mock_class1 = MagicMock()
        mock_class2 = MagicMock()

        sm.register_available_monitor("Monitor1", mock_class1)
        sm.register_available_monitor("Monitor2", mock_class2)

        monitors = sm.get_available_monitors()

        assert len(monitors) == 2
        assert monitors["Monitor1"] == mock_class1
        assert monitors["Monitor2"] == mock_class2

    def test_get_available_monitors_returns_copy(self):
        """Test that get_available_monitors returns a copy"""
        sm = SessionManager()
        sm.register_available_monitor("TestMonitor", MagicMock())

        monitors = sm.get_available_monitors()
        monitors["NewMonitor"] = MagicMock()  # Modify copy

        # Original should be unchanged
        assert "NewMonitor" not in sm._available_monitors

    def test_get_available_monitor_names(self):
        """Test getting list of monitor names"""
        sm = SessionManager()
        sm.register_available_monitor("Monitor1", MagicMock())
        sm.register_available_monitor("Monitor2", MagicMock())

        names = sm.get_available_monitor_names()

        assert "Monitor1" in names
        assert "Monitor2" in names
        assert len(names) == 2

    def test_is_monitor_available(self):
        """Test checking if monitor is available"""
        sm = SessionManager()
        sm.register_available_monitor("ExistingMonitor", MagicMock())

        assert sm.is_monitor_available("ExistingMonitor") is True
        assert sm.is_monitor_available("NonExistingMonitor") is False


class TestMonitorStatus:
    """Test monitor status tracking"""

    def test_update_monitor_status(self):
        """Test updating monitor status"""
        sm = SessionManager()
        status_data = {
            "status": "active",
            "events_processed": 100,
            "last_update": "2024-01-01T00:00:00"
        }

        sm.update_monitor_status("TestMonitor", status_data)

        assert sm._monitor_status["TestMonitor"] == status_data

    def test_get_monitor_status(self):
        """Test getting single monitor status"""
        sm = SessionManager()
        status_data = {"status": "active"}
        sm.update_monitor_status("TestMonitor", status_data)

        result = sm.get_monitor_status("TestMonitor")

        assert result == status_data

    def test_get_monitor_status_nonexistent(self):
        """Test getting status for nonexistent monitor"""
        sm = SessionManager()

        result = sm.get_monitor_status("NonExistent")

        assert result is None

    def test_get_all_monitor_status(self):
        """Test getting all monitor statuses"""
        sm = SessionManager()
        sm.update_monitor_status("Monitor1", {"status": "active"})
        sm.update_monitor_status("Monitor2", {"status": "stopped"})

        all_status = sm.get_all_monitor_status()

        assert len(all_status) == 2
        assert all_status["Monitor1"]["status"] == "active"
        assert all_status["Monitor2"]["status"] == "stopped"

    def test_get_all_monitor_status_returns_copy(self):
        """Test that get_all_monitor_status returns a copy"""
        sm = SessionManager()
        sm.update_monitor_status("TestMonitor", {"status": "active"})

        all_status = sm.get_all_monitor_status()
        all_status["NewMonitor"] = {"status": "new"}

        # Original should be unchanged
        assert "NewMonitor" not in sm._monitor_status


class TestUserStoppedMonitors:
    """Test user-stopped monitors tracking"""

    def test_user_stopped_monitors_initially_empty(self):
        """Test that user-stopped monitors set is initially empty"""
        sm = SessionManager()

        assert len(sm._user_stopped_monitors) == 0

    def test_add_user_stopped_monitor(self):
        """Test adding a user-stopped monitor"""
        sm = SessionManager()

        sm._user_stopped_monitors.add("TestMonitor")

        assert "TestMonitor" in sm._user_stopped_monitors

    def test_remove_user_stopped_monitor(self):
        """Test removing a user-stopped monitor"""
        sm = SessionManager()
        sm._user_stopped_monitors.add("TestMonitor")

        sm._user_stopped_monitors.discard("TestMonitor")

        assert "TestMonitor" not in sm._user_stopped_monitors

