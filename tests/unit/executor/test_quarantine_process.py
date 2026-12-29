"""Tests that quarantining a process reports what really happened"""
from unittest.mock import MagicMock, patch

import pytest

from backend.core.redis_state_manager import RedisStateManager
from backend.executor.actions import ProcessMitigator, QuarantineManager


@pytest.fixture
def state():
    state = MagicMock()
    with patch.object(RedisStateManager, "get", return_value=state):
        yield state


@pytest.fixture
def manager(tmp_path):
    return QuarantineManager(str(tmp_path / "quarantine"))


def quarantine(manager, suspended, quarantined):
    with patch.object(QuarantineManager, "TEST_MODE", False), \
            patch.object(ProcessMitigator, "suspend_process", return_value=suspended), \
            patch.object(QuarantineManager, "quarantine_file", return_value=quarantined):
        return manager.quarantine_process(pid=999999999, path="C:\\Evil.exe")


def test_test_mode_admits_nothing_was_done_and_keeps_monitoring(manager, state):
    result, status = manager.quarantine_process(pid=999999999, path="C:\\Evil.exe")
    assert status == 200
    assert result["test_mode"] is True
    assert (result["success"], result["suspended"], result["quarantined"]) == (False, False, False)
    assert "nothing was done" in result["message"]
    state.add_to_set.assert_not_called()


@pytest.mark.parametrize("suspended,quarantined", [(True, False), (False, True)])
def test_failed_quarantine_keeps_monitoring(manager, state, suspended, quarantined):
    result, _ = quarantine(manager, suspended, quarantined)
    assert result["success"] is False
    state.add_to_set.assert_not_called()


def test_successful_quarantine_is_dismissed(manager, state):
    result, _ = quarantine(manager, True, True)
    assert result["success"] is True
    dismissed = {call.args for call in state.add_to_set.call_args_list}
    assert dismissed == {("dismissed:pids", 999999999), ("dismissed:paths", "c:\\evil.exe")}
