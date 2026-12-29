"""
Tests that matched rules lead to alerts, and that ordinary programs do not match them
"""
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.controller import detection_engine
from backend.controller.detection_engine import DetectionEngine
from backend.core.event import create_monitor_event
from backend.core.redis_state_manager import RedisStateManager

PID = 4242


@pytest.fixture
def engine():
    broker = MagicMock()
    broker.publish = AsyncMock()
    state = MagicMock()
    state.get_set.return_value = set()
    engine = DetectionEngine(broker)
    engine._signature_checker = MagicMock()
    with patch.object(RedisStateManager, "get", return_value=state), \
            patch.object(detection_engine, "resolve_ppid", return_value=None), \
            patch.object(detection_engine, "resolve_process_start_time", return_value=None):
        yield engine


async def send(engine, activity, details, name="app.exe", path="C:\\t\\app.exe", provider="FilesystemMonitor"):
    await engine._process_event(create_monitor_event(
        provider=provider, process_id=PID, process_name=name, process_path=path, activity=activity, details=details))
    return engine.process_tree.get_process(PID)


async def start(engine, command_line, name="app.exe", path="C:\\t\\app.exe"):
    return await send(engine, "ProcessCreation", {"command_line": command_line}, name, path, "ProcessMonitor")


async def create_file(engine, file_name, **kwargs):
    return await send(engine, "FileCreation", {"file_path": f"C:\\d\\{file_name}", "entropy": -1}, **kwargs)


def alerts(engine):
    return [call.args[1].get_payload() for call in engine._broker.publish.call_args_list]


def rules(node):
    return [match.rule.rule_name for match in node.matched_rules]


@pytest.mark.asyncio
async def test_deleting_shadow_copies_raises_an_alert_that_names_the_rule(engine):
    await start(engine, "vssadmin.exe delete shadows /all /quiet",
                "vssadmin.exe", "C:\\Windows\\System32\\vssadmin.exe")
    [alert] = alerts(engine)
    assert alert["severity"] == "High"
    assert "Recovery System Tampering" in alert["description"]
    details = alert["detection_details"]
    assert "Recovery System Tampering" in [rule["rule_name"] for rule in details["matched_rules"]]
    assert details["command_line"].startswith("vssadmin.exe delete")


@pytest.mark.asyncio
async def test_rule_scores_once_per_process(engine):
    node = await start(engine, "bcdedit /set recoveryenabled no")
    assert node.suspicion_score == 50
    for i in range(5):
        await create_file(engine, f"{i}.txt")
    assert node.suspicion_score == 50


@pytest.mark.asyncio
async def test_one_weak_indicator_does_not_raise_an_alert(engine):
    node = await start(engine, "powershell -ExecutionPolicy Bypass -File build.ps1", "powershell.exe")
    assert rules(node) == ["LOTL Tool Abuse"]
    assert alerts(engine) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["HOW_TO_DECRYPT.txt", "!how_to_decrypt!.hta", "YOUR_FILES_ARE_ENCRYPTED.html"])
async def test_ransom_note_raises_an_alert(engine, name):
    node = await create_file(engine, name)
    assert rules(node) == ["Ransom Note Creation"]
    assert alerts(engine)[0]["severity"] == "Critical"


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["README.txt", "readme.html", "bitlocker_recovery_key.txt", "restore_files.py"])
async def test_ordinary_file_names_are_not_ransom_notes(engine, name):
    assert rules(await create_file(engine, name)) == []


@pytest.mark.asyncio
async def test_generic_note_name_counts_after_files_were_encrypted(engine):
    node = await create_file(engine, "README.txt")
    node.high_entropy_files = 5
    assert "Ransom Note Creation" in rules(await create_file(engine, "b.dat"))


@pytest.mark.asyncio
@pytest.mark.parametrize("name,expected", [
    ("tor.exe", True), ("tor-browser.exe", True),
    ("monitor.exe", False), ("editor.exe", False), ("StorageService.exe", False), ("torrent.exe", False),
])
async def test_tor_program_names(engine, name, expected):
    assert ("Tor Connection Activity" in rules(await create_file(engine, "a.txt", name=name))) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("command,expected", [
    ("net use Z: \\\\server\\share", True), ('"C:\\Windows\\System32\\net.exe" view', True),
    ("dotnet user-secrets list", False), ("dotnet use", False),
])
async def test_network_share_commands(engine, command, expected):
    assert ("Network Share Enumeration" in rules(await start(engine, command))) is expected


@pytest.mark.asyncio
async def test_writing_many_files_is_not_suspicious_by_itself(engine):
    for i in range(150):
        node = await create_file(engine, f"{i}.obj")
    assert rules(node) == []
    assert alerts(engine) == []


@pytest.mark.asyncio
async def test_encrypting_files_in_place_raises_an_alert(engine):
    for i in range(10):
        node = await send(engine, "FileModification", {"file_path": f"C:\\d\\{i}.docx", "entropy": 7.9})
    assert node.files_modified == 10
    assert node.file_extensions_modified == {".docx"}
    assert alerts(engine)


@pytest.mark.asyncio
async def test_reused_pid_does_not_inherit_the_old_process(engine):
    old = engine.process_tree.add_process(PID, None, "old.exe", "C:\\old.exe")
    old.suspicion_score = 80
    started = datetime.now() + timedelta(seconds=5)
    with patch.object(detection_engine, "resolve_process_start_time", return_value=started):
        node = await create_file(engine, "a.txt", name="notepad.exe", path="C:\\Windows\\notepad.exe")
    assert (node.name, node.suspicion_score) == ("notepad.exe", 0)
    assert alerts(engine) == []


@pytest.mark.asyncio
async def test_reused_pid_with_the_same_program_name(engine):
    old = engine.process_tree.add_process(PID, None, "app.exe", "C:\\t\\app.exe")
    old.is_active = False
    assert await start(engine, "app.exe") is not old


@pytest.mark.asyncio
async def test_running_process_cannot_shed_its_score_by_changing_name(engine):
    node = engine.process_tree.add_process(PID, None, "evil.exe", "C:\\evil.exe")
    node.suspicion_score = 40
    started = datetime.now() - timedelta(seconds=30)
    with patch.object(detection_engine, "resolve_process_start_time", return_value=started):
        assert await create_file(engine, "a.txt", name="other.exe") is node
        assert await start(engine, "evil.exe", "evil.exe") is node


@pytest.mark.asyncio
async def test_signature_is_requested_once_and_stored(engine):
    await create_file(engine, "a.txt")
    node = await create_file(engine, "b.txt")
    engine._signature_checker.request.assert_called_once()
    path, on_result = engine._signature_checker.request.call_args.args
    assert path == node.path
    assert node.is_signed is None
    on_result(True)
    assert node.is_signed is True


@pytest.mark.asyncio
async def test_unchecked_signature_does_not_count_as_unsigned(engine):
    parent = engine.process_tree.add_process(1, None, "parent.exe", auto_fill_parents=False)
    child = engine.process_tree.add_process(2, 1, "child.exe", auto_fill_parents=False)
    parent.is_signed = True
    child.suspicion_score = 100
    now = datetime.now()
    assert not await engine._check_unsigned_child_process_spawn(parent, now)
    assert not await engine._check_dropper_payload_execution(parent, now)
    child.is_signed = False
    assert await engine._check_unsigned_child_process_spawn(parent, now)
    assert await engine._check_dropper_payload_execution(parent, now)


@pytest.mark.asyncio
async def test_wallpaper_change_needs_other_suspicious_behaviour(engine):
    change = {"target_object": "HKCU\\Control Panel\\Desktop\\Wallpaper"}
    node = await send(engine, "RegistryWrite", change, provider="RegistryMonitor")
    assert rules(node) == []
    node.suspicion_score = 40
    await send(engine, "RegistryWrite", change, provider="RegistryMonitor")
    assert rules(node) == ["Desktop Wallpaper Modification"]
