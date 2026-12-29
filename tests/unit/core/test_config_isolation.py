"""
Guards the test setup itself: tests must never use the developer's real configuration
"""
from pathlib import Path

import backend
from backend.core.configuration_manager import ConfigurationManager, PROJECT_ROOT


def test_tests_use_a_temporary_config():
    real_config = PROJECT_ROOT / "config.yaml"
    assert ConfigurationManager.CONFIG_PATH != real_config
    # backend.CONFIG is the instance created on import, before any test could replace it
    assert Path(backend.CONFIG._config_file_path) == ConfigurationManager.CONFIG_PATH
    assert PROJECT_ROOT not in ConfigurationManager.CONFIG_PATH.parents


def test_background_services_are_disabled():
    """No test should be able to start real monitors or index the system by accident"""
    assert backend.CONFIG.is_system_indexer_enabled() is False
    assert not any(task["enabled"] for task in backend.CONFIG._config["tasks"].values())
