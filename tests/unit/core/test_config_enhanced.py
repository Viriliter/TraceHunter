"""
Enhanced unit tests for ConfigurationManager
Additional tests to increase code coverage
"""
import sys
import os
import pytest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.core.configuration_manager import ConfigurationManager


class TestConfigurationManagerEnhanced:
    """Enhanced tests for ConfigurationManager"""

    def test_singleton_instance(self):
        """Test that ConfigurationManager returns same instance"""
        inst1 = ConfigurationManager()
        inst2 = ConfigurationManager.get()
        inst3 = ConfigurationManager()

        assert inst1 is inst2
        assert inst2 is inst3

    def test_get_value_nested(self):
        """Test getting nested configuration values"""
        config = ConfigurationManager.get()

        # Test getting nested values
        app_name = config.get_value("application.name")
        assert app_name is not None

    def test_get_value_with_default(self):
        """Test getting value with default fallback"""
        config = ConfigurationManager.get()

        value = config.get_value("nonexistent.key.path", default="default_val")
        assert value == "default_val"

    def test_get_all_config_method(self):
        """Test getting entire configuration"""
        config = ConfigurationManager.get()

        all_config = config.get_all()
        assert isinstance(all_config, dict)
        assert len(all_config) > 0

    def test_get_backend_host(self):
        """Test getting backend host"""
        config = ConfigurationManager.get()

        host = config.get_backend_host()
        assert isinstance(host, str)

    def test_get_backend_port(self):
        """Test getting backend port"""
        config = ConfigurationManager.get()

        port = config.get_backend_port()
        assert isinstance(port, int)
        assert port > 0

    def test_get_redis_host(self):
        """Test getting Redis host"""
        config = ConfigurationManager.get()

        host = config.get_redis_host()
        assert isinstance(host, str)

    def test_get_redis_port(self):
        """Test getting Redis port"""
        config = ConfigurationManager.get()

        port = config.get_redis_port()
        assert isinstance(port, int)

    def test_get_redis_db(self):
        """Test getting Redis database number"""
        config = ConfigurationManager.get()

        db = config.get_redis_db()
        assert isinstance(db, int)
        assert db >= 0

    def test_get_redis_password(self):
        """Test getting Redis password"""
        config = ConfigurationManager.get()

        password = config.get_redis_password()
        assert password is None or isinstance(password, str)

    def test_get_redis_prefix(self):
        """Test getting Redis key prefix"""
        config = ConfigurationManager.get()

        prefix = config.get_redis_prefix()
        assert isinstance(prefix, str)

    def test_get_enabled_tasks(self):
        """Test getting enabled tasks list"""
        config = ConfigurationManager.get()

        tasks = config.get_enabled_tasks()
        assert isinstance(tasks, list)

    def test_get_log_level(self):
        """Test getting log level"""
        config = ConfigurationManager.get()

        level = config.get_log_level()
        assert isinstance(level, int)

    def test_get_console_log_enabled(self):
        """Test getting console log enabled status"""
        config = ConfigurationManager.get()

        enabled = config.get_console_log_enabled()
        assert isinstance(enabled, bool)

    def test_get_file_log_enabled(self):
        """Test getting file log enabled status"""
        config = ConfigurationManager.get()

        enabled = config.get_file_log_enabled()
        assert isinstance(enabled, bool)

    def test_get_log_file_path(self):
        """Test getting log file path"""
        config = ConfigurationManager.get()

        path = config.get_log_file_path()
        assert isinstance(path, str)

    def test_get_log_max_size_mb(self):
        """Test getting log max size"""
        config = ConfigurationManager.get()

        size = config.get_log_max_size_mb()
        assert isinstance(size, (int, float))
        assert size > 0

    def test_get_log_backup_count(self):
        """Test getting log backup count"""
        config = ConfigurationManager.get()

        count = config.get_log_backup_count()
        assert isinstance(count, int)
        assert count >= 0

    def test_get_log_max_time_hours(self):
        """Test getting log max time"""
        config = ConfigurationManager.get()

        hours = config.get_log_max_time_hours()
        assert hours is None or isinstance(hours, (int, float))

    def test_is_process_whitelisted_string(self):
        """Test checking if process is whitelisted with string"""
        config = ConfigurationManager.get()

        # Just test that the method works
        result = config.is_process_whitelisted("nonexistent.exe")
        assert isinstance(result, bool)

    def test_get_whitelisted_processes_details_returns_list(self):
        """Test get_whitelisted_processes_details returns list"""
        config = ConfigurationManager.get()

        details = config.get_whitelisted_processes_details()
        assert isinstance(details, list)

    def test_get_entropy_threshold(self):
        """Test getting entropy threshold"""
        config = ConfigurationManager.get()

        threshold = config.get_entropy_threshold()
        assert isinstance(threshold, (int, float))
        assert threshold > 0

    def test_config_has_lock(self):
        """Test that configuration has thread lock"""
        config = ConfigurationManager.get()

        assert hasattr(config, '_config_lock')

    def test_config_paths_exist(self):
        """Test that config path attributes exist"""
        assert hasattr(ConfigurationManager, 'DEFAULT_CONFIG_PATH')
        assert hasattr(ConfigurationManager, 'CONFIG_PATH')
        assert isinstance(ConfigurationManager.DEFAULT_CONFIG_PATH, Path)
        assert isinstance(ConfigurationManager.CONFIG_PATH, Path)

    def test_config_initialized_flag(self):
        """Test that config has initialized flag"""
        config = ConfigurationManager.get()

        assert hasattr(config, '_initialized')
        assert config._initialized is True

    def test_using_default_config_flag_exists(self):
        """Test that using_default_config flag exists"""
        config = ConfigurationManager.get()

        assert hasattr(config, '_using_default_config')

    def test_config_file_path_tracked(self):
        """Test that config file path is tracked"""
        config = ConfigurationManager.get()

        assert hasattr(config, '_config_file_path')

    def test_remove_nonexistent_process(self):
        """Test removing a process that doesn't exist"""
        config = ConfigurationManager.get()

        result = config.remove_process_from_whitelist("nonexistent_process_12345.exe", save=False)
        # Should return False or handle gracefully
        assert isinstance(result, bool)

    def test_add_process_with_no_path(self):
        """Test adding process without path"""
        config = ConfigurationManager.get()

        # Add without path - should handle gracefully
        result = config.add_process_to_whitelist("test_no_path.exe", None, save=False)
        assert isinstance(result, bool)

    def test_is_process_whitelisted_with_invalid_path(self):
        """Test checking whitelist with invalid path"""
        config = ConfigurationManager.get()

        result = config.is_process_whitelisted("test.exe", "C:\\nonexistent\\path\\test.exe")
        assert isinstance(result, bool)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

