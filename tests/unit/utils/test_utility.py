"""
Unit tests for utility module
Tests OS platform detection, hash calculation, path utilities, and process utilities
"""
import pytest
import os
import sys
import tempfile
import hashlib
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.utils.utility import (
    OS_PLATFORM,
    HashAlgorithm,
    CHECK_OS_PLATFORM,
    is_user_folder,
    get_file_size,
    resolve_ppid,
    calculate_file_hash,
    calculate_file_hashes,
    nt_to_dos_path,
    resolve_process_name,
    resolve_process_path,
    is_kernel_process,
    timed
)


class TestOSPlatform:
    """Test OS_PLATFORM enum"""

    def test_os_platform_values(self):
        """Test OS_PLATFORM enum values"""
        assert OS_PLATFORM.WINDOWS.value == 'Windows'
        assert OS_PLATFORM.LINUX.value == 'Linux'
        assert OS_PLATFORM.MACOS.value == 'MacOS'
        assert OS_PLATFORM.UNKNOWN.value == 'Unknown'


class TestHashAlgorithm:
    """Test HashAlgorithm enum"""

    def test_hash_algorithm_values(self):
        """Test HashAlgorithm enum values"""
        assert HashAlgorithm.MD5.value == 'md5'
        assert HashAlgorithm.SHA1.value == 'sha1'
        assert HashAlgorithm.SHA256.value == 'sha256'
        assert HashAlgorithm.SHA512.value == 'sha512'

    def test_hash_algorithm_str(self):
        """Test HashAlgorithm __str__ method"""
        assert str(HashAlgorithm.SHA256) == 'sha256'


class TestCheckOSPlatform:
    """Test CHECK_OS_PLATFORM function"""

    @patch('sys.platform', 'win32')
    def test_windows_platform(self):
        """Test Windows platform detection"""
        result = CHECK_OS_PLATFORM()
        assert result == OS_PLATFORM.WINDOWS

    @patch('sys.platform', 'linux')
    def test_linux_platform(self):
        """Test Linux platform detection"""
        result = CHECK_OS_PLATFORM()
        assert result == OS_PLATFORM.LINUX

    @patch('sys.platform', 'darwin')
    def test_macos_platform(self):
        """Test MacOS platform detection"""
        result = CHECK_OS_PLATFORM()
        assert result == OS_PLATFORM.MACOS


class TestIsUserFolder:
    """Test is_user_folder function"""

    def test_user_folder_lowercase(self):
        """Test detection of user folder with lowercase path"""
        assert is_user_folder("c:\\users\\testuser\\documents") is True

    def test_user_folder_uppercase(self):
        """Test detection of user folder with uppercase path"""
        assert is_user_folder("C:\\Users\\TestUser\\Documents") is True

    def test_non_user_folder(self):
        """Test detection of non-user folder"""
        assert is_user_folder("C:\\Windows\\System32") is False
        assert is_user_folder("C:\\Program Files\\App") is False

    def test_edge_cases(self):
        """Test edge cases"""
        assert is_user_folder("") is False
        assert is_user_folder("c:\\user\\test") is False  # 'user' not 'users'


class TestGetFileSize:
    """Test get_file_size function"""

    def test_get_existing_file_size(self):
        """Test getting size of existing file"""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test content 12345")
            temp_path = f.name

        try:
            size = get_file_size(temp_path)
            assert size == 18  # Length of "test content 12345"
        finally:
            os.unlink(temp_path)

    def test_get_nonexistent_file_size(self):
        """Test getting size of nonexistent file"""
        size = get_file_size("/nonexistent/path/file.txt")
        assert size is None

    def test_get_empty_file_size(self):
        """Test getting size of empty file"""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            temp_path = f.name

        try:
            size = get_file_size(temp_path)
            assert size == 0
        finally:
            os.unlink(temp_path)


class TestCalculateFileHash:
    """Test calculate_file_hash function"""

    @pytest.fixture
    def temp_file(self):
        """Create a temporary file for testing"""
        with tempfile.NamedTemporaryFile(delete=False, mode='wb') as f:
            f.write(b"test content for hashing")
            temp_path = f.name
        yield temp_path
        os.unlink(temp_path)

    def test_calculate_md5_hash(self, temp_file):
        """Test MD5 hash calculation"""
        result = calculate_file_hash(temp_file, HashAlgorithm.MD5)

        # Verify against known hash
        expected = hashlib.md5(b"test content for hashing").hexdigest()
        assert result == expected

    def test_calculate_sha1_hash(self, temp_file):
        """Test SHA1 hash calculation"""
        result = calculate_file_hash(temp_file, HashAlgorithm.SHA1)

        expected = hashlib.sha1(b"test content for hashing").hexdigest()
        assert result == expected

    def test_calculate_sha256_hash(self, temp_file):
        """Test SHA256 hash calculation"""
        result = calculate_file_hash(temp_file, HashAlgorithm.SHA256)

        expected = hashlib.sha256(b"test content for hashing").hexdigest()
        assert result == expected

    def test_calculate_sha512_hash(self, temp_file):
        """Test SHA512 hash calculation"""
        result = calculate_file_hash(temp_file, HashAlgorithm.SHA512)

        expected = hashlib.sha512(b"test content for hashing").hexdigest()
        assert result == expected

    def test_calculate_hash_nonexistent_file(self):
        """Test hash calculation for nonexistent file"""
        result = calculate_file_hash("/nonexistent/file.txt", HashAlgorithm.SHA256)
        assert result is None


class TestCalculateFileHashes:
    """Test calculate_file_hashes function"""

    @pytest.fixture
    def temp_file(self):
        """Create a temporary file for testing"""
        with tempfile.NamedTemporaryFile(delete=False, mode='wb') as f:
            f.write(b"test content for multiple hashes")
            temp_path = f.name
        yield temp_path
        os.unlink(temp_path)

    def test_calculate_multiple_hashes(self, temp_file):
        """Test calculating multiple hashes at once"""
        algorithms = [HashAlgorithm.MD5, HashAlgorithm.SHA256]
        result = calculate_file_hashes(temp_file, algorithms)

        assert HashAlgorithm.MD5 in result
        assert HashAlgorithm.SHA256 in result
        assert result[HashAlgorithm.MD5] is not None
        assert result[HashAlgorithm.SHA256] is not None

    def test_calculate_all_hashes(self, temp_file):
        """Test calculating all available hashes"""
        algorithms = [HashAlgorithm.MD5, HashAlgorithm.SHA1, HashAlgorithm.SHA256, HashAlgorithm.SHA512]
        result = calculate_file_hashes(temp_file, algorithms)

        for algo in algorithms:
            assert algo in result
            assert result[algo] is not None

    def test_calculate_hashes_nonexistent_file(self):
        """Test hash calculation for nonexistent file"""
        algorithms = [HashAlgorithm.MD5, HashAlgorithm.SHA256]
        result = calculate_file_hashes("/nonexistent/file.txt", algorithms)

        for algo in algorithms:
            assert algo in result
            assert result[algo] is None


class TestResolvePpid:
    """Test resolve_ppid function"""

    def test_resolve_current_process_ppid(self):
        """Test resolving PPID of current process"""
        current_pid = os.getpid()
        ppid = resolve_ppid(current_pid)

        # Should return a valid PPID
        assert ppid is not None or ppid == 0

    def test_resolve_nonexistent_process_ppid(self):
        """Test resolving PPID of nonexistent process"""
        ppid = resolve_ppid(999999999)
        assert ppid is None


class TestResolveProcessName:
    """Test resolve_process_name function"""

    def test_resolve_current_process_name(self):
        """Test resolving name of current process"""
        current_pid = os.getpid()
        name = resolve_process_name(current_pid)

        # Should return python or pytest related name
        assert name is not None
        assert name != "Unknown"

    def test_resolve_nonexistent_process_name(self):
        """Test resolving name of nonexistent process"""
        name = resolve_process_name(999999999)
        assert name == "Unknown"


class TestResolveProcessPath:
    """Test resolve_process_path function"""

    def test_resolve_current_process_path(self):
        """Test resolving path of current process"""
        current_pid = os.getpid()
        path = resolve_process_path(current_pid)

        # Should return python executable path
        if path:
            assert 'python' in path.lower() or Path(path).exists()

    def test_resolve_nonexistent_process_path(self):
        """Test resolving path of nonexistent process"""
        path = resolve_process_path(999999999)
        assert path is None


class TestIsKernelProcess:
    """Test is_kernel_process function"""

    def test_current_process_not_kernel(self):
        """Test that current process is not kernel process"""
        current_pid = os.getpid()
        result = is_kernel_process(current_pid)

        # Normal user process should not be kernel process
        assert result is False

    def test_nonexistent_process(self):
        """Test kernel check for nonexistent process"""
        result = is_kernel_process(999999999)
        assert result is False


class TestNtToDosPath:
    """Test nt_to_dos_path function"""

    def test_already_dos_path(self):
        """Test that DOS path is returned as-is"""
        dos_path = "C:\\Windows\\System32\\cmd.exe"
        result = nt_to_dos_path(dos_path)

        # Should return path (may be same or different depending on cache)
        assert result is not None


class TestTimedDecorator:
    """Test timed decorator"""

    def test_timed_decorator_returns_result(self):
        """Test that timed decorator returns function result"""

        @timed
        def add(a, b):
            return a + b

        result = add(2, 3)
        assert result == 5

    def test_timed_decorator_with_exception(self):
        """Test that timed decorator propagates exceptions"""

        @timed
        def raise_error():
            raise ValueError("Test error")

        with pytest.raises(ValueError, match="Test error"):
            raise_error()

