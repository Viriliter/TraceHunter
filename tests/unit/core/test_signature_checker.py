"""Tests for the background signature checker"""
import threading
from unittest.mock import patch

from backend.core import signature_checker
from backend.core.signature_checker import SignatureChecker


def verified(is_valid, error=None):
    return {"is_signed": True, "is_valid": is_valid, "error": error}


def test_result_is_cached_until_the_file_changes(tmp_path):
    file = tmp_path / "a.exe"
    file.write_bytes(b"one")
    checker = SignatureChecker()
    with patch.object(signature_checker, "verify_file_signature", return_value=verified(True)) as verify:
        assert checker.check(str(file)) is True
        assert checker.check(str(file)) is True
        assert verify.call_count == 1
        file.write_bytes(b"replaced")
        verify.return_value = verified(False)
        assert checker.check(str(file)) is False


def test_undetermined_signature_is_unknown_and_not_cached(tmp_path):
    file = tmp_path / "a.exe"
    file.write_bytes(b"one")
    checker = SignatureChecker()
    with patch.object(signature_checker, "verify_file_signature", return_value=verified(False, "timed out")) as verify:
        assert checker.check(str(file)) is None
        verify.return_value = verified(True)
        assert checker.check(str(file)) is True
    assert checker.check(str(tmp_path / "missing.exe")) is None


def test_worker_survives_a_failing_check(tmp_path):
    file = tmp_path / "a.exe"
    file.write_bytes(b"one")
    checker = SignatureChecker()
    done, results = threading.Event(), []

    def store(signed):
        results.append(signed)
        done.set()

    with patch.object(signature_checker, "verify_file_signature", side_effect=[RuntimeError, verified(True)]):
        assert checker.request(str(file), results.append)
        assert checker.request(str(file), store)
        assert done.wait(10)
    assert results == [True]


def test_full_queue_drops_the_request():
    with patch.object(SignatureChecker, "MAX_WAITING", 1), patch.object(SignatureChecker, "_run"):
        checker = SignatureChecker()
        assert checker.request("a", print)
        assert not checker.request("b", print)
