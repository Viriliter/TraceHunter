import json
import types
import subprocess
import pytest

# Import backend create_app and helper functions
import backend.__init__ as backend_mod
from backend.utils import utility


def test_csrf_protection_missing_header_returns_403():
    # Monkeypatch run_async_tasks to avoid heavy background processing
    backend_mod.run_async_tasks = lambda: None
    app, socketio = backend_mod.create_app()
    client = app.test_client()

    resp = client.post('/api/indexing/start', json={})  # No X-Requested-With header
    assert resp.status_code == 403, f"Expected 403 for missing header, got {resp.status_code}"


def test_csrf_protection_with_header_allows_request():
    backend_mod.run_async_tasks = lambda: None
    app, socketio = backend_mod.create_app()
    client = app.test_client()

    resp = client.post('/api/indexing/start', json={}, headers={"X-Requested-With": "XMLHttpRequest"})
    # Could be 200 success or 500 internal depending on environment; just not 403
    assert resp.status_code != 403, f"Did not expect 403 when header present, got {resp.status_code}"


def test_csp_header_present_on_root():
    backend_mod.run_async_tasks = lambda: None
    app, socketio = backend_mod.create_app()
    client = app.test_client()

    resp = client.get('/')
    assert 'Content-Security-Policy' in resp.headers, "CSP header missing"
    csp = resp.headers['Content-Security-Policy']
    assert "default-src" in csp and "script-src" in csp, "CSP header seems incomplete"


def test_resolve_provider_rejects_unsafe_name(monkeypatch):
    # Provide a dummy subprocess result so we don't call real 'logman'
    class DummyCompleted:
        def __init__(self):
            self.stdout = '{00000000-0000-0000-0000-000000000000}'
            self.returncode = 0
    monkeypatch.setattr(utility, '_safe_subprocess_run', lambda *a, **k: DummyCompleted())

    with pytest.raises(ValueError):
        utility.resolve_provider('Bad;Name')  # ';' should trigger sanitizer failure


def test_verify_file_signature_rejects_newline():
    res = utility.verify_file_signature('C:/Windows/System32/calc.exe\nmalicious')
    assert res.get('error'), "Expected error for newline injection attempt"
    assert 'Invalid characters' in res['error'], f"Unexpected error message: {res['error']}"

