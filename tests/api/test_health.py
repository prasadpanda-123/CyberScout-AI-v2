"""Baseline Flask API health endpoint tests."""

from __future__ import annotations

import os
from typing import Any

import pytest

from apps.api import create_app
from workers.shared.firestore_client import reset_firestore_ready_cache


@pytest.fixture(autouse=True)
def _clear_readiness_cache() -> Any:
    reset_firestore_ready_cache()
    yield
    reset_firestore_ready_cache()


def test_root_and_health_live_make_zero_firestore_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def _fail_if_called() -> Any:
        nonlocal calls
        calls += 1
        raise AssertionError("Firestore must not be called by / or /health/live")

    monkeypatch.setattr("workers.shared.firestore_client.get_firestore_client", _fail_if_called)

    app = create_app({"TESTING": True})
    client = app.test_client()

    root_resp = client.get("/")
    assert root_resp.status_code == 200
    root_body = root_resp.get_json()
    assert root_body == {"service": "cyberscout-api"}
    assert list(root_body.keys()) == ["service"]

    live_resp = client.get("/health/live")
    assert live_resp.status_code == 200
    assert live_resp.get_json() == {"status": "ok"}
    assert calls == 0


def test_health_ready_caches_firestore_read_for_60s(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_now = [100.0]
    get_calls = 0
    should_fail = False
    checked_paths: list[tuple[str, str]] = []

    class _FakeDoc:
        def __init__(self, col: str, doc_id: str) -> None:
            self._col = col
            self._doc_id = doc_id

        def get(self, timeout: float = 2.0) -> None:
            del timeout
            nonlocal get_calls
            get_calls += 1
            checked_paths.append((self._col, self._doc_id))
            if should_fail:
                raise RuntimeError("firestore unavailable")

    class _FakeCol:
        def __init__(self, name: str) -> None:
            self._name = name

        def document(self, doc_id: str) -> _FakeDoc:
            return _FakeDoc(self._name, doc_id)

    class _FakeClient:
        def collection(self, name: str) -> _FakeCol:
            return _FakeCol(name)

    monkeypatch.setattr("workers.shared.firestore_client.time.monotonic", lambda: fake_now[0])
    monkeypatch.setattr(
        "workers.shared.firestore_client.get_firestore_client", lambda: _FakeClient()
    )

    app = create_app({"TESTING": True})
    client = app.test_client()

    for t in (100.0, 115.0, 145.0, 159.9):
        fake_now[0] = t
        resp = client.get("/health/ready")
        assert resp.status_code == 200

    assert get_calls == 1
    assert checked_paths == [("_health", "ping")]

    # After 60s TTL expires, next /health/ready refreshes once.
    fake_now[0] = 160.1
    resp2 = client.get("/health/ready")
    assert resp2.status_code == 200
    assert get_calls == 2

    # Failure state is also cached for 60s so repeated probes cannot flood Firestore.
    should_fail = True
    fake_now[0] = 221.0
    fail1 = client.get("/health/ready")
    assert fail1.status_code == 503
    assert get_calls == 3

    fake_now[0] = 240.0
    fail2 = client.get("/health/ready")
    assert fail2.status_code == 503
    assert get_calls == 3


def test_health_ready_success_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app({"TESTING": True})
    client = app.test_client()

    monkeypatch.setattr("apps.api.app.check_firestore_ready", lambda timeout_seconds=2.0: True)
    ok_resp = client.get("/health/ready")
    assert ok_resp.status_code == 200
    ok_body = ok_resp.get_json()
    assert ok_body is not None
    assert ok_body["status"] == "ready"

    monkeypatch.setattr("apps.api.app.check_firestore_ready", lambda timeout_seconds=2.0: False)
    fail_resp = client.get("/health/ready")
    assert fail_resp.status_code == 503
    assert fail_resp.get_json() == {"status": "not_ready", "reason": "firestore_unreachable"}


def test_health_ready_against_emulator() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST"):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail("FIRESTORE_EMULATOR_HOST must be set when REQUIRE_EMULATOR=1")
        pytest.skip("FIRESTORE_EMULATOR_HOST not set")

    app = create_app({"TESTING": True})
    client = app.test_client()
    resp = client.get("/health/ready")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ready", "mode": "emulator"}


def test_wsgi_entrypoint_serves_health_endpoints_over_http() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST"):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail("FIRESTORE_EMULATOR_HOST must be set when REQUIRE_EMULATOR=1")
        pytest.skip("FIRESTORE_EMULATOR_HOST not set")

    import threading
    import urllib.request

    from werkzeug.serving import make_server

    from apps.api.wsgi import app as wsgi_app

    srv = make_server("127.0.0.1", 0, wsgi_app)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        with urllib.request.urlopen(f"{base}/health/live", timeout=5) as r1:  # noqa: S310
            assert r1.status == 200
            assert r1.read().decode("utf-8").strip() == '{"status":"ok"}'
        with urllib.request.urlopen(f"{base}/health/ready", timeout=5) as r2:  # noqa: S310
            assert r2.status == 200
            assert r2.read().decode("utf-8").strip() == '{"mode":"emulator","status":"ready"}'
    finally:
        srv.shutdown()
