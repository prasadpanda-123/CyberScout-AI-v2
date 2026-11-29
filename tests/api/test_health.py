"""Baseline Flask API health endpoint tests."""

from __future__ import annotations

import os

import pytest

from apps.api import create_app


def test_health_live() -> None:
    app = create_app({"TESTING": True})
    client = app.test_client()
    resp = client.get("/health/live")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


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
