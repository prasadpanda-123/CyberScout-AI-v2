"""Baseline Flask API health endpoint tests."""

from __future__ import annotations

import os

from apps.api import create_app


def test_health_live() -> None:
    app = create_app({"TESTING": True})
    client = app.test_client()
    resp = client.get("/health/live")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_health_ready_baseline_or_emulator() -> None:
    app = create_app({"TESTING": True})
    client = app.test_client()
    resp = client.get("/health/ready")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body is not None
    assert body["status"] == "ready"
    expected_mode = "emulator" if os.environ.get("FIRESTORE_EMULATOR_HOST") else "baseline"
    assert body["mode"] == expected_mode
