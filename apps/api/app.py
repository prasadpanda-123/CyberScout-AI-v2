"""Flask 3 application factory for CyberScout AI v2 privileged API."""

from __future__ import annotations

import os
from typing import Any

from flask import Flask, Response, jsonify

from workers.shared.firestore_client import check_firestore_ready


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the privileged Flask API instance."""
    app = Flask(__name__)
    if test_config:
        app.config.update(test_config)

    @app.get("/health/live")
    def health_live() -> tuple[Response, int]:
        return jsonify({"status": "ok"}), 200

    @app.get("/health/ready")
    def health_ready() -> tuple[Response, int]:
        emulator_host = os.environ.get("FIRESTORE_EMULATOR_HOST")
        check_db = bool(emulator_host or app.config.get("CHECK_FIRESTORE_READY"))
        if check_db and not check_firestore_ready():
            return jsonify({"status": "not_ready", "reason": "firestore_unreachable"}), 503
        mode = "emulator" if emulator_host else "baseline"
        return jsonify({"status": "ready", "mode": mode}), 200

    return app
