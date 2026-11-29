"""Flask 3 application factory for CyberScout AI v2 privileged API."""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

from flask import Flask, Response, g, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

from apps.api.config import load_api_settings
from apps.api.logging_utils import configure_logging
from workers.shared.firestore_client import check_firestore_ready

_CORS_ALLOW_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
_CORS_ALLOW_HEADERS = "Authorization, Content-Type, Idempotency-Key"


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the stateless privileged Flask API instance."""
    settings = load_api_settings(os.environ, test_config=test_config)
    logger = configure_logging(secrets=settings.secret_values)

    app = Flask(__name__)
    if test_config:
        app.config.update(test_config)
    app.config["API_SETTINGS"] = settings

    # Render routes through one trusted reverse proxy layer.
    app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
        app.wsgi_app,
        x_for=1,
        x_proto=1,
        x_host=1,
        x_port=1,
        x_prefix=1,
    )

    @app.before_request
    def _before_request() -> Response | tuple[Response, int] | None:
        g.start_ns = time.monotonic_ns()
        g.request_id = request.headers.get("X-Request-Id") or uuid.uuid4().hex

        if request.method == "OPTIONS":
            origin = request.headers.get("Origin", "").rstrip("/")
            if origin and origin in settings.allowed_origins:
                return Response(status=204)
            return jsonify({"error": "origin_not_allowed"}), 403
        return None

    @app.after_request
    def _after_request(response: Response) -> Response:
        origin = request.headers.get("Origin", "").rstrip("/")
        if origin and origin in settings.allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Methods"] = _CORS_ALLOW_METHODS
            response.headers["Access-Control-Allow-Headers"] = _CORS_ALLOW_HEADERS
            response.headers["Access-Control-Max-Age"] = "600"

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"

        start_ns = getattr(g, "start_ns", None)
        duration_ms = round((time.monotonic_ns() - start_ns) / 1_000_000, 2) if start_ns else 0.0
        logger.info(
            "http_request",
            extra={
                "request_id": getattr(g, "request_id", None),
                "method": request.method,
                "path": request.path,
                "status": response.status_code,
                "duration_ms": duration_ms,
                "remote_addr": request.remote_addr,
            },
        )
        return response

    @app.get("/health/live")
    def health_live() -> tuple[Response, int]:
        """Instant dependency-free liveness probe (UptimeRobot target)."""
        return jsonify({"status": "ok"}), 200

    @app.get("/health/ready")
    def health_ready() -> tuple[Response, int]:
        """Readiness probe verifying Firestore reachability with bounded timeout."""
        if not check_firestore_ready(timeout_seconds=2.0):
            return jsonify({"status": "not_ready", "reason": "firestore_unreachable"}), 503
        mode = "emulator" if settings.emulator_mode else "cloud"
        return jsonify({"status": "ready", "mode": mode}), 200

    return app
