"""Flask 3 application factory for CyberScout AI v2 privileged API."""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

from flask import Flask, Response, g, jsonify, request
from google.cloud.firestore_v1.base_query import FieldFilter
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from apps.api.auth import (
    AuthenticatedAdmin,
    AuthServiceError,
    authenticate_admin_login,
    logout_admin_session,
    refresh_admin_session,
    require_admin,
    step_up_admin_session,
)
from apps.api.config import load_api_settings
from apps.api.logging_utils import configure_logging
from apps.api.quarantine import (
    QuarantineApiError,
    apply_quarantine_decision,
    get_quarantine_candidate_detail,
    get_quarantine_stats,
    list_quarantined_candidates,
)
from workers.shared.audit import append_audit_entry, verify_audit_chain
from workers.shared.firestore_client import check_firestore_ready, get_firestore_client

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

    @app.get("/")
    def root_index() -> tuple[Response, int]:
        """Minimal service identifier so root HTTP probes do not log 404s."""
        return jsonify({"service": "cyberscout-api"}), 200

    @app.get("/health/live")
    def health_live() -> tuple[Response, int]:
        """Instant dependency-free liveness probe (Render healthCheckPath; 0 Firestore calls)."""
        return jsonify({"status": "ok"}), 200

    @app.get("/health/ready")
    def health_ready() -> tuple[Response, int]:
        """Readiness probe verifying Firestore reachability (cached 60s in-process)."""
        if not check_firestore_ready(timeout_seconds=2.0):
            return jsonify({"status": "not_ready", "reason": "firestore_unreachable"}), 503
        mode = "emulator" if settings.emulator_mode else "cloud"
        return jsonify({"status": "ready", "mode": mode}), 200

    @app.post("/auth/admin/login")
    def auth_admin_login() -> tuple[Response, int]:
        body = request.get_json(silent=True) or {}
        id_token = str(body.get("idToken", ""))
        totp_code = body.get("totpCode")
        recovery_code = body.get("recoveryCode")
        try:
            res = authenticate_admin_login(
                id_token=id_token,
                totp_code=str(totp_code) if totp_code is not None else None,
                recovery_code=str(recovery_code) if recovery_code is not None else None,
                remote_addr=request.remote_addr,
            )
            return jsonify(res), 200
        except AuthServiceError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    @app.post("/auth/admin/refresh")
    @require_admin(roles=("admin", "editor"))
    def auth_admin_refresh() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        try:
            res = refresh_admin_session(admin)
            return jsonify(res), 200
        except AuthServiceError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    @app.post("/auth/admin/step-up")
    @require_admin(roles=("admin", "editor"))
    def auth_admin_step_up() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        body = request.get_json(silent=True) or {}
        totp_code = str(body.get("totpCode", ""))
        try:
            res = step_up_admin_session(admin, totp_code)
            return jsonify(res), 200
        except AuthServiceError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    @app.post("/auth/admin/logout")
    @require_admin(roles=("admin", "editor"))
    def auth_admin_logout() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        return logout_admin_session(admin), 200

    @app.get("/admin/api/me")
    @require_admin(roles=("admin", "editor"))
    def admin_me() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="admin.me",
            target=f"admins/{admin.uid}",
            outcome="success",
        )
        return (
            jsonify(
                {
                    "uid": admin.uid,
                    "email": admin.email,
                    "role": admin.role,
                    "mfaAt": admin.mfa_at,
                    "sessionExpiresAt": admin.session_expires_at,
                }
            ),
            200,
        )

    @app.get("/admin/api/quarantine/stats")
    @app.get("/admin/api/candidates/quarantine/stats")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_stats() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        return jsonify(get_quarantine_stats(db, admin=admin)), 200

    @app.get("/admin/api/candidates/quarantine")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_list() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        state = request.args.get("state", "QUARANTINED")
        raw_limit = request.args.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = 50
        try:
            res = list_quarantined_candidates(db, admin=admin, state=state, limit=limit)
            return jsonify(res), 200
        except QuarantineApiError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    @app.get("/admin/api/candidates/quarantine/<candidate_id>")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_view(candidate_id: str) -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        try:
            res = get_quarantine_candidate_detail(db, admin=admin, candidate_id=candidate_id)
            return jsonify(res), 200
        except QuarantineApiError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    def _handle_quarantine_decision(
        candidate_id: str, forced_decision: str | None = None
    ) -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        body = request.get_json(silent=True) or {}
        decision = forced_decision if forced_decision is not None else body.get("decision")
        reason = body.get("reason")
        try:
            res = apply_quarantine_decision(
                db,
                admin=admin,
                candidate_id=candidate_id,
                decision=decision,
                reason=reason,
            )
            return jsonify(res), 200
        except QuarantineApiError as exc:
            return jsonify({"error": exc.error_code}), exc.status_code

    @app.post("/admin/api/candidates/quarantine/<candidate_id>/decision")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_decision(candidate_id: str) -> tuple[Response, int]:
        return _handle_quarantine_decision(candidate_id)

    @app.post("/admin/api/candidates/quarantine/<candidate_id>/approve")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_approve(candidate_id: str) -> tuple[Response, int]:
        return _handle_quarantine_decision(candidate_id, forced_decision="approve")

    @app.post("/admin/api/candidates/quarantine/<candidate_id>/reject")
    @require_admin(roles=("admin", "editor"))
    def admin_quarantine_reject(candidate_id: str) -> tuple[Response, int]:
        return _handle_quarantine_decision(candidate_id, forced_decision="reject")

    @app.get("/admin/api/audit")
    @require_admin(roles=("admin",))
    def admin_audit_list() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        snaps = (
            db.collection("audit_logs").order_by("seq", direction="DESCENDING").limit(50).stream()
        )
        entries = [s.to_dict() for s in snaps]
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="audit.list",
            target="audit_logs",
            outcome="success",
        )
        return jsonify({"entries": entries}), 200

    @app.post("/admin/api/audit/verify")
    @require_admin(roles=("admin",))
    def admin_audit_verify() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        res = verify_audit_chain(db)
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="audit.verify",
            target="audit_head/current",
            outcome="success" if res.valid else "failure",
            metadata={"valid": res.valid, "count": res.count, "brokenSeq": res.broken_seq},
        )
        return (
            jsonify(
                {
                    "valid": res.valid,
                    "count": res.count,
                    "headSeq": res.head_seq,
                    "headHash": res.head_hash,
                    "error": res.error,
                    "brokenSeq": res.broken_seq,
                }
            ),
            200,
        )

    @app.get("/admin/api/admins")
    @require_admin(roles=("admin",))
    def admin_list_admins() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        items: list[dict[str, Any]] = []
        for snap in db.collection("admins").stream():
            data = snap.to_dict() or {}
            items.append(
                {
                    "uid": data.get("uid", snap.id),
                    "email": data.get("email", ""),
                    "role": data.get("role", ""),
                    "status": data.get("status", ""),
                    "createdAt": data.get("createdAt", ""),
                }
            )
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="admins.list",
            target="admins",
            outcome="success",
        )
        return jsonify({"admins": items}), 200

    @app.patch("/admin/api/admins/<target_uid>/role")
    @require_admin(roles=("admin",), require_recent_mfa=True)
    def admin_update_role(target_uid: str) -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        body = request.get_json(silent=True) or {}
        new_role = body.get("role")
        db = get_firestore_client()
        if new_role not in {"admin", "editor"}:
            append_audit_entry(
                db,
                actor=f"{admin.role}:{admin.uid}",
                action="admin.role_change",
                target=f"admins/{target_uid}",
                outcome="failure",
                metadata={"reason": "invalid_role"},
            )
            return jsonify({"error": "invalid_role"}), 400

        ref = db.collection("admins").document(target_uid)
        snap = ref.get()
        if not snap.exists:
            append_audit_entry(
                db,
                actor=f"{admin.role}:{admin.uid}",
                action="admin.role_change",
                target=f"admins/{target_uid}",
                outcome="failure",
                metadata={"reason": "not_found"},
            )
            return jsonify({"error": "not_found"}), 404

        ref.update({"role": new_role})
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="admin.role_change",
            target=f"admins/{target_uid}",
            outcome="success",
            metadata={"newRole": new_role},
        )
        return jsonify({"uid": target_uid, "role": new_role}), 200

    @app.post("/admin/api/sessions/revoke-all")
    @require_admin(roles=("admin",), require_recent_mfa=True)
    def admin_revoke_all_sessions() -> tuple[Response, int]:
        admin: AuthenticatedAdmin = g.admin
        db = get_firestore_client()
        revoked_count = 0
        query = db.collection("admin_sessions").where(filter=FieldFilter("revoked", "==", False))
        for snap in query.stream():
            snap.reference.update({"revoked": True})
            revoked_count += 1
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="admin.sessions_revoked_all",
            target="admin_sessions",
            outcome="success",
            metadata={"revokedCount": revoked_count},
        )
        return jsonify({"revokedCount": revoked_count}), 200

    @app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception) -> tuple[Response, int]:
        if isinstance(exc, HTTPException):
            code = exc.code or 500
            return jsonify({"error": f"http_{code}"}), code
        logger.error(
            "unhandled_exception",
            extra={
                "request_id": getattr(g, "request_id", None),
                "method": request.method,
                "path": request.path,
            },
        )
        return jsonify({"error": "internal_error"}), 500

    return app
