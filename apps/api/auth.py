"""Admin TOTP, recovery codes, lockout, bearer sessions, RBAC, and consent eligibility."""

from __future__ import annotations

import functools
import hashlib
import hmac
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, cast

import jwt
import pyotp
from cryptography.fernet import Fernet
from firebase_admin import auth as fb_auth
from flask import Response, current_app, g, jsonify, request
from google.cloud import firestore

from apps.api.config import ApiSettings, validate_fernet_key, validate_secret_value
from packages.schemas.generated.python import AdminSession, LoginAttempt
from workers.shared.audit import append_audit_entry
from workers.shared.firestore_client import get_firebase_app, get_firestore_client

ACCESS_TOKEN_TTL_SECONDS = 900  # 15 minutes
SESSION_MAX_LIFETIME_SECONDS = 28800  # 8 hours
STEP_UP_MAX_AGE_SECONDS = 300  # 5 minutes
ADMIN_AUTH_TIME_MAX_AGE_SECONDS = 300  # 5 minutes
LOCKOUT_WINDOW_SECONDS = 600  # 10 minutes
LOCKOUT_MAX_ATTEMPTS = 5
LOCKOUT_DURATION_SECONDS = 900  # 15 minutes
RECOVERY_CODE_COUNT = 10


class AuthServiceError(Exception):
    """Raised on authentication/authorization failure with safe HTTP status and code."""

    def __init__(self, status_code: int, error_code: str, message: str = "") -> None:
        super().__init__(message or error_code)
        self.status_code = status_code
        self.error_code = error_code


@dataclass(frozen=True)
class AuthenticatedAdmin:
    """Verified admin context attached to Flask `g.admin` on every protected request."""

    uid: str
    email: str
    role: Literal["admin", "editor"]
    jti: str
    mfa_at: int
    session_expires_at: int


def _now_ts() -> int:
    return int(time.time())


def _hash_lockout_key(identifier: str) -> str:
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()


def hash_recovery_code(code: str) -> str:
    """Hash a single-use recovery code with per-code random salt via scrypt."""
    normalized = code.strip().upper().replace("-", "")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(normalized.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_recovery_code(code: str, stored_hash: str) -> bool:
    """Constant-time verification of a recovery code against its stored scrypt hash."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False
    normalized = code.strip().upper().replace("-", "")
    actual = hashlib.scrypt(normalized.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return hmac.compare_digest(actual, expected)


def encrypt_totp_secret(secret: str, fernet_key: str) -> str:
    """Encrypt a base32 TOTP secret using Fernet."""
    valid_key = validate_fernet_key("TOTP_ENCRYPTION_KEY", fernet_key)
    return Fernet(valid_key.encode("ascii")).encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(encrypted: str, fernet_key: str) -> str:
    """Decrypt a stored Fernet-encrypted base32 TOTP secret."""
    valid_key = validate_fernet_key("TOTP_ENCRYPTION_KEY", fernet_key)
    return Fernet(valid_key.encode("ascii")).decrypt(encrypted.encode("ascii")).decode("utf-8")


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> tuple[list[str], list[str]]:
    """Generate human-readable single-use recovery codes and their scrypt hashes."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain: list[str] = []
    hashes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(12))
        formatted = f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"
        plain.append(formatted)
        hashes.append(hash_recovery_code(formatted))
    return plain, hashes


def check_and_enforce_lockout(db: firestore.Client, raw_key: str) -> None:
    """Fail closed if DB errors or lockout window is active."""
    key_hash = _hash_lockout_key(raw_key)
    now = _now_ts()
    try:
        snap = db.collection("login_attempts").document(key_hash).get()
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc

    if not snap.exists:
        return
    data = snap.to_dict() or {}
    locked_until = data.get("lockedUntil")
    if isinstance(locked_until, int) and locked_until > now:
        raise AuthServiceError(429, "too_many_attempts")


def record_failed_attempt(db: firestore.Client, raw_key: str) -> bool:
    """Increment failure counter inside a transaction; return True if newly locked."""
    key_hash = _hash_lockout_key(raw_key)
    ref = db.collection("login_attempts").document(key_hash)
    now = _now_ts()

    @firestore.transactional
    def _tx(transaction: firestore.Transaction) -> bool:
        snap = ref.get(transaction=transaction)
        if snap.exists:
            data = snap.to_dict() or {}
            first_at = int(data.get("firstAt", now))
            count = int(data.get("count", 0))
            if now - first_at > LOCKOUT_WINDOW_SECONDS:
                first_at = now
                count = 1
            else:
                count += 1
        else:
            first_at = now
            count = 1

        locked_until: int | None = None
        if count >= LOCKOUT_MAX_ATTEMPTS:
            locked_until = now + LOCKOUT_DURATION_SECONDS

        model = LoginAttempt.model_validate(
            {
                "key": key_hash,
                "count": count,
                "firstAt": first_at,
                "lockedUntil": locked_until,
                "schemaVersion": 1,
            }
        )
        transaction.set(ref, model.model_dump(mode="json"))
        return locked_until is not None

    try:
        tx = db.transaction(max_attempts=3)
        return bool(_tx(tx))
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc


def clear_login_attempts(db: firestore.Client, raw_key: str) -> None:
    """Clear login attempt counter after successful MFA login."""
    key_hash = _hash_lockout_key(raw_key)
    try:
        db.collection("login_attempts").document(key_hash).delete()
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc


def verify_and_consume_totp(
    db: firestore.Client,
    uid: str,
    code: str,
    fernet_key: str,
) -> bool:
    """Verify TOTP (+/-1 30s step) with transactional replay protection."""
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False

    admin_ref = db.collection("admins").document(uid)
    now = _now_ts()
    current_step = now // 30

    @firestore.transactional
    def _tx(transaction: firestore.Transaction) -> bool:
        snap = admin_ref.get(transaction=transaction)
        if not snap.exists:
            return False
        data = snap.to_dict() or {}
        if data.get("status") != "active":
            return False
        totp_obj = data.get("totp") or {}
        encrypted = str(totp_obj.get("encryptedSecret", ""))
        if not encrypted:
            return False
        secret = decrypt_totp_secret(encrypted, fernet_key)
        totp = pyotp.TOTP(secret, interval=30)

        matched_step: int | None = None
        for delta in (-1, 0, 1):
            step = current_step + delta
            expected = totp.at(step * 30)
            if hmac.compare_digest(expected, cleaned):
                matched_step = step
                break

        if matched_step is None:
            return False

        last_used_step = totp_obj.get("lastUsedStep")
        if isinstance(last_used_step, int) and matched_step <= last_used_step:
            return False

        transaction.update(admin_ref, {"totp.lastUsedStep": matched_step})
        return True

    tx = db.transaction(max_attempts=3)
    return bool(_tx(tx))


def verify_and_consume_recovery_code(db: firestore.Client, uid: str, recovery_code: str) -> bool:
    """Verify a single-use recovery code and atomically remove its hash."""
    cleaned = recovery_code.strip()
    if not cleaned:
        return False

    admin_ref = db.collection("admins").document(uid)

    @firestore.transactional
    def _tx(transaction: firestore.Transaction) -> bool:
        snap = admin_ref.get(transaction=transaction)
        if not snap.exists:
            return False
        data = snap.to_dict() or {}
        if data.get("status") != "active":
            return False
        hashes: list[str] = list(data.get("recoveryHashes", []))
        for idx, stored in enumerate(hashes):
            if verify_recovery_code(cleaned, stored):
                remaining = hashes[:idx] + hashes[idx + 1 :]
                transaction.update(admin_ref, {"recoveryHashes": remaining})
                return True
        return False

    tx = db.transaction(max_attempts=3)
    return bool(_tx(tx))


def _issue_session_token(
    db: firestore.Client,
    *,
    uid: str,
    role: Literal["admin", "editor"],
    signing_key: str,
    mfa_at: int,
    max_session_until: int,
) -> tuple[str, int, str]:
    now = _now_ts()
    exp = min(now + ACCESS_TOKEN_TTL_SECONDS, max_session_until)
    if exp <= now:
        raise AuthServiceError(401, "session_expired")

    jti = uuid.uuid4().hex
    session_model = AdminSession.model_validate(
        {
            "jti": jti,
            "uid": uid,
            "role": role,
            "issuedAt": now,
            "mfaAt": mfa_at,
            "expiresAt": exp,
            "maxSessionUntil": max_session_until,
            "revoked": False,
            "schemaVersion": 1,
        }
    )
    db.collection("admin_sessions").document(jti).set(session_model.model_dump(mode="json"))

    payload = {
        "sub": uid,
        "uid": uid,
        "jti": jti,
        "role": role,
        "iat": now,
        "exp": exp,
        "mfaAt": mfa_at,
    }
    token = jwt.encode(payload, signing_key, algorithm="HS256")
    return token, exp - now, jti


def _get_signing_and_fernet_keys() -> tuple[str, str]:
    settings: ApiSettings = current_app.config["API_SETTINGS"]
    try:
        signing = validate_secret_value("ADMIN_TOKEN_SIGNING_KEY", settings.admin_token_signing_key)
        fernet = validate_fernet_key("TOTP_ENCRYPTION_KEY", settings.totp_encryption_key)
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc
    return signing, fernet


def verify_firebase_id_token(id_token: str) -> dict[str, Any]:
    """Verify Firebase Auth ID token (including revocation/disabled check)."""
    if not id_token or not isinstance(id_token, str):
        raise AuthServiceError(401, "invalid_credentials")
    try:
        app = get_firebase_app()
        claims: dict[str, Any] = fb_auth.verify_id_token(
            id_token,
            app=app,
            check_revoked=True,
        )
    except Exception as exc:
        raise AuthServiceError(401, "invalid_credentials") from exc
    return claims


def _run_lockout_check(db: firestore.Client, raw_key: str) -> None:
    try:
        check_and_enforce_lockout(db, raw_key)
    except AuthServiceError:
        raise
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc


def authenticate_admin_login(
    *,
    id_token: str,
    totp_code: str | None,
    recovery_code: str | None,
    remote_addr: str | None,
) -> dict[str, Any]:
    """Authenticate an admin/editor with Firebase ID token + TOTP/recovery code."""
    signing_key, fernet_key = _get_signing_and_fernet_keys()
    try:
        db = get_firestore_client()
    except Exception as exc:
        raise AuthServiceError(503, "auth_unavailable") from exc
    ip_key = f"ip:{remote_addr or 'unknown'}"

    _run_lockout_check(db, ip_key)
    claims = verify_firebase_id_token(id_token)
    uid = str(claims.get("uid", "")).strip()
    if not uid:
        raise AuthServiceError(401, "invalid_credentials")

    uid_key = f"uid:{uid}"
    _run_lockout_check(db, uid_key)

    if claims.get("email_verified") is not True:
        record_failed_attempt(db, ip_key)
        record_failed_attempt(db, uid_key)
        append_audit_entry(
            db,
            actor=f"user:{uid}",
            action="admin.login",
            target=f"admins/{uid}",
            outcome="denied",
            metadata={"reason": "unverified_email"},
        )
        raise AuthServiceError(401, "invalid_credentials")

    auth_time = claims.get("auth_time")
    now_ts = _now_ts()
    if (
        not isinstance(auth_time, int)
        or (now_ts - auth_time) > ADMIN_AUTH_TIME_MAX_AGE_SECONDS
        or auth_time > now_ts + 60
    ):
        record_failed_attempt(db, ip_key)
        record_failed_attempt(db, uid_key)
        append_audit_entry(
            db,
            actor=f"user:{uid}",
            action="admin.login",
            target=f"admins/{uid}",
            outcome="denied",
            metadata={"reason": "stale_auth_time"},
        )
        raise AuthServiceError(401, "invalid_credentials")

    admin_snap = db.collection("admins").document(uid).get()
    if not admin_snap.exists:
        record_failed_attempt(db, ip_key)
        record_failed_attempt(db, uid_key)
        append_audit_entry(
            db,
            actor=f"user:{uid}",
            action="admin.login",
            target=f"admins/{uid}",
            outcome="denied",
            metadata={"reason": "not_admin"},
        )
        raise AuthServiceError(401, "invalid_credentials")

    admin_data = admin_snap.to_dict() or {}
    if admin_data.get("status") != "active":
        record_failed_attempt(db, uid_key)
        append_audit_entry(
            db,
            actor=f"user:{uid}",
            action="admin.login",
            target=f"admins/{uid}",
            outcome="denied",
            metadata={"reason": "inactive_admin"},
        )
        raise AuthServiceError(401, "invalid_credentials")

    mfa_ok = False
    used_recovery = False
    if totp_code:
        mfa_ok = verify_and_consume_totp(db, uid, totp_code, fernet_key)
    elif recovery_code:
        mfa_ok = verify_and_consume_recovery_code(db, uid, recovery_code)
        used_recovery = mfa_ok

    if not mfa_ok:
        locked_uid = record_failed_attempt(db, uid_key)
        record_failed_attempt(db, ip_key)
        append_audit_entry(
            db,
            actor=f"admin:{uid}",
            action="admin.login",
            target=f"admins/{uid}",
            outcome="failure",
            metadata={"locked": locked_uid},
        )
        raise AuthServiceError(401, "invalid_credentials")

    clear_login_attempts(db, uid_key)
    clear_login_attempts(db, ip_key)

    role = cast(Literal["admin", "editor"], admin_data["role"])
    now = _now_ts()
    max_until = now + SESSION_MAX_LIFETIME_SECONDS
    token, expires_in, jti = _issue_session_token(
        db,
        uid=uid,
        role=role,
        signing_key=signing_key,
        mfa_at=now,
        max_session_until=max_until,
    )
    append_audit_entry(
        db,
        actor=f"{role}:{uid}",
        action="admin.login",
        target=f"admin_sessions/{jti}",
        outcome="success",
        metadata={"method": "recovery" if used_recovery else "totp"},
    )
    return {
        "accessToken": token,
        "expiresIn": expires_in,
        "mfaAt": now,
        "sessionExpiresAt": max_until,
        "role": role,
        "uid": uid,
    }


def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise AuthServiceError(401, "unauthorized")
    token = auth_header[7:].strip()
    if not token:
        raise AuthServiceError(401, "unauthorized")
    return token


def verify_active_admin_request() -> AuthenticatedAdmin:
    """Verify bearer signature, server-side session record, and live admins/{uid} doc."""
    signing_key, _ = _get_signing_and_fernet_keys()
    token = _extract_bearer_token()

    try:
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["HS256"],
            options={"require": ["sub", "jti", "exp", "iat", "mfaAt"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthServiceError(401, "unauthorized") from exc

    uid = str(claims.get("sub", "")).strip()
    jti = str(claims.get("jti", "")).strip()
    if not uid or not jti:
        raise AuthServiceError(401, "unauthorized")

    db = get_firestore_client()
    sess_snap = db.collection("admin_sessions").document(jti).get()
    if not sess_snap.exists:
        raise AuthServiceError(401, "unauthorized")
    sess = sess_snap.to_dict() or {}
    now = _now_ts()

    if sess.get("revoked") is True or sess.get("uid") != uid:
        raise AuthServiceError(401, "unauthorized")
    if now > int(sess.get("maxSessionUntil", 0)):
        raise AuthServiceError(401, "session_expired")

    admin_snap = db.collection("admins").document(uid).get()
    if not admin_snap.exists:
        raise AuthServiceError(401, "unauthorized")
    admin_data = admin_snap.to_dict() or {}
    if admin_data.get("status") != "active":
        raise AuthServiceError(401, "unauthorized")

    role = admin_data.get("role")
    if role not in {"admin", "editor"}:
        raise AuthServiceError(401, "unauthorized")

    return AuthenticatedAdmin(
        uid=uid,
        email=str(admin_data.get("email", "")),
        role=cast(Literal["admin", "editor"], role),
        jti=jti,
        mfa_at=int(sess.get("mfaAt", 0)),
        session_expires_at=int(sess.get("maxSessionUntil", 0)),
    )


def require_admin(
    *,
    roles: tuple[Literal["admin", "editor"], ...] = ("admin",),
    require_recent_mfa: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing verified admin session, role check, and optional 5-min TOTP step-up."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                admin = verify_active_admin_request()
            except AuthServiceError as exc:
                return jsonify({"error": exc.error_code}), exc.status_code

            if admin.role not in roles:
                db = get_firestore_client()
                append_audit_entry(
                    db,
                    actor=f"{admin.role}:{admin.uid}",
                    action="admin.access",
                    target=request.path,
                    outcome="denied",
                    metadata={"requiredRoles": list(roles)},
                )
                return jsonify({"error": "forbidden"}), 403

            if require_recent_mfa and (_now_ts() - admin.mfa_at > STEP_UP_MAX_AGE_SECONDS):
                db = get_firestore_client()
                append_audit_entry(
                    db,
                    actor=f"{admin.role}:{admin.uid}",
                    action="admin.step_up_check",
                    target=request.path,
                    outcome="denied",
                )
                return jsonify({"error": "step_up_required"}), 403

            g.admin = admin
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def refresh_admin_session(admin: AuthenticatedAdmin) -> dict[str, Any]:
    """Rotate jti and issue a fresh 15-min token within the 8h session limit."""
    signing_key, _ = _get_signing_and_fernet_keys()
    db = get_firestore_client()
    now = _now_ts()
    if now >= admin.session_expires_at:
        raise AuthServiceError(401, "session_expired")

    db.collection("admin_sessions").document(admin.jti).update({"revoked": True})
    token, expires_in, new_jti = _issue_session_token(
        db,
        uid=admin.uid,
        role=admin.role,
        signing_key=signing_key,
        mfa_at=admin.mfa_at,
        max_session_until=admin.session_expires_at,
    )
    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="admin.refresh",
        target=f"admin_sessions/{new_jti}",
        outcome="success",
        metadata={"previousJti": admin.jti},
    )
    return {
        "accessToken": token,
        "expiresIn": expires_in,
        "mfaAt": admin.mfa_at,
        "sessionExpiresAt": admin.session_expires_at,
        "role": admin.role,
        "uid": admin.uid,
    }


def step_up_admin_session(admin: AuthenticatedAdmin, totp_code: str) -> dict[str, Any]:
    """Verify a fresh TOTP code, refresh mfaAt, and rotate the session token."""
    signing_key, fernet_key = _get_signing_and_fernet_keys()
    db = get_firestore_client()
    if not verify_and_consume_totp(db, admin.uid, totp_code, fernet_key):
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="admin.step_up",
            target=f"admins/{admin.uid}",
            outcome="failure",
        )
        raise AuthServiceError(401, "invalid_credentials")

    now = _now_ts()
    db.collection("admin_sessions").document(admin.jti).update({"revoked": True})
    token, expires_in, new_jti = _issue_session_token(
        db,
        uid=admin.uid,
        role=admin.role,
        signing_key=signing_key,
        mfa_at=now,
        max_session_until=admin.session_expires_at,
    )
    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="admin.step_up",
        target=f"admin_sessions/{new_jti}",
        outcome="success",
    )
    return {
        "accessToken": token,
        "expiresIn": expires_in,
        "mfaAt": now,
        "sessionExpiresAt": admin.session_expires_at,
        "role": admin.role,
        "uid": admin.uid,
    }


def logout_admin_session(admin: AuthenticatedAdmin) -> Response:
    """Revoke the current server-side session record."""
    db = get_firestore_client()
    db.collection("admin_sessions").document(admin.jti).update({"revoked": True})
    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="admin.logout",
        target=f"admin_sessions/{admin.jti}",
        outcome="success",
    )
    return jsonify({"status": "logged_out"})


def is_user_eligible_for_consent_email(
    *,
    email_verified: bool,
    status: str,
    consent: dict[str, Any] | None,
    message_class: Literal["P2", "P3"],
) -> bool:
    """Block unverified or inactive accounts from consent-gated announcement/digest mail."""
    if not email_verified or status != "active" or not consent:
        return False
    if message_class == "P2":
        return bool(consent.get("announcements") is True)
    if message_class == "P3":
        return bool(consent.get("digest") is True)
    return False
