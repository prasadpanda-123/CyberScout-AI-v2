"""Test-first security suite for P1 Identity, TOTP, Lockout, Sessions, RBAC, and Audit."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Any

import jwt
import pyotp
import pytest
from cryptography.fernet import Fernet
from firebase_admin import auth as fb_auth

from apps.api import create_app
from apps.api.auth import is_user_eligible_for_consent_email
from scripts.bootstrap_admin import bootstrap_admin
from workers.shared.audit import verify_audit_chain
from workers.shared.firestore_client import get_firebase_app, get_firestore_client

_TEST_SIGNING_KEY = "test_AdminTokenSigningKey_32plus_chars_secure_2026"
_TEST_FERNET_KEY = Fernet.generate_key().decode("ascii")
_TEST_UNSUB_KEY = "test_UnsubHmacKey_32plus_chars_secure_2026_v2"


def _require_emulators_or_skip() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST") or not os.environ.get(
        "FIREBASE_AUTH_EMULATOR_HOST"
    ):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail(
                "FIRESTORE_EMULATOR_HOST and FIREBASE_AUTH_EMULATOR_HOST must be set "
                "when REQUIRE_EMULATOR=1"
            )
        pytest.skip("Auth + Firestore emulators not running")


def _clear_emulators() -> None:
    db = get_firestore_client()
    for col in ("admins", "admin_sessions", "login_attempts", "audit_logs", "audit_head", "users"):
        for snap in db.collection(col).stream():
            snap.reference.delete()

    auth_host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
    project_id = os.environ.get("FIREBASE_PROJECT_ID", "demo-cyberscout")
    req = urllib.request.Request(  # noqa: S310
        f"http://{auth_host}/emulator/v1/projects/{project_id}/accounts",
        method="DELETE",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        assert resp.status == 200


def _sign_in_emulator_user(email: str, password: str) -> str:
    auth_host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
    url = (
        f"http://{auth_host}/identitytoolkit.googleapis.com/v1/"
        "accounts:signInWithPassword?key=demo-api-key"
    )
    payload = json.dumps(
        {"email": email, "password": password, "returnSecureToken": True}
    ).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        body: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        return str(body["idToken"])


def _configure_api_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN_TOKEN_SIGNING_KEY", _TEST_SIGNING_KEY)
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", _TEST_FERNET_KEY)
    monkeypatch.setenv("UNSUB_HMAC_KEY", _TEST_UNSUB_KEY)
    monkeypatch.setenv("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app")
    monkeypatch.setenv("FIREBASE_PROJECT_ID", "demo-cyberscout")


def _extract_totp_secret(provisioning_uri: str) -> str:
    # pyotp provisioning URI carries ?secret=BASE32&issuer=...
    from urllib.parse import parse_qs, urlparse

    qs = parse_qs(urlparse(provisioning_uri).query)
    return qs["secret"][0]


def test_bootstrap_admin_encrypts_totp_and_hashes_recovery_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    result = bootstrap_admin(
        email="root-admin@example.com",
        password="VeryStrongPassword!2026",
        role="admin",
    )
    assert len(result.recovery_codes) == 10
    secret = _extract_totp_secret(result.provisioning_uri)

    db = get_firestore_client()
    admin_doc = db.collection("admins").document(result.uid).get().to_dict()
    assert admin_doc is not None
    assert admin_doc["role"] == "admin"
    assert admin_doc["status"] == "active"
    assert secret not in json.dumps(admin_doc)
    assert result.recovery_codes[0] not in json.dumps(admin_doc)
    assert len(admin_doc["recoveryHashes"]) == 10

    chain = verify_audit_chain(db)
    assert chain.valid is True
    assert chain.count >= 1


def test_admin_login_totp_window_replay_and_recovery_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    boot = bootstrap_admin(
        email="admin1@example.com",
        password="StrongPassword!2026",
        role="admin",
    )
    secret = _extract_totp_secret(boot.provisioning_uri)
    totp = pyotp.TOTP(secret)
    id_token = _sign_in_emulator_user("admin1@example.com", "StrongPassword!2026")

    app = create_app({"TESTING": True})
    client = app.test_client()

    # Step -1 (30s behind) within +/-1 window succeeds
    prev_step_code = totp.at(int(time.time()) - 30)
    ok1 = client.post("/auth/admin/login", json={"idToken": id_token, "totpCode": prev_step_code})
    assert ok1.status_code == 200
    assert ok1.get_json()["role"] == "admin"

    # Replaying the same TOTP code in the same/older step MUST be rejected
    replay = client.post(
        "/auth/admin/login",
        json={"idToken": id_token, "totpCode": prev_step_code},
    )
    assert replay.status_code == 401
    assert replay.get_json() == {"error": "invalid_credentials"}

    # Step +1 (30s ahead) within +/-1 window advances lastUsedStep and succeeds
    next_step_code = totp.at(int(time.time()) + 30)
    ok2 = client.post("/auth/admin/login", json={"idToken": id_token, "totpCode": next_step_code})
    assert ok2.status_code == 200

    # Recovery code succeeds once, then replay fails
    code = boot.recovery_codes[0]
    rec1 = client.post("/auth/admin/login", json={"idToken": id_token, "recoveryCode": code})
    assert rec1.status_code == 200
    rec2 = client.post("/auth/admin/login", json={"idToken": id_token, "recoveryCode": code})
    assert rec2.status_code == 401


def test_admin_lockout_and_fail_closed_on_db_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    boot = bootstrap_admin(
        email="lockout@example.com",
        password="StrongPassword!2026",
        role="admin",
    )
    secret = _extract_totp_secret(boot.provisioning_uri)
    id_token = _sign_in_emulator_user("lockout@example.com", "StrongPassword!2026")

    app = create_app({"TESTING": True})
    client = app.test_client()

    # 5 failed TOTP attempts lock the account
    for _ in range(5):
        bad = client.post("/auth/admin/login", json={"idToken": id_token, "totpCode": "000000"})
        assert bad.status_code == 401

    # 6th attempt even with VALID TOTP is blocked by lockout (429)
    valid_code = pyotp.TOTP(secret).now()
    locked = client.post("/auth/admin/login", json={"idToken": id_token, "totpCode": valid_code})
    assert locked.status_code == 429

    # Fail-closed when login_attempts DB check raises an error
    def _broken_lockout(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("firestore unavailable")

    monkeypatch.setattr("apps.api.auth.check_and_enforce_lockout", _broken_lockout)
    fail_closed = client.post(
        "/auth/admin/login", json={"idToken": id_token, "totpCode": valid_code}
    )
    assert fail_closed.status_code == 503


def test_admin_token_refresh_logout_replay_expired_tampered_and_8h_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    boot = bootstrap_admin(
        email="tokens@example.com",
        password="StrongPassword!2026",
        role="admin",
    )
    secret = _extract_totp_secret(boot.provisioning_uri)
    id_token = _sign_in_emulator_user("tokens@example.com", "StrongPassword!2026")

    app = create_app({"TESTING": True})
    client = app.test_client()

    login_resp = client.post(
        "/auth/admin/login",
        json={"idToken": id_token, "totpCode": pyotp.TOTP(secret).now()},
    )
    assert login_resp.status_code == 200
    token1 = login_resp.get_json()["accessToken"]

    # Valid token accesses admin endpoint
    me1 = client.get("/admin/api/me", headers={"Authorization": f"Bearer {token1}"})
    assert me1.status_code == 200

    # Tampered token rejected
    parts = token1.split(".")
    tampered = f"{parts[0]}.{parts[1]}.deadbeef"
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {tampered}"}).status_code
        == 401
    )

    # alg=none token rejected
    none_tok = jwt.encode({"sub": boot.uid, "jti": "fake", "role": "admin"}, "", algorithm="none")
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {none_tok}"}).status_code
        == 401
    )

    # Expired token rejected
    claims = jwt.decode(token1, _TEST_SIGNING_KEY, algorithms=["HS256"])
    claims["exp"] = int(time.time()) - 10
    expired = jwt.encode(claims, _TEST_SIGNING_KEY, algorithm="HS256")
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {expired}"}).status_code
        == 401
    )

    # Refresh rotates jti and invalidates old token1
    ref_resp = client.post("/auth/admin/refresh", headers={"Authorization": f"Bearer {token1}"})
    assert ref_resp.status_code == 200
    token2 = ref_resp.get_json()["accessToken"]
    assert token2 != token1
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {token1}"}).status_code
        == 401
    )
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {token2}"}).status_code
        == 200
    )

    # Refresh beyond 8h session cap is rejected
    claims2 = jwt.decode(token2, _TEST_SIGNING_KEY, algorithms=["HS256"])
    db = get_firestore_client()
    db.collection("admin_sessions").document(claims2["jti"]).update(
        {"maxSessionUntil": int(time.time()) - 1}
    )
    cap_resp = client.post("/auth/admin/refresh", headers={"Authorization": f"Bearer {token2}"})
    assert cap_resp.status_code == 401
    db.collection("admin_sessions").document(claims2["jti"]).update(
        {"maxSessionUntil": int(time.time()) + 3600}
    )

    # Logout revokes session; replaying token2 is rejected
    out = client.post("/auth/admin/logout", headers={"Authorization": f"Bearer {token2}"})
    assert out.status_code == 200
    assert (
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {token2}"}).status_code
        == 401
    )


def test_missing_claim_advisory_claim_bypass_and_editor_vs_admin_matrix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    fb_app = get_firebase_app()
    # 1. User with Auth custom claim role='admin' but NO admins/{uid} doc -> rejected
    fake_admin = fb_auth.create_user(
        email="fake-claim@example.com",
        password="StrongPassword!2026",
        email_verified=True,
        app=fb_app,
    )
    fb_auth.set_custom_user_claims(fake_admin.uid, {"role": "admin"}, app=fb_app)
    fake_id_token = _sign_in_emulator_user("fake-claim@example.com", "StrongPassword!2026")

    app = create_app({"TESTING": True})
    client = app.test_client()
    fake_login = client.post(
        "/auth/admin/login", json={"idToken": fake_id_token, "totpCode": "123456"}
    )
    assert fake_login.status_code == 401
    assert fake_login.get_json() == {"error": "invalid_credentials"}

    # 2. Editor with advisory Auth claim 'admin' is STILL enforced as 'editor'
    editor_boot = bootstrap_admin(
        email="editor1@example.com",
        password="StrongPassword!2026",
        role="editor",
    )
    fb_auth.set_custom_user_claims(editor_boot.uid, {"role": "admin"}, app=fb_app)
    ed_secret = _extract_totp_secret(editor_boot.provisioning_uri)
    ed_id_token = _sign_in_emulator_user("editor1@example.com", "StrongPassword!2026")
    ed_login = client.post(
        "/auth/admin/login",
        json={"idToken": ed_id_token, "totpCode": pyotp.TOTP(ed_secret).now()},
    )
    assert ed_login.status_code == 200
    ed_token = ed_login.get_json()["accessToken"]
    ed_hdr = {"Authorization": f"Bearer {ed_token}"}

    # Editor allowed on moderation routes, denied (403) on admin-only routes
    assert client.get("/admin/api/me", headers=ed_hdr).status_code == 200
    assert client.get("/admin/api/candidates/quarantine", headers=ed_hdr).status_code == 200
    assert client.get("/admin/api/audit", headers=ed_hdr).status_code == 403
    assert client.post("/admin/api/audit/verify", headers=ed_hdr).status_code == 403
    assert client.get("/admin/api/admins", headers=ed_hdr).status_code == 403
    assert (
        client.patch(
            f"/admin/api/admins/{editor_boot.uid}/role",
            headers=ed_hdr,
            json={"role": "admin"},
        ).status_code
        == 403
    )
    assert client.post("/admin/api/sessions/revoke-all", headers=ed_hdr).status_code == 403

    # 3. Real admin allowed across matrix + 5-min TOTP step-up enforced on destructive endpoints
    admin_boot = bootstrap_admin(
        email="admin2@example.com",
        password="StrongPassword!2026",
        role="admin",
    )
    adm_secret = _extract_totp_secret(admin_boot.provisioning_uri)
    adm_id_token = _sign_in_emulator_user("admin2@example.com", "StrongPassword!2026")
    adm_login = client.post(
        "/auth/admin/login",
        json={"idToken": adm_id_token, "totpCode": pyotp.TOTP(adm_secret).now()},
    )
    adm_token = adm_login.get_json()["accessToken"]
    adm_hdr = {"Authorization": f"Bearer {adm_token}"}

    assert client.get("/admin/api/audit", headers=adm_hdr).status_code == 200
    assert client.post("/admin/api/audit/verify", headers=adm_hdr).status_code == 200
    assert client.get("/admin/api/admins", headers=adm_hdr).status_code == 200

    # Backdate session mfaAt > 5 min to force step-up requirement
    adm_claims = jwt.decode(adm_token, _TEST_SIGNING_KEY, algorithms=["HS256"])
    db = get_firestore_client()
    db.collection("admin_sessions").document(adm_claims["jti"]).update(
        {"mfaAt": int(time.time()) - 400}
    )
    stale_role = client.patch(
        f"/admin/api/admins/{editor_boot.uid}/role",
        headers=adm_hdr,
        json={"role": "editor"},
    )
    assert stale_role.status_code == 403
    assert stale_role.get_json()["error"] == "step_up_required"

    # Perform TOTP step-up (using +1 step so it's not a replay of login code) and succeed
    step_code = pyotp.TOTP(adm_secret).at(int(time.time()) + 30)
    step_resp = client.post(
        "/auth/admin/step-up", headers=adm_hdr, json={"totpCode": step_code}
    )
    assert step_resp.status_code == 200
    stepped_token = step_resp.get_json()["accessToken"]
    stepped_hdr = {"Authorization": f"Bearer {stepped_token}"}

    ok_role = client.patch(
        f"/admin/api/admins/{editor_boot.uid}/role",
        headers=stepped_hdr,
        json={"role": "admin"},
    )
    assert ok_role.status_code == 200

    # Disabled admin rejected immediately even with active token
    db.collection("admins").document(admin_boot.uid).update({"status": "disabled"})
    assert client.get("/admin/api/me", headers=stepped_hdr).status_code == 401
    db.collection("admins").document(admin_boot.uid).update({"status": "active"})

    # Audit chain remained valid and recorded all actions
    chain = verify_audit_chain(db)
    assert chain.valid is True
    assert chain.count >= 8


def test_unverified_email_blocked_from_consent_gated_helper() -> None:
    assert (
        is_user_eligible_for_consent_email(
            email_verified=False,
            status="active",
            consent={"announcements": True, "digest": True},
            message_class="P2",
        )
        is False
    )
    assert (
        is_user_eligible_for_consent_email(
            email_verified=True,
            status="disabled",
            consent={"announcements": True, "digest": True},
            message_class="P2",
        )
        is False
    )
    assert (
        is_user_eligible_for_consent_email(
            email_verified=True,
            status="active",
            consent={"announcements": True, "digest": False},
            message_class="P2",
        )
        is True
    )
    assert (
        is_user_eligible_for_consent_email(
            email_verified=True,
            status="active",
            consent={"announcements": True, "digest": False},
            message_class="P3",
        )
        is False
    )


def test_admin_login_enforces_check_revoked_email_verified_and_fresh_auth_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_emulators()
    _configure_api_env(monkeypatch)

    boot = bootstrap_admin(
        email="strict-admin@example.com",
        password="StrongPassword!2026",
        role="admin",
    )
    secret = _extract_totp_secret(boot.provisioning_uri)
    fb_app = get_firebase_app()
    totp = pyotp.TOTP(secret)

    app = create_app({"TESTING": True})
    client = app.test_client()

    # 1. Unverified email rejected 401
    fb_auth.update_user(boot.uid, email_verified=False, app=fb_app)
    token_unverified = _sign_in_emulator_user("strict-admin@example.com", "StrongPassword!2026")
    resp_unverified = client.post(
        "/auth/admin/login",
        json={"idToken": token_unverified, "totpCode": totp.at(int(time.time()) - 30)},
    )
    assert resp_unverified.status_code == 401
    assert resp_unverified.get_json() == {"error": "invalid_credentials"}
    fb_auth.update_user(boot.uid, email_verified=True, app=fb_app)

    # 2. Stale auth_time (> 5 minutes old) rejected 401
    fresh_token = _sign_in_emulator_user("strict-admin@example.com", "StrongPassword!2026")
    real_verify = fb_auth.verify_id_token

    def _stale_verify(id_tok: str, app: Any = None, check_revoked: bool = False) -> Any:
        claims = real_verify(id_tok, app=app, check_revoked=check_revoked)
        claims["auth_time"] = int(time.time()) - 301
        return claims

    monkeypatch.setattr("apps.api.auth.fb_auth.verify_id_token", _stale_verify)
    resp_stale = client.post(
        "/auth/admin/login",
        json={"idToken": fresh_token, "totpCode": totp.now()},
    )
    assert resp_stale.status_code == 401
    assert resp_stale.get_json() == {"error": "invalid_credentials"}
    monkeypatch.undo()
    _configure_api_env(monkeypatch)

    # 3. Revoked ID token (check_revoked=True) rejected 401 after revoke_refresh_tokens
    pre_revoke_token = _sign_in_emulator_user("strict-admin@example.com", "StrongPassword!2026")
    # Advance 1s so tokens_valid_after_timestamp > token iat
    time.sleep(1.1)
    fb_auth.revoke_refresh_tokens(boot.uid, app=fb_app)
    resp_revoked = client.post(
        "/auth/admin/login",
        json={"idToken": pre_revoke_token, "totpCode": totp.at(int(time.time()) + 30)},
    )
    assert resp_revoked.status_code == 401
    assert resp_revoked.get_json() == {"error": "invalid_credentials"}
