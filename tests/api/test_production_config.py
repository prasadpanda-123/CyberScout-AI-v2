"""Tests for fail-closed production config, service-account loading, logging, CORS, and ProxyFix."""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path

import pytest

from apps.api import create_app
from apps.api.config import ConfigError, load_api_settings
from apps.api.logging_utils import SecretRedactionFilter
from workers.shared.firestore_client import parse_service_account_source

_PEM_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_PEM_END = "-----END " + "PRIVATE KEY-----"


def _synthetic_pem(body: str) -> str:
    return f"{_PEM_BEGIN}\n{body}\n{_PEM_END}\n"


def _sample_sa_json() -> str:
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "cyberscout-dev",
            "private_key_id": "key-id-1",
            "private_key": _synthetic_pem("FAKEKEYMATERIAL"),
            "client_email": "api@cyberscout-dev.iam.gserviceaccount.com",
            "client_id": "123456789",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )


def _valid_prod_env() -> dict[str, str]:
    valid_fernet = base64.urlsafe_b64encode(b"test-fernet-key-32bytes-material").decode("ascii")
    return {
        "APP_ENV": "production",
        "FIREBASE_SERVICE_ACCOUNT_API": _sample_sa_json(),
        "ADMIN_TOKEN_SIGNING_KEY": "k9_AdminTokenSigningKey_StrongRandomValue_2026_v2",
        "TOTP_ENCRYPTION_KEY": valid_fernet,
        "UNSUB_HMAC_KEY": "u7_UnsubHmacKey_StrongRandomValue_2026_v2",
        "ALLOWED_ORIGIN": "https://cyberscout-dev.web.app",
    }


def test_parse_service_account_supports_json_base64_and_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sa_json = _sample_sa_json()
    parsed_raw = parse_service_account_source(sa_json)
    assert parsed_raw["project_id"] == "cyberscout-dev"

    sa_b64 = base64.b64encode(sa_json.encode("utf-8")).decode("ascii")
    parsed_b64 = parse_service_account_source(sa_b64)
    assert parsed_b64["client_email"] == "api@cyberscout-dev.iam.gserviceaccount.com"

    # Simulate Linux ext4 ENAMETOOLONG (Errno 36) when stat() is called on a long base64 token.
    def _raise_enametoolong(self: Path) -> bool:
        raise OSError(36, "File name too long", str(self))

    monkeypatch.setattr(Path, "is_file", _raise_enametoolong)
    parsed_long_b64 = parse_service_account_source(sa_b64)
    assert parsed_long_b64["project_id"] == "cyberscout-dev"
    monkeypatch.undo()

    sa_file = tmp_path / "sa.json"
    sa_file.write_text(sa_json, encoding="utf-8")
    parsed_file = parse_service_account_source(str(sa_file))
    assert parsed_file["type"] == "service_account"

    with pytest.raises(ValueError):
        parse_service_account_source("not-valid-json-or-base64-or-path")

    with pytest.raises(ValueError):
        parse_service_account_source(json.dumps({"type": "service_account"}))


@pytest.mark.parametrize(
    "bad_key,bad_val",
    [
        ("ADMIN_TOKEN_SIGNING_KEY", ""),
        ("ADMIN_TOKEN_SIGNING_KEY", "short-key"),
        ("ADMIN_TOKEN_SIGNING_KEY", "changeme_changeme_changeme_changeme_1234"),
        ("ADMIN_TOKEN_SIGNING_KEY", "a" * 40),
        ("TOTP_ENCRYPTION_KEY", "default"),
        ("TOTP_ENCRYPTION_KEY", "not-a-valid-fernet-key-value-32chars"),
        ("UNSUB_HMAC_KEY", "placeholder_secret_value_for_testing_only"),
        ("ALLOWED_ORIGIN", "*"),
        ("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app, *"),
        ("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app, https://*"),
        ("ALLOWED_ORIGIN", ""),
        ("ALLOWED_ORIGIN", "not-a-url"),
        ("FIREBASE_SERVICE_ACCOUNT_API", ""),
    ],
)
def test_prod_config_fails_closed_on_missing_short_or_default_secrets(
    bad_key: str, bad_val: str
) -> None:
    env = _valid_prod_env()
    env[bad_key] = bad_val
    with pytest.raises(ConfigError):
        load_api_settings(env)


def test_prod_config_loads_render_secret_file(tmp_path: Path) -> None:
    secret_file = tmp_path / "firebase-service-account-api.json"
    secret_file.write_text(_sample_sa_json(), encoding="utf-8")
    env = _valid_prod_env()
    del env["FIREBASE_SERVICE_ACCOUNT_API"]
    env["FIREBASE_SERVICE_ACCOUNT_FILE"] = str(secret_file)
    settings = load_api_settings(env)
    assert settings.production_mode is True
    assert settings.allowed_origins == ("https://cyberscout-dev.web.app",)
    assert settings.service_account_info is not None
    assert settings.service_account_info["project_id"] == "cyberscout-dev"


def test_secret_redaction_filter_masks_tokens_keys_and_registered_secrets() -> None:
    secret_val = "super-secret-signing-material-0123456789abcdef"
    filt = SecretRedactionFilter(secrets=[secret_val])
    pem_block = _synthetic_pem("ABC").rstrip("\n")
    record = logging.LogRecord(
        name="api",
        level=logging.INFO,
        pathname="app.py",
        lineno=1,
        msg=f"auth Bearer eyJhbGciOiJIUzI1NiJ9.abc.def key=%s pem={pem_block}",
        args=(secret_val,),
        exc_info=None,
    )
    assert filt.filter(record) is True
    formatted = record.getMessage()
    assert "eyJhbGciOiJIUzI1NiJ9" not in formatted
    assert secret_val not in formatted
    assert "ABC" not in formatted
    assert "[REDACTED]" in formatted


def test_cors_allows_exact_origin_and_rejects_unknown_or_wildcard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app")
    app = create_app({"TESTING": True})
    client = app.test_client()

    allowed = client.get("/health/live", headers={"Origin": "https://cyberscout-dev.web.app"})
    assert allowed.status_code == 200
    assert allowed.headers.get("Access-Control-Allow-Origin") == "https://cyberscout-dev.web.app"
    assert allowed.headers.get("Access-Control-Allow-Origin") != "*"

    disallowed = client.get("/health/live", headers={"Origin": "https://evil.example"})
    assert disallowed.status_code == 200
    assert "Access-Control-Allow-Origin" not in disallowed.headers

    preflight_bad = client.options(
        "/health/live",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight_bad.status_code == 403

    preflight_ok = client.options(
        "/health/live",
        headers={
            "Origin": "https://cyberscout-dev.web.app",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight_ok.status_code == 204
    assert preflight_ok.headers.get("Access-Control-Allow-Origin") == "https://cyberscout-dev.web.app"


def test_cors_multi_origin_allowlist_for_webapp_and_firebaseapp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "ALLOWED_ORIGIN",
        "https://cyberscout-dev.web.app/, https://cyberscout-dev.firebaseapp.com",
    )
    app = create_app({"TESTING": True})
    client = app.test_client()

    for valid_origin in ("https://cyberscout-dev.web.app", "https://cyberscout-dev.firebaseapp.com"):
        resp = client.get("/health/live", headers={"Origin": valid_origin})
        assert resp.status_code == 200
        assert resp.headers.get("Access-Control-Allow-Origin") == valid_origin
        assert resp.headers.get("Vary") == "Origin"

        pre = client.options(
            "/health/live",
            headers={"Origin": valid_origin, "Access-Control-Request-Method": "POST"},
        )
        assert pre.status_code == 204
        assert pre.headers.get("Access-Control-Allow-Origin") == valid_origin

    for bad_origin in (
        "https://cyberscout-prod.web.app",
        "https://cyberscout-dev.web.app.evil.example",
    ):
        resp = client.get("/health/live", headers={"Origin": bad_origin})
        assert resp.status_code == 200
        assert "Access-Control-Allow-Origin" not in resp.headers
        pre = client.options(
            "/health/live",
            headers={"Origin": bad_origin, "Access-Control-Request-Method": "POST"},
        )
        assert pre.status_code == 403


def test_proxy_fix_trusts_exactly_one_hop() -> None:
    app = create_app({"TESTING": True})
    captured: dict[str, str] = {}

    @app.get("/_test_proxy")
    def _inspect() -> tuple[dict[str, str], int]:
        from flask import request

        captured["scheme"] = request.scheme
        captured["host"] = request.host
        captured["remote_addr"] = request.remote_addr or ""
        return captured, 200

    client = app.test_client()
    # Two X-Forwarded-For entries: with x_for=1, the rightmost proxy-appended IP is trusted.
    resp = client.get(
        "/_test_proxy",
        headers={
            "X-Forwarded-For": "198.51.100.99, 203.0.113.10",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "cyberscout-api.onrender.com",
        },
    )
    assert resp.status_code == 200
    assert captured["scheme"] == "https"
    assert captured["host"] == "cyberscout-api.onrender.com"
    assert captured["remote_addr"] == "203.0.113.10"
