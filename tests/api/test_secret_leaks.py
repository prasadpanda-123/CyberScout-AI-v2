"""Verify client dist, API logs, and error bodies never leak secret values or env var names."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet

from apps.api import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

SECRET_ENV_VAR_NAMES = (
    "ADMIN_TOKEN_SIGNING_KEY",
    "TOTP_ENCRYPTION_KEY",
    "UNSUB_HMAC_KEY",
    "FIREBASE_SERVICE_ACCOUNT_API",
    "FIREBASE_SERVICE_ACCOUNT_FILE",
    "FIREBASE_SERVICE_ACCOUNT_WORKER",
    "FIREBASE_SERVICE_ACCOUNT_DEPLOY",
    "GITHUB_DISPATCH_TOKEN",
    "TAVILY_API_KEY",
    "FIRECRAWL_API_KEY",
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "BREVO_API_KEY",
    "MAILJET_KEY",
    "MAILJET_SECRET",
    "RESEND_API_KEY",
    "DATA_REPO_TOKEN",
    "BACKUPS_REPO_TOKEN",
    "BACKUP_AGE_PUBLIC_KEY",
)


def test_built_web_dist_contains_no_secret_env_var_names_or_private_keys() -> None:
    assets_dir = REPO_ROOT / "apps" / "web" / "dist" / "assets"
    if not assets_dir.is_dir():
        pytest.skip("apps/web/dist/assets not built yet")

    js_files = list(assets_dir.glob("*.js"))
    assert js_files, "Expected built JS assets in apps/web/dist/assets"
    for js_file in js_files:
        text = js_file.read_text(encoding="utf-8", errors="ignore")
        assert "BEGIN PRIVATE KEY" not in text
        for env_name in SECRET_ENV_VAR_NAMES:
            assert env_name not in text, (
                f"Secret env var name {env_name} leaked into {js_file.name}"
            )


def test_api_error_bodies_and_logs_never_leak_secret_values_or_env_var_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_signing = "leakCheck_AdminSigningKey_SuperSecret_0123456789"
    secret_fernet = Fernet.generate_key().decode("ascii")
    secret_unsub = "leakCheck_UnsubHmacKey_SuperSecret_0123456789"
    monkeypatch.setenv("ADMIN_TOKEN_SIGNING_KEY", secret_signing)
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", secret_fernet)
    monkeypatch.setenv("UNSUB_HMAC_KEY", secret_unsub)
    monkeypatch.setenv("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app")

    app = create_app({"TESTING": False})

    # Capture structured JSON stdout logs from cyberscout.api
    log_stream = io.StringIO()
    api_logger = logging.getLogger("cyberscout.api")
    for h in api_logger.handlers:
        if isinstance(h, logging.StreamHandler):
            h.setStream(log_stream)

    @app.get("/_test_boom")
    def _boom() -> Any:
        raise RuntimeError(
            f"boom with ADMIN_TOKEN_SIGNING_KEY={secret_signing} "
            f"TOTP_ENCRYPTION_KEY={secret_fernet}"
        )

    client = app.test_client()

    # Exercise 404, 403 CORS, 401 unauthorized, 503 missing runtime key, and 500 unhandled
    responses = [
        client.get("/nonexistent-path"),
        client.options("/admin/api/me", headers={"Origin": "https://evil.example"}),
        client.get("/admin/api/me", headers={"Authorization": f"Bearer {secret_signing}"}),
        client.get("/_test_boom"),
    ]

    # Break TOTP_ENCRYPTION_KEY in runtime settings to exercise 503 auth_unavailable body
    app.config["API_SETTINGS"] = type(app.config["API_SETTINGS"])(
        production_mode=app.config["API_SETTINGS"].production_mode,
        emulator_mode=app.config["API_SETTINGS"].emulator_mode,
        allowed_origins=app.config["API_SETTINGS"].allowed_origins,
        service_account_info=app.config["API_SETTINGS"].service_account_info,
        secret_values=app.config["API_SETTINGS"].secret_values,
        admin_token_signing_key=secret_signing,
        totp_encryption_key="broken",
        unsub_hmac_key=secret_unsub,
    )
    responses.append(
        client.post("/auth/admin/login", json={"idToken": "bad", "totpCode": "000000"})
    )

    for resp in responses:
        body = resp.get_data(as_text=True)
        assert secret_signing not in body
        assert secret_fernet not in body
        assert secret_unsub not in body
        for env_name in SECRET_ENV_VAR_NAMES:
            assert env_name not in body, f"Error body leaked {env_name}: {body}"

    # Verify JSON error on 500 never exposes exception string
    assert json.loads(responses[3].get_data(as_text=True)) == {"error": "internal_error"}
    assert responses[4].status_code == 503

    logs_text = log_stream.getvalue()
    assert logs_text.strip()
    assert secret_signing not in logs_text
    assert secret_fernet not in logs_text
    assert secret_unsub not in logs_text
    for env_name in SECRET_ENV_VAR_NAMES:
        assert env_name not in logs_text, f"Log output leaked {env_name}"
