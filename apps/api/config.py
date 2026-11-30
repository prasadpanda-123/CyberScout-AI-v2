"""Fail-closed runtime configuration validation for the privileged Flask API."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from cryptography.fernet import Fernet

from workers.shared.firestore_client import (
    DEFAULT_RENDER_SA_FILE,
    parse_service_account_source,
)

MIN_SECRET_LENGTH = 32
KNOWN_INSECURE_DEFAULTS = frozenset(
    {
        "changeme",
        "secret",
        "default",
        "dev",
        "test",
        "password",
        "placeholder",
        "example",
        "admin",
        "replace-me",
        "insecure",
    }
)
KNOWN_INSECURE_SUBSTRINGS = ("changeme", "placeholder", "replace-me", "replace_me")
REQUIRED_SECRET_VARS = (
    "ADMIN_TOKEN_SIGNING_KEY",
    "TOTP_ENCRYPTION_KEY",
    "UNSUB_HMAC_KEY",
)


class ConfigError(ValueError):
    """Raised when required API production configuration is missing or unsafe."""


@dataclass(frozen=True)
class ApiSettings:
    """Validated runtime settings for the Flask API."""

    production_mode: bool
    emulator_mode: bool
    allowed_origins: tuple[str, ...]
    service_account_info: dict[str, Any] | None
    secret_values: tuple[str, ...]
    admin_token_signing_key: str
    totp_encryption_key: str
    unsub_hmac_key: str


def is_production_mode(env: Mapping[str, str], test_config: Mapping[str, Any] | None) -> bool:
    """Return True when production fail-closed validation applies."""
    if test_config and test_config.get("FAIL_CLOSED_CONFIG"):
        return True
    if env.get("FAIL_CLOSED_CONFIG") == "1":
        return True
    if env.get("APP_ENV", "").strip().lower() == "production":
        return True
    return env.get("RENDER", "").strip().lower() == "true"


def validate_secret_value(name: str, value: str | None, min_len: int = MIN_SECRET_LENGTH) -> str:
    """Ensure a secret exists, meets minimum length, and is not a weak/default placeholder."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise ConfigError(f"Required secret {name} is missing.")
    if len(cleaned) < min_len:
        raise ConfigError(f"Secret {name} is too short (minimum {min_len} characters).")

    lowered = cleaned.lower()
    if lowered in KNOWN_INSECURE_DEFAULTS or any(
        marker in lowered for marker in KNOWN_INSECURE_SUBSTRINGS
    ):
        raise ConfigError(f"Secret {name} uses a known insecure default value.")
    if len(set(cleaned)) < 6:
        raise ConfigError(f"Secret {name} has insufficient entropy.")
    return cleaned


def validate_fernet_key(name: str, value: str | None) -> str:
    """Validate that a secret is a valid Fernet key."""
    cleaned = validate_secret_value(name, value)
    try:
        Fernet(cleaned.encode("ascii"))
    except Exception as exc:
        raise ConfigError(f"Secret {name} must be a valid Fernet key.") from exc
    return cleaned


def parse_allowed_origins(raw: str | None, *, require_non_empty: bool) -> tuple[str, ...]:
    """Parse strict CORS origin allowlist; reject wildcards and malformed origins."""
    if not raw or not raw.strip():
        if require_non_empty:
            raise ConfigError("ALLOWED_ORIGIN is required in production and must not be empty.")
        return ()

    origins: list[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        if "*" in origin:
            raise ConfigError("ALLOWED_ORIGIN must never contain a wildcard ('*').")
        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError(f"Invalid origin in ALLOWED_ORIGIN: {origin}")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ConfigError(f"ALLOWED_ORIGIN entries must be origin-only (no path): {origin}")
        origins.append(f"{parsed.scheme}://{parsed.netloc}")

    if require_non_empty and not origins:
        raise ConfigError("ALLOWED_ORIGIN must specify at least one valid origin.")
    return tuple(dict.fromkeys(origins))


def _load_api_service_account(env: Mapping[str, str]) -> dict[str, Any]:
    raw = env.get("FIREBASE_SERVICE_ACCOUNT_API", "").strip()
    file_path = env.get("FIREBASE_SERVICE_ACCOUNT_FILE", "").strip()
    source = raw or file_path
    if not source and DEFAULT_RENDER_SA_FILE.is_file():
        source = str(DEFAULT_RENDER_SA_FILE)
    if not source:
        raise ConfigError(
            "Missing Firebase credentials: set FIREBASE_SERVICE_ACCOUNT_API "
            "or FIREBASE_SERVICE_ACCOUNT_FILE."
        )
    try:
        return parse_service_account_source(source)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def load_api_settings(
    env: Mapping[str, str] | None = None,
    test_config: Mapping[str, Any] | None = None,
) -> ApiSettings:
    """Load and validate API configuration, failing closed in production."""
    source_env = env if env is not None else os.environ
    emulator_mode = bool(source_env.get("FIRESTORE_EMULATOR_HOST", "").strip())
    production_mode = is_production_mode(source_env, test_config)

    allowed_origins = parse_allowed_origins(
        source_env.get("ALLOWED_ORIGIN"),
        require_non_empty=production_mode,
    )

    secrets: list[str] = []
    sa_info: dict[str, Any] | None = None

    admin_signing_key = source_env.get("ADMIN_TOKEN_SIGNING_KEY", "").strip()
    totp_enc_key = source_env.get("TOTP_ENCRYPTION_KEY", "").strip()
    unsub_key = source_env.get("UNSUB_HMAC_KEY", "").strip()

    if production_mode:
        admin_signing_key = validate_secret_value("ADMIN_TOKEN_SIGNING_KEY", admin_signing_key)
        totp_enc_key = validate_fernet_key("TOTP_ENCRYPTION_KEY", totp_enc_key)
        unsub_key = validate_secret_value("UNSUB_HMAC_KEY", unsub_key)
        secrets.extend([admin_signing_key, totp_enc_key, unsub_key])
        if not emulator_mode:
            sa_info = _load_api_service_account(source_env)
    else:
        for val in (admin_signing_key, totp_enc_key, unsub_key):
            if val:
                secrets.append(val)

    raw_sa = source_env.get("FIREBASE_SERVICE_ACCOUNT_API", "").strip()
    if raw_sa:
        secrets.append(raw_sa)

    return ApiSettings(
        production_mode=production_mode,
        emulator_mode=emulator_mode,
        allowed_origins=allowed_origins,
        service_account_info=sa_info,
        secret_values=tuple(dict.fromkeys(secrets)),
        admin_token_signing_key=admin_signing_key,
        totp_encryption_key=totp_enc_key,
        unsub_hmac_key=unsub_key,
    )
