"""Firestore and Firebase Admin SDK client factory for Emulator Suite and service accounts."""

from __future__ import annotations

import base64
import binascii
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import firebase_admin
from firebase_admin import credentials
from firebase_admin import firestore as fb_firestore
from google.auth.credentials import AnonymousCredentials
from google.cloud import firestore

DEFAULT_EMULATOR_PROJECT = "demo-cyberscout"
REQUIRED_SA_FIELDS = ("type", "project_id", "private_key", "client_email")
DEFAULT_RENDER_SA_FILE = Path("/etc/secrets/firebase-service-account-api.json")


class _EmulatorCredential(credentials.Base):  # type: ignore[misc]
    """Credential stub for Firebase Auth/Firestore emulators (never used in production)."""

    def get_access_token(self) -> Any:
        return credentials.AccessTokenInfo("owner", None)

    def get_credential(self) -> Any:
        return cast(Any, AnonymousCredentials)()


@lru_cache(maxsize=4)
def _emulator_client(project_id: str, emulator_host: str) -> firestore.Client:
    del emulator_host  # read by google-cloud-firestore from FIRESTORE_EMULATOR_HOST
    creds = cast(Any, AnonymousCredentials)()
    return firestore.Client(project=project_id, credentials=creds)


def _validate_sa_dict(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Service account credential must decode to a JSON object.")
    missing = [k for k in REQUIRED_SA_FIELDS if not str(data.get(k, "")).strip()]
    if missing:
        raise ValueError(f"Service account JSON missing required fields: {', '.join(missing)}")
    if data.get("type") != "service_account":
        raise ValueError("Service account JSON 'type' must be 'service_account'.")
    return data


def _is_existing_file(candidate: str) -> bool:
    """Safely check whether a credential string points to an existing local file."""
    if "\n" in candidate or "\r" in candidate or len(candidate) > 4096:
        return False
    try:
        return Path(candidate).is_file()
    except OSError:
        # Base64 payloads exceed Linux NAME_MAX (255 bytes per segment) and raise ENAMETOOLONG.
        return False


def parse_service_account_source(raw_or_path: str) -> dict[str, Any]:
    """Load a Firebase service account dict from raw JSON, base64 JSON, or a file path."""
    stripped = raw_or_path.strip()
    if not stripped:
        raise ValueError("Service account credential value is empty.")

    if stripped.startswith("{"):
        try:
            return _validate_sa_dict(json.loads(stripped))
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in service account credential.") from exc

    if _is_existing_file(stripped):
        path = Path(stripped)
        try:
            return _validate_sa_dict(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in service account file {path}.") from exc

    # Try base64-encoded JSON (common in Render/CI env vars).
    try:
        decoded = base64.b64decode(stripped.encode("ascii"), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError(
            "Service account credential must be valid JSON, base64 JSON, or an existing file path."
        ) from exc

    try:
        return _validate_sa_dict(json.loads(decoded))
    except json.JSONDecodeError as exc:
        raise ValueError("Base64-decoded service account credential is not valid JSON.") from exc


def resolve_service_account_source(env: dict[str, str] | os._Environ[str]) -> str | None:
    """Resolve the first configured service account env value or Render Secret File."""
    for key in (
        "FIREBASE_SERVICE_ACCOUNT_API",
        "FIREBASE_SERVICE_ACCOUNT_FILE",
        "FIREBASE_SERVICE_ACCOUNT_WORKER",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ):
        val = env.get(key, "").strip()
        if val:
            return val
    if DEFAULT_RENDER_SA_FILE.is_file():
        return str(DEFAULT_RENDER_SA_FILE)
    return None


def get_firebase_app() -> firebase_admin.App:
    """Return initialized Firebase Admin App for emulator or service-account mode."""
    emulator_mode = bool(
        os.environ.get("FIRESTORE_EMULATOR_HOST") or os.environ.get("FIREBASE_AUTH_EMULATOR_HOST")
    )
    if emulator_mode:
        project_id = os.environ.get("FIREBASE_PROJECT_ID", DEFAULT_EMULATOR_PROJECT)
        app_name = f"cyberscout-emulator-{project_id}"
        try:
            return firebase_admin.get_app(app_name)
        except ValueError:
            return firebase_admin.initialize_app(
                _EmulatorCredential(),
                options={"projectId": project_id},
                name=app_name,
            )

    sa_source = resolve_service_account_source(os.environ)
    if not sa_source:
        raise RuntimeError(
            "Firebase credentials missing: set FIRESTORE_EMULATOR_HOST / "
            "FIREBASE_AUTH_EMULATOR_HOST for emulator or FIREBASE_SERVICE_ACCOUNT_API / "
            "FIREBASE_SERVICE_ACCOUNT_FILE / FIREBASE_SERVICE_ACCOUNT_WORKER."
        )

    app_name = "cyberscout-server"
    try:
        return firebase_admin.get_app(app_name)
    except ValueError:
        info = parse_service_account_source(sa_source)
        cred = credentials.Certificate(info)
        return firebase_admin.initialize_app(cred, name=app_name)


def get_firestore_client() -> firestore.Client:
    """Return a Firestore client for the emulator or configured service account."""
    emulator_host = os.environ.get("FIRESTORE_EMULATOR_HOST")
    if emulator_host:
        project_id = os.environ.get("FIREBASE_PROJECT_ID", DEFAULT_EMULATOR_PROJECT)
        return _emulator_client(project_id, emulator_host)

    app = get_firebase_app()
    return cast(firestore.Client, fb_firestore.client(app=app))


def check_firestore_ready(timeout_seconds: float = 2.0) -> bool:
    """Perform a lightweight read to confirm Firestore reachability."""
    try:
        client = get_firestore_client()
        client.collection("meta").document("feed_version").get(timeout=timeout_seconds)
    except Exception:
        return False
    return True
