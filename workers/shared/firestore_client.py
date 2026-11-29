"""Firestore client factory for Emulator Suite and service accounts."""

from __future__ import annotations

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


@lru_cache(maxsize=4)
def _emulator_client(project_id: str, emulator_host: str) -> firestore.Client:
    del emulator_host  # read by google-cloud-firestore from FIRESTORE_EMULATOR_HOST
    creds = cast(Any, AnonymousCredentials)()
    return firestore.Client(project=project_id, credentials=creds)


def _load_service_account_info(raw_or_path: str) -> dict[str, Any]:
    stripped = raw_or_path.strip()
    if stripped.startswith("{"):
        data: dict[str, Any] = json.loads(stripped)
        return data
    path = Path(stripped)
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        return data
    raise RuntimeError("Service account credential env var must be JSON or an existing file path.")


def get_firestore_client() -> firestore.Client:
    """Return a Firestore client for the emulator or configured service account."""
    emulator_host = os.environ.get("FIRESTORE_EMULATOR_HOST")
    if emulator_host:
        project_id = os.environ.get("FIREBASE_PROJECT_ID", DEFAULT_EMULATOR_PROJECT)
        return _emulator_client(project_id, emulator_host)

    sa_env = (
        os.environ.get("FIREBASE_SERVICE_ACCOUNT_API")
        or os.environ.get("FIREBASE_SERVICE_ACCOUNT_WORKER")
        or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    )
    if not sa_env:
        raise RuntimeError(
            "Firestore credentials missing: set FIRESTORE_EMULATOR_HOST for emulator "
            "or FIREBASE_SERVICE_ACCOUNT_API / FIREBASE_SERVICE_ACCOUNT_WORKER."
        )

    app_name = "cyberscout-server"
    try:
        app = firebase_admin.get_app(app_name)
    except ValueError:
        info = _load_service_account_info(sa_env)
        cred = credentials.Certificate(info)
        app = firebase_admin.initialize_app(cred, name=app_name)
    return cast(firestore.Client, fb_firestore.client(app=app))


def check_firestore_ready(timeout_seconds: float = 2.0) -> bool:
    """Perform a lightweight read to confirm Firestore reachability."""
    try:
        client = get_firestore_client()
        client.collection("meta").document("feed_version").get(timeout=timeout_seconds)
    except Exception:
        return False
    return True
