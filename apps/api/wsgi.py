"""Gunicorn WSGI entrypoint for the CyberScout AI v2 privileged Flask API."""

from __future__ import annotations

from apps.api.app import create_app

app = create_app()
