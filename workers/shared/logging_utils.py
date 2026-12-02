"""Public-Actions-safe structured JSON logger for Python workers (counts and IDs only)."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TOKEN_RE = re.compile(
    r"(?i)(?:\bBearer\s+[A-Za-z0-9\-._~+/]+=*|\bgh[pousr]_[A-Za-z0-9_]+|\bgithub_pat_[A-Za-z0-9_]+)"
)
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|key|secret|sig|auth)=)[^&\s]+")
_ALLOWED_FIELDS = (
    "run_id",
    "stage",
    "source_id",
    "item_id",
    "counts",
    "status",
    "duration_ms",
)


def scrub_public_log_text(text: str) -> str:
    """Remove emails, tokens, and secret query params from public CI log output."""
    cleaned = _TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


class _PublicSafeJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "event": scrub_public_log_text(record.getMessage()),
        }
        for key in _ALLOWED_FIELDS:
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = (
                    scrub_public_log_text(val) if isinstance(val, str) else val
                )
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def configure_worker_logger(
    name: str = "cyberscout.worker", level: int = logging.INFO
) -> logging.Logger:
    """Configure a public-log-safe structured JSON logger writing counts and IDs only."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    for existing in list(logger.handlers):
        logger.removeHandler(existing)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_PublicSafeJsonFormatter())
    logger.addHandler(handler)
    return logger
