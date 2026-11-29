"""Structured JSON logging to stdout with automatic secret and token redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(authorization|x-admin-token|x-api-key)\s*[:=]\s*[^\s,;\"']+"
)
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|key|secret|sig|auth)=)[^&\s]+")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub tokens, private keys, and known runtime secrets from log strings."""
    cleaned = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _HEADER_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    for secret in extra_secrets:
        if len(secret) >= 8 and secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


class SecretRedactionFilter(logging.Filter):
    """Logging filter that redacts secrets from message templates and arguments."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if len(s) >= 8)

    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        scrubbed = redact_text(rendered, self._secrets)
        record.msg = scrubbed
        record.args = ()
        for attr in ("path", "remote_addr", "method", "request_id"):
            val = getattr(record, attr, None)
            if isinstance(val, str):
                setattr(record, attr, redact_text(val, self._secrets))
        return True


class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON for container stdout ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in ("request_id", "method", "path", "status", "duration_ms", "remote_addr"):
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def configure_logging(secrets: Iterable[str] = (), level: int = logging.INFO) -> logging.Logger:
    """Configure structured redacted JSON logging to stdout."""
    logger = logging.getLogger("cyberscout.api")
    logger.setLevel(level)
    logger.propagate = False

    for existing in list(logger.handlers):
        logger.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretRedactionFilter(secrets))
    logger.addHandler(handler)
    return logger
