"""Gzipped JSONL archive writer pushing raw run payloads to private cyberscout-data repo."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from workers.shared.http_client import HttpTransport, safe_fetch

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_GITHUB_API_VERSION = "2022-11-28"
_RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


@dataclass(frozen=True)
class RawArchiveResult:
    """Outcome recorded on runs/{id} (failure never crashes the run)."""

    status: str  # "archived" | "skipped" | "failed"
    path: str | None = None
    sha256: str | None = None
    compressed_bytes: int = 0
    error_code: str | None = None

    def to_raw_ref(self) -> dict[str, str] | None:
        if self.status == "archived" and self.path and self.sha256:
            return {"path": self.path, "sha256": self.sha256}
        return None

    def to_run_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "path": self.path,
            "sha256": self.sha256,
            "compressedBytes": self.compressed_bytes,
            "errorCode": self.error_code,
        }


def build_archive_path(run_id: str, *, now: datetime | None = None) -> str:
    """Return canonical archive path inside cyberscout-data (`raw/YYYY/MM/DD/<run_id>.jsonl.gz`)."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    safe_run = re.sub(r"[^A-Za-z0-9._-]", "_", run_id)
    return f"raw/{ts.strftime('%Y/%m/%d')}/{safe_run}.jsonl.gz"


def build_gzipped_jsonl(
    records: Iterable[Mapping[str, Any]],
    *,
    max_compressed_bytes: int = 1048576,
    per_record_text_cap: int = 8000,
) -> tuple[bytes, str] | None:
    """Serialize records to deterministic gzipped JSONL bounded within max_compressed_bytes."""
    record_list = list(records)
    if not record_list:
        return None

    def _encode_rows(text_cap: int) -> bytes:
        lines: list[str] = []
        for rec in record_list:
            clean_rec: dict[str, Any] = {}
            for k, v in rec.items():
                if isinstance(v, str) and len(v) > text_cap:
                    clean_rec[k] = v[:text_cap]
                else:
                    clean_rec[k] = v
            lines.append(
                json.dumps(clean_rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            )
        raw_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        return gzip.compress(raw_bytes, compresslevel=6, mtime=0)

    gz_bytes = _encode_rows(per_record_text_cap)
    if len(gz_bytes) > max_compressed_bytes:
        # Shrink inline text to short excerpts first before rejecting for size limit.
        gz_bytes = _encode_rows(256)
    if len(gz_bytes) > max_compressed_bytes:
        raise ValueError(f"archive_size_exceeded:{len(gz_bytes)}>{max_compressed_bytes}")
    digest = hashlib.sha256(gz_bytes).hexdigest()
    return gz_bytes, digest


def push_raw_archive(
    *,
    run_id: str,
    records: Iterable[Mapping[str, Any]],
    data_repo: str | None,
    data_token: str | None,
    now: datetime | None = None,
    max_compressed_bytes: int = 1048576,
    retry_attempts: int = 3,
    retry_backoff_seconds: float = 0.5,
    transport: HttpTransport | None = None,
) -> RawArchiveResult:
    """Push gzipped JSONL run archive to private cyberscout-data repo via GitHub Contents API.

    Fails softly and returns status='skipped' or status='failed' with an error code;
    caller records telemetry on runs/{id} without failing the pipeline run.
    """
    repo = (data_repo or "").strip()
    token = (data_token or "").strip()
    if not repo or not token:
        return RawArchiveResult(status="skipped", error_code="archive_not_configured")
    if not _REPO_SLUG_RE.match(repo):
        return RawArchiveResult(status="failed", error_code="invalid_data_repo_slug")

    try:
        built = build_gzipped_jsonl(records, max_compressed_bytes=max_compressed_bytes)
    except Exception as exc:
        err = str(exc) if str(exc).startswith("archive_size_exceeded:") else type(exc).__name__
        return RawArchiveResult(status="failed", error_code=err[:64])

    if built is None:
        return RawArchiveResult(status="skipped", error_code="no_records_to_archive")

    gz_bytes, sha256_hex = built
    rel_path = build_archive_path(run_id, now=now)
    api_url = f"https://api.github.com/repos/{repo}/contents/{rel_path}"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": _GITHUB_API_VERSION,
    }

    last_error = "archive_upload_failed"
    for attempt in range(max(1, retry_attempts)):
        existing_sha: str | None = None
        try:
            get_resp = safe_fetch(
                api_url,
                method="GET",
                extra_headers=headers,
                timeout=10.0,
                max_bytes=256 * 1024,
                transport=transport,
            )
            if get_resp.status == 200:
                existing_json = json.loads(get_resp.body.decode("utf-8", errors="replace"))
                if isinstance(existing_json, dict) and isinstance(existing_json.get("sha"), str):
                    existing_sha = existing_json["sha"]
            elif get_resp.status in _RETRYABLE_STATUSES:
                last_error = f"github_get_http_{get_resp.status}"
                if attempt + 1 < retry_attempts and retry_backoff_seconds > 0:
                    time.sleep(retry_backoff_seconds * (2**attempt))
                continue
            elif get_resp.status != 404:
                return RawArchiveResult(
                    status="failed",
                    path=rel_path,
                    sha256=sha256_hex,
                    compressed_bytes=len(gz_bytes),
                    error_code=f"github_get_http_{get_resp.status}",
                )

            put_body: dict[str, Any] = {
                "message": f"chore(data): archive raw run {run_id}",
                "content": base64.b64encode(gz_bytes).decode("ascii"),
            }
            if existing_sha:
                put_body["sha"] = existing_sha

            put_resp = safe_fetch(
                api_url,
                method="PUT",
                body=json.dumps(put_body).encode("utf-8"),
                extra_headers={**headers, "Content-Type": "application/json"},
                timeout=15.0,
                max_bytes=256 * 1024,
                transport=transport,
            )
            if 200 <= put_resp.status < 300:
                return RawArchiveResult(
                    status="archived",
                    path=rel_path,
                    sha256=sha256_hex,
                    compressed_bytes=len(gz_bytes),
                    error_code=None,
                )
            last_error = f"github_put_http_{put_resp.status}"
            if put_resp.status not in _RETRYABLE_STATUSES:
                return RawArchiveResult(
                    status="failed",
                    path=rel_path,
                    sha256=sha256_hex,
                    compressed_bytes=len(gz_bytes),
                    error_code=last_error,
                )
        except Exception as exc:
            last_error = f"archive_exc:{type(exc).__name__}"

        if attempt + 1 < retry_attempts and retry_backoff_seconds > 0:
            time.sleep(retry_backoff_seconds * (2**attempt))

    return RawArchiveResult(
        status="failed",
        path=rel_path,
        sha256=sha256_hex,
        compressed_bytes=len(gz_bytes),
        error_code=last_error,
    )
