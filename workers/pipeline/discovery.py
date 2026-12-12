"""Tavily AI search discovery client with credit caps, domain filters, and SSRF guards."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from workers.pipeline.config import AiPipelineConfig, TavilyQuerySpec
from workers.pipeline.normalize import canonicalize_url, deterministic_id
from workers.shared.http_client import (
    HttpTransport,
    UnsafeUrlError,
    safe_fetch,
    validate_public_url,
)

_TOKEN_RE = re.compile(r"tvly-[A-Za-z0-9_-]+")


@dataclass(frozen=True)
class DiscoveredCandidate:
    """Normalized DISCOVERED-state candidate staged from Tavily search."""

    candidate_id: str
    url: str
    source_id: str
    title_hint: str
    score_hint: float | None


@dataclass
class DiscoveryOutcome:
    """Telemetry and accepted candidates from one Tavily discovery run (counts/domains only)."""

    ok: bool = True
    skipped: bool = False
    queries_used: int = 0
    credits_used: int = 0
    urls_returned: int = 0
    urls_rejected_untrusted: int = 0
    urls_duplicate: int = 0
    http_status: int | None = None
    error: str | None = None
    domains_seen: list[str] = field(default_factory=list)
    items: list[DiscoveredCandidate] = field(default_factory=list)
    archive_records: list[dict[str, Any]] = field(default_factory=list)


def _sanitized_error_code(exc: Exception) -> str:
    return type(exc).__name__


def discover_via_tavily(
    *,
    config: AiPipelineConfig,
    api_key: str | None,
    transport: HttpTransport | None = None,
    source_id: str = "tavily-discovery",
) -> DiscoveryOutcome:
    """Execute credit-capped Tavily queries and validate every returned URL via SSRF/ToS guard."""
    if not config.tavily_enabled:
        return DiscoveryOutcome(ok=True, skipped=True, error="tavily_disabled")
    cleaned_key = (api_key or "").strip()
    if not cleaned_key:
        return DiscoveryOutcome(ok=True, skipped=True, error="missing_api_key")

    credit_per_query = 2 if config.tavily_search_depth == "advanced" else 1
    specs: list[TavilyQuerySpec] = list(
        config.tavily_query_specs
        if config.tavily_query_specs
        else (TavilyQuerySpec(query=q) for q in config.tavily_queries)
    )[: config.tavily_max_queries_per_run]

    outcome = DiscoveryOutcome()
    seen_ids: set[str] = set()
    seen_domains: set[str] = set()

    for query_idx, spec in enumerate(specs):
        if outcome.queries_used >= config.tavily_max_queries_per_run:
            break
        if outcome.credits_used + credit_per_query > config.tavily_max_credits_per_run:
            break

        req_payload: dict[str, Any] = {
            "query": spec.query,
            "search_depth": config.tavily_search_depth,
            "max_results": config.tavily_max_results_per_query,
            "include_answer": False,
            "include_raw_content": False,
        }
        if spec.include_domains:
            req_payload["include_domains"] = list(spec.include_domains)
        if spec.exclude_domains:
            req_payload["exclude_domains"] = list(spec.exclude_domains)
        payload = json.dumps(req_payload).encode("utf-8")

        try:
            resp = safe_fetch(
                config.tavily_api_url,
                method="POST",
                body=payload,
                extra_headers={
                    "Authorization": f"Bearer {cleaned_key}",
                    "Content-Type": "application/json",
                },
                timeout=config.ai_request_timeout_seconds,
                max_bytes=512 * 1024,
                transport=transport,
            )
        except Exception as exc:
            outcome.ok = False
            outcome.error = _sanitized_error_code(exc)
            break

        outcome.queries_used += 1
        outcome.credits_used += credit_per_query
        outcome.http_status = resp.status
        if resp.status < 200 or resp.status >= 300:
            outcome.ok = False
            outcome.error = f"http_{resp.status}"
            break

        try:
            parsed = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            outcome.ok = False
            outcome.error = "invalid_json"
            break

        results = parsed.get("results") or []
        if not isinstance(results, list):
            outcome.ok = False
            outcome.error = "unexpected_payload_shape"
            break

        accepted_urls_for_archive: list[dict[str, Any]] = []
        for entry in results:
            if not isinstance(entry, dict):
                outcome.urls_rejected_untrusted += 1
                continue
            raw_url = str(entry.get("url") or "").strip()
            outcome.urls_returned += 1
            if not raw_url:
                outcome.urls_rejected_untrusted += 1
                continue
            raw_host = (urlparse(raw_url).hostname or "").strip().lower().rstrip(".")
            if raw_host:
                seen_domains.add(raw_host)
            try:
                validate_public_url(raw_url)
                canon = canonicalize_url(raw_url)
                validated, _ = validate_public_url(canon)
            except (UnsafeUrlError, ValueError):
                outcome.urls_rejected_untrusted += 1
                continue

            url_parsed = urlparse(validated)
            if url_parsed.scheme not in {"http", "https"} or not url_parsed.netloc:
                outcome.urls_rejected_untrusted += 1
                continue

            cand_id = deterministic_id(validated)
            if cand_id in seen_ids:
                outcome.urls_duplicate += 1
                continue
            seen_ids.add(cand_id)

            raw_score = entry.get("score")
            score_hint: float | None = None
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
                score_hint = min(1.0, max(0.0, float(raw_score)))

            title_hint = _TOKEN_RE.sub("", str(entry.get("title") or "").strip())[:200]
            item = DiscoveredCandidate(
                candidate_id=cand_id,
                url=validated,
                source_id=source_id,
                title_hint=title_hint,
                score_hint=score_hint,
            )
            outcome.items.append(item)
            accepted_urls_for_archive.append(
                {
                    "candidateId": cand_id,
                    "url": validated,
                    "score": score_hint,
                }
            )

        outcome.archive_records.append(
            {
                "kind": "tavily_search",
                "sourceId": source_id,
                "queryIndex": query_idx,
                "resultsCount": len(results),
                "accepted": accepted_urls_for_archive,
            }
        )

    outcome.domains_seen = sorted(seen_domains)[:100]
    return outcome
