"""Modular pipeline stage registry: P3 Discovery/Extract/Classify + P2 Direct/Promote/Publish."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from google.cloud.firestore_v1.base_query import FieldFilter

from packages.schemas.generated.python import Candidate, Opportunity
from workers.pipeline.classify import (
    CLASSIFY_REASON_CODES,
    ProviderRateLimiter,
    classify_untrusted_page,
)
from workers.pipeline.collectors import (
    COLLECTOR_ORDER,
    CollectOutcome,
    collect_source,
)
from workers.pipeline.config import AiPipelineConfig, load_ai_pipeline_config
from workers.pipeline.discovery import DiscoveryOutcome, discover_via_tavily
from workers.pipeline.extract import EXTRACT_REASON_CODES, extract_candidate_page
from workers.pipeline.normalize import (
    assess_direct_source_fee,
    canonicalize_url,
    compute_lifecycle,
    compute_score,
    deterministic_id,
    is_fuzzy_duplicate,
    map_category,
    map_github_category_and_kind,
    parse_iso_datetime,
    to_snapshot_summary,
)
from workers.pipeline.verify_free import verify_free_content
from workers.shared.honesty import can_claim_verified_free
from workers.shared.http_client import HttpTransport, check_link_health
from workers.shared.migrations import (
    CURRENT_CANDIDATE_SCHEMA_VERSION,
    CURRENT_OPPORTUNITY_SCHEMA_VERSION,
    migrate_candidate,
    migrate_opportunity,
)
from workers.shared.quota import QuotaSession
from workers.shared.raw_archive import RawArchiveResult, push_raw_archive

LEASE_SECONDS = 900  # 15 min per candidate processing lease
MAX_RETRIES = 3
SNAPSHOT_SHARD_SIZE = 200
LINK_RECHECK_INTERVAL = timedelta(hours=24)


def iso_utc(dt: datetime | None = None) -> str:
    target = (dt or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


_DOMAIN_BACKOFF_REASONS = frozenset(
    {
        "blocked_by_robots",
        "blocked_by_tos",
        "http_4xx",
        "ssrf_rejected",
        "unsupported_content_type",
        "js_required_suspected",
    }
)
_PERMANENT_EXTRACT_SKIP_REASONS = frozenset(
    {
        "blocked_by_robots",
        "blocked_by_tos",
        "ssrf_rejected",
        "unsupported_content_type",
        "too_large",
        "too_short",
        "js_required_suspected",
    }
)


def _domain_from_url(url: str) -> str:
    return (urlsplit(url).hostname or "").strip().lower().rstrip(".")


def _domain_doc_id(domain: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "_", domain.lower())[:120] or "unknown"


@dataclass
class StageStats:
    processed: int = 0
    succeeded: int = 0
    skipped: int = 0
    failed: int = 0
    duration_ms: int = 0
    errors: list[str] = field(default_factory=list)
    reason_codes: dict[str, int] = field(default_factory=dict)

    def bump_reason(self, code: str, count: int = 1) -> None:
        key = str(code or "other_error")
        self.reason_codes[key] = int(self.reason_codes.get(key, 0)) + count

    def to_dict(self) -> dict[str, Any]:
        return {
            "processed": self.processed,
            "succeeded": self.succeeded,
            "skipped": self.skipped,
            "failed": self.failed,
            "durationMs": self.duration_ms,
            "errors": self.errors,
            "reasonCodes": dict(sorted(self.reason_codes.items())),
        }


@dataclass
class PipelineContext:
    """Shared execution state passed across pipeline stages within one run."""

    run_id: str
    quota: QuotaSession
    logger: logging.Logger
    config: AiPipelineConfig = field(default_factory=lambda: load_ai_pipeline_config({}))
    transport: HttpTransport | None = None
    github_token: str | None = None
    tavily_api_key: str | None = None
    firecrawl_api_key: str | None = None
    groq_api_key: str | None = None
    gemini_api_key: str | None = None
    data_repo_token: str | None = None
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    opportunities_cache: dict[str, dict[str, Any]] | None = None
    migrated_opportunities_ids: set[str] = field(default_factory=set)
    migrated_quarantined: dict[str, tuple[str, ...]] = field(default_factory=dict)
    sources_cache: dict[str, dict[str, Any]] | None = None
    active_run_holders: dict[str, bool] = field(default_factory=dict)
    on_before_batch_commit: Callable[[str], None] | None = None
    transient_texts: dict[str, str] = field(default_factory=dict)
    archive_records: list[dict[str, Any]] = field(default_factory=list)
    touched_candidate_ids: set[str] = field(default_factory=set)
    touched_opp_ids: set[str] = field(default_factory=set)
    source_health_deltas: list[dict[str, Any]] = field(default_factory=list)
    ai_budgets: dict[str, int] = field(
        default_factory=lambda: {
            "tavilyQueries": 0,
            "tavilyCredits": 0,
            "aiClassifications": 0,
            "aiFallbacks": 0,
            "firecrawlPages": 0,
        }
    )
    raw_archive_result: RawArchiveResult | None = None
    discovery_domains: list[str] = field(default_factory=list)
    ai_rate_limiter: ProviderRateLimiter | None = None
    provider_config_error: bool = False
    provider_config_errors: list[str] = field(default_factory=list)
    tavily_candidate_ids: set[str] = field(default_factory=set)
    extracted_this_run_ids: set[str] = field(default_factory=set)
    carried_over_from_earlier_runs: int = 0
    deferred_this_run: int = 0
    candidate_states_snapshot: dict[str, int] = field(default_factory=dict)
    discovery_funnel: dict[str, int] = field(
        default_factory=lambda: {
            "urlsReturned": 0,
            "urlsAccepted": 0,
            "urlsUntrustedRejected": 0,
            "extractSkipped": 0,
            "extractFailed": 0,
            "extracted": 0,
            "classified": 0,
            "verified": 0,
            "approved": 0,
            "rejected": 0,
            "quarantined": 0,
            "deferred": 0,
        }
    )

    def get_rate_limiter(self) -> ProviderRateLimiter:
        if self.ai_rate_limiter is None:
            self.ai_rate_limiter = ProviderRateLimiter(self.config)
        return self.ai_rate_limiter

    def is_holder_running(self, holder: str) -> bool:
        """Return True only when the lease-holding run doc exists and is still running."""
        if not holder or holder == self.run_id:
            return False
        cached = self.active_run_holders.get(holder)
        if cached is not None:
            return cached
        snap = self.quota.get_doc(self.quota.db.collection("runs").document(holder))
        running = bool(snap.exists and (snap.to_dict() or {}).get("status") == "running")
        self.active_run_holders[holder] = running
        return running

    def load_sources(self) -> dict[str, dict[str, Any]]:
        if self.sources_cache is None:
            snaps = self.quota.stream_collection(
                self.quota.db.collection("sources").where(filter=FieldFilter("enabled", "==", True))
            )
            self.sources_cache = {s.id: (s.to_dict() or {}) for s in snaps}
        return self.sources_cache

    def load_opportunities(self) -> dict[str, dict[str, Any]]:
        if self.opportunities_cache is None:
            snaps = self.quota.stream_collection(self.quota.db.collection("opportunities"))
            loaded: dict[str, dict[str, Any]] = {}
            for snap in snaps:
                mig = migrate_opportunity(snap.to_dict() or {}, now=self.now)
                loaded[snap.id] = mig.doc
                if mig.changed:
                    self.migrated_opportunities_ids.add(snap.id)
                if mig.quarantined:
                    self.migrated_quarantined[snap.id] = mig.reasons
            self.opportunities_cache = loaded
        return self.opportunities_cache


class Stage(ABC):
    """Base contract for every pipeline stage."""

    name: str

    @abstractmethod
    def select(self, ctx: PipelineContext) -> list[Any]: ...

    @abstractmethod
    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]: ...

    @abstractmethod
    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats: ...


def _lease_active(data: dict[str, Any], now: datetime) -> bool:
    lease = data.get("lease")
    if not isinstance(lease, dict):
        return False
    exp = parse_iso_datetime(str(lease.get("expiresAt") or ""))
    return exp is not None and exp > now


def _is_actively_leased(ctx: PipelineContext, data: dict[str, Any]) -> bool:
    if not _lease_active(data, ctx.now):
        return False
    holder = str((data.get("lease") or {}).get("holder") or "")
    if not holder or holder == ctx.run_id:
        return False
    # Dead/crashed runs (status != "running") relinquish orphaned leases immediately.
    return ctx.is_holder_running(holder)


def _priority_rank(source: dict[str, Any]) -> tuple[int, str]:
    stype = str(source.get("type", ""))
    idx = COLLECTOR_ORDER.index(stype) if stype in COLLECTOR_ORDER else len(COLLECTOR_ORDER)
    return idx, str(source.get("id", ""))


def _order_by_source_priority(
    ctx: PipelineContext, items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    sources_map = ctx.load_sources()
    return sorted(
        items,
        key=lambda c: (
            *_priority_rank(sources_map.get(str(c.get("sourceId")), {})),
            str(c.get("id", "")),
        ),
    )


def _update_source_health_doc(
    ctx: PipelineContext,
    *,
    source_id: str,
    source_type: str,
    robots_ok: bool,
    ok: bool,
    error: str | None,
    items_count: int = 0,
    feed_url: str | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    prev_source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now_iso = iso_utc(ctx.now)
    src = dict(prev_source or {})
    src["id"] = source_id
    src["type"] = source_type
    src["enabled"] = bool(src.get("enabled", True))
    src["robotsOk"] = robots_ok
    src["robotsCheckedAt"] = now_iso
    src["lastFetchedAt"] = now_iso
    src["schemaVersion"] = int(src.get("schemaVersion") or 1)
    if feed_url is not None and "feedUrl" not in src:
        src["feedUrl"] = feed_url
    if ok:
        if etag is not None:
            src["etag"] = etag
        if last_modified is not None:
            src["lastModified"] = last_modified
        src["lastError"] = None
        src["consecutiveFailureDays"] = 0
        src["successRate"] = min(1.0, round(float(src.get("successRate", 1.0)) * 0.8 + 0.2, 3))
    else:
        src["lastError"] = error
        src["consecutiveFailureDays"] = int(src.get("consecutiveFailureDays") or 0) + 1
        src["successRate"] = max(0.0, round(float(src.get("successRate", 1.0)) * 0.8, 3))

    ctx.source_health_deltas.append(
        {
            "sourceId": source_id,
            "type": source_type,
            "enabled": src["enabled"],
            "robotsOk": robots_ok,
            "successRate": src["successRate"],
            "lastError": src["lastError"],
            "itemsCount": items_count,
            "ok": ok,
            "updatedAt": now_iso,
        }
    )
    return src


class TavilyDiscoverStage(Stage):
    """Stage 1 (P3): Credit-capped Tavily search staging untrusted URLs in DISCOVERED."""

    name = "discover"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        if not ctx.config.tavily_enabled or not (ctx.tavily_api_key or "").strip():
            return []
        sources_map = ctx.load_sources()
        src = sources_map.get("tavily-discovery")
        if src is not None and not src.get("enabled", True):
            return []
        return [src or {"id": "tavily-discovery", "type": "tavily", "enabled": True}]

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        if not items:
            return {"outcome": DiscoveryOutcome(ok=True, skipped=True)}
        out = discover_via_tavily(
            config=ctx.config,
            api_key=ctx.tavily_api_key,
            transport=ctx.transport,
            source_id="tavily-discovery",
        )
        ctx.ai_budgets["tavilyQueries"] += out.queries_used
        ctx.ai_budgets["tavilyCredits"] += out.credits_used
        ctx.archive_records.extend(out.archive_records)
        ctx.discovery_domains = sorted(set(ctx.discovery_domains) | set(out.domains_seen))
        ctx.discovery_funnel["urlsReturned"] += out.urls_returned
        ctx.discovery_funnel["urlsAccepted"] += len(out.items)
        ctx.discovery_funnel["urlsUntrustedRejected"] += out.urls_rejected_untrusted
        for disc in out.items:
            ctx.tavily_candidate_ids.add(disc.candidate_id)
        ctx.logger.info(
            "tavily_discovered",
            extra={
                "run_id": ctx.run_id,
                "stage": self.name,
                "source_id": "tavily-discovery",
                "counts": {
                    "queries": out.queries_used,
                    "credits": out.credits_used,
                    "urls_returned": out.urls_returned,
                    "urls_accepted": len(out.items),
                    "urls_rejected_untrusted": out.urls_rejected_untrusted,
                    "domains_count": len(out.domains_seen),
                    "domains": list(out.domains_seen),
                    "http_status": out.http_status,
                    "ok": 1 if out.ok else 0,
                },
            },
        )
        return {"outcome": out}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        out: DiscoveryOutcome = outcomes["outcome"]
        if out.skipped:
            return stats

        stats.processed += 1
        sources_map = ctx.load_sources()
        prev_src = sources_map.get("tavily-discovery")
        src_doc = _update_source_health_doc(
            ctx,
            source_id="tavily-discovery",
            source_type="tavily",
            robots_ok=True,
            ok=out.ok,
            error=out.error,
            items_count=len(out.items),
            prev_source=prev_src,
        )
        ctx.quota.queue_set(
            ctx.quota.db.collection("sources").document("tavily-discovery"), src_doc
        )
        if ctx.sources_cache is not None:
            ctx.sources_cache["tavily-discovery"] = src_doc
        if out.ok:
            stats.succeeded += 1
            stats.bump_reason("ok")
        else:
            stats.failed += 1
            reason = out.error or "discovery_error"
            stats.bump_reason(reason)
            if out.error:
                stats.errors.append(f"tavily-discovery:{out.error}")

        existing_snaps = ctx.quota.stream_collection(ctx.quota.db.collection("candidates"))
        existing_map = {
            s.id: migrate_candidate(s.to_dict() or {}, now=ctx.now).doc for s in existing_snaps
        }

        for disc in out.items:
            try:
                existing = existing_map.get(disc.candidate_id)
                if existing and existing.get("state") in {
                    "DISCOVERED",
                    "EXTRACTED",
                    "CLASSIFIED",
                    "APPROVED",
                    "PROMOTED",
                    "REJECTED",
                    "QUARANTINED",
                }:
                    continue
                if existing and _is_actively_leased(ctx, existing):
                    continue
                cand_model = Candidate.model_validate(
                    {
                        "id": disc.candidate_id,
                        "url": disc.url,
                        "sourceId": disc.source_id,
                        "state": "DISCOVERED",
                        "markdownHash": None,
                        "extractMeta": None,
                        "rawRef": None,
                        "classification": (
                            {
                                "title": disc.title_hint,
                                "category": "training",
                                "opportunityKind": "opportunity",
                                "provider": "Pending Extraction",
                                "summary": disc.title_hint,
                                "tags": [],
                            }
                            if disc.title_hint
                            else None
                        ),
                        "classificationSafety": None,
                        "verification": None,
                        "review": None,
                        "retries": int(existing.get("retries", 0)) if existing else 0,
                        "lastError": None,
                        "promotedOppId": None,
                        "sourceScoreHint": disc.score_hint,
                        "lease": None,
                        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                    }
                )
                dumped = cand_model.model_dump(mode="json")
                ctx.touched_candidate_ids.add(disc.candidate_id)
                ctx.quota.queue_set(
                    ctx.quota.db.collection("candidates").document(disc.candidate_id),
                    dumped,
                )
            except Exception as exc:
                stats.processed += 1
                stats.failed += 1
                stats.errors.append(f"discover_cand:{type(exc).__name__}")

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class ExtractStage(Stage):
    """Stage 2 (P3): Robots-respecting, domain-backed-off, 2 MB capped readable extraction."""

    name = "extract"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        return _select_ready_candidates(ctx, "DISCOVERED")

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        updates: list[dict[str, Any]] = []
        dirty_domains: dict[str, dict[str, Any]] = {}
        domain_health: dict[str, dict[str, Any]] = {}
        reason_counts: dict[str, int] = {}
        backoff_skipped = 0
        firecrawl_used = 0
        now_iso = iso_utc(ctx.now)

        if items:
            health_col = (
                ctx.quota.db.collection("sources").document("extract-domains").collection("health")
            )
            for snap in ctx.quota.stream_collection(health_col):
                data = snap.to_dict() or {}
                dom = str(data.get("domain") or snap.id).lower()
                domain_health[dom] = dict(data)

        for cand in items:
            cand_id = str(cand["id"])
            url = str(cand["url"])
            domain = _domain_from_url(url)
            try:
                prev_dom = domain_health.get(domain, {}) if domain else {}
                backoff_until = parse_iso_datetime(str(prev_dom.get("backoffUntil") or ""))
                if domain and backoff_until is not None and backoff_until > ctx.now:
                    cached_reason = str(prev_dom.get("lastReason") or "blocked_by_robots")
                    if cached_reason not in EXTRACT_REASON_CODES:
                        cached_reason = "other_error"
                    reason_counts[cached_reason] = reason_counts.get(cached_reason, 0) + 1
                    backoff_skipped += 1
                    prev_dom["skips"] = int(prev_dom.get("skips", 0)) + 1
                    prev_dom["updatedAt"] = now_iso
                    domain_health[domain] = prev_dom
                    dirty_domains[domain] = prev_dom
                    updates.append(
                        {
                            "id": cand_id,
                            "outcome": "skipped",
                            "reason_code": cached_reason,
                            "error": f"domain_backoff:{cached_reason}",
                            "doc": migrate_candidate(
                                {
                                    **cand,
                                    "state": "FAILED",
                                    "retries": int(cand.get("retries", 0)) + 1,
                                    "lastError": f"domain_backoff:{cached_reason}",
                                    "lease": None,
                                },
                                now=ctx.now,
                            ).doc,
                        }
                    )
                    continue

                remaining_fc = max(
                    0,
                    ctx.config.firecrawl_max_pages_per_run
                    - ctx.ai_budgets["firecrawlPages"]
                    - firecrawl_used,
                )
                res = extract_candidate_page(
                    url,
                    config=ctx.config,
                    transport=ctx.transport,
                    firecrawl_api_key=ctx.firecrawl_api_key,
                    firecrawl_budget_remaining=remaining_fc,
                )
                if res.used_firecrawl:
                    firecrawl_used += 1

                if domain:
                    attempts = int(prev_dom.get("attempts", 0)) + 1
                    successes = int(prev_dom.get("successes", 0)) + (1 if res.ok else 0)
                    skips = int(prev_dom.get("skips", 0)) + (0 if res.ok else 1)
                    if res.ok:
                        consec_blocked = 0
                        next_backoff: str | None = None
                    elif res.reason_code in _DOMAIN_BACKOFF_REASONS:
                        consec_blocked = int(prev_dom.get("consecutiveBlocked", 0)) + 1
                        min_att = ctx.config.domain_backoff_min_attempts
                        if consec_blocked >= min_att:
                            days = min(
                                ctx.config.domain_backoff_max_days,
                                ctx.config.domain_backoff_base_days
                                * (2 ** min(6, consec_blocked - min_att)),
                            )
                            next_backoff = iso_utc(ctx.now + timedelta(days=days))
                        else:
                            next_backoff = prev_dom.get("backoffUntil")
                    else:
                        consec_blocked = int(prev_dom.get("consecutiveBlocked", 0))
                        next_backoff = prev_dom.get("backoffUntil")
                    dom_doc = {
                        "domain": domain,
                        "attempts": attempts,
                        "successes": successes,
                        "skips": skips,
                        "consecutiveBlocked": consec_blocked,
                        "successRate": round(float(successes) / float(attempts), 4),
                        "lastReason": res.reason_code,
                        "backoffUntil": next_backoff,
                        "updatedAt": now_iso,
                    }
                    domain_health[domain] = dom_doc
                    dirty_domains[domain] = dom_doc

                if not res.ok:
                    retries = int(cand.get("retries", 0)) + 1
                    reason_code = (
                        res.reason_code
                        if res.reason_code in EXTRACT_REASON_CODES
                        else "other_error"
                    )
                    err_code = reason_code
                    is_terminal = (
                        retries >= MAX_RETRIES
                        or reason_code in _PERMANENT_EXTRACT_SKIP_REASONS
                        or (reason_code == "http_4xx" and res.http_status != 429)
                    )
                    next_state = "FAILED" if is_terminal else "DISCOVERED"
                    reason_counts[reason_code] = reason_counts.get(reason_code, 0) + 1
                    outcome_kind = "skipped" if res.expected_skip else "failed"
                    updates.append(
                        {
                            "id": cand_id,
                            "outcome": outcome_kind,
                            "reason_code": reason_code,
                            "error": err_code,
                            "doc": migrate_candidate(
                                {
                                    **cand,
                                    "state": next_state,
                                    "retries": retries,
                                    "lastError": err_code,
                                    "lease": None,
                                },
                                now=ctx.now,
                            ).doc,
                        }
                    )
                    continue

                ctx.transient_texts[cand_id] = res.clean_text
                ctx.archive_records.append(
                    {
                        "kind": "extracted_page",
                        "candidateId": cand_id,
                        "sourceId": cand.get("sourceId"),
                        "url": cand.get("url"),
                        "httpStatus": res.http_status,
                        "contentHash": res.content_hash,
                        "sizeBytes": res.size_bytes,
                        "extractor": res.extractor,
                        "text": res.clean_text[:8000],
                    }
                )
                updated_doc = Candidate.model_validate(
                    {
                        **cand,
                        "state": "EXTRACTED",
                        "markdownHash": res.content_hash,
                        "extractMeta": {
                            "contentHash": res.content_hash,
                            "sizeBytes": res.size_bytes,
                            "extractor": res.extractor,
                            "excerpts": res.excerpts,
                        },
                        "lastError": None,
                        "lease": None,
                        "extractedAt": str(cand.get("extractedAt") or now_iso),
                        "deferredCount": int(cand.get("deferredCount") or 0),
                        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                reason_counts["ok"] = reason_counts.get("ok", 0) + 1
                updates.append(
                    {"id": cand_id, "outcome": "ok", "reason_code": "ok", "doc": updated_doc}
                )
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                err_code = f"extract_exc:{type(exc).__name__}"
                reason_counts["other_error"] = reason_counts.get("other_error", 0) + 1
                updates.append(
                    {
                        "id": cand_id,
                        "outcome": "failed",
                        "reason_code": "other_error",
                        "error": err_code,
                        "doc": migrate_candidate(
                            {
                                **cand,
                                "state": "FAILED" if retries >= MAX_RETRIES else "DISCOVERED",
                                "retries": retries,
                                "lastError": err_code,
                                "lease": None,
                            },
                            now=ctx.now,
                        ).doc,
                    }
                )
        ctx.ai_budgets["firecrawlPages"] += firecrawl_used
        if items:
            ctx.logger.info(
                "extract_batch_finished",
                extra={
                    "run_id": ctx.run_id,
                    "stage": self.name,
                    "counts": {
                        "selected": len(items),
                        "backoff_skipped": backoff_skipped,
                        "firecrawl_used": firecrawl_used,
                        "reason_codes": dict(sorted(reason_counts.items())),
                    },
                },
            )
        return {"updates": updates, "domain_updates": list(dirty_domains.values())}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        for entry in outcomes["updates"]:
            stats.processed += 1
            cand_id = str(entry["id"])
            ctx.touched_candidate_ids.add(cand_id)
            reason_code = str(entry.get("reason_code") or "other_error")
            stats.bump_reason(reason_code)
            outcome_kind = entry.get("outcome")
            if outcome_kind == "ok":
                stats.succeeded += 1
                ctx.extracted_this_run_ids.add(cand_id)
                if cand_id in ctx.tavily_candidate_ids:
                    ctx.discovery_funnel["extracted"] += 1
            elif outcome_kind == "skipped":
                stats.skipped += 1
                if cand_id in ctx.tavily_candidate_ids:
                    ctx.discovery_funnel["extractSkipped"] += 1
            else:
                stats.failed += 1
                stats.errors.append(f"{cand_id[:12]}:{entry['error']}")
                if cand_id in ctx.tavily_candidate_ids:
                    ctx.discovery_funnel["extractFailed"] += 1
            ctx.quota.queue_set(
                ctx.quota.db.collection("candidates").document(entry["id"]),
                entry["doc"],
            )
        for dom_doc in outcomes.get("domain_updates", []):
            dom_id = _domain_doc_id(str(dom_doc.get("domain") or ""))
            ctx.quota.queue_set(
                ctx.quota.db.collection("sources")
                .document("extract-domains")
                .collection("health")
                .document(dom_id),
                dom_doc,
            )
        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class ClassifyStage(Stage):
    """Stage 3 (P3): Schema-constrained Groq/Gemini metadata extractor (never decides approval)."""

    name = "classify"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        selected = _select_ready_candidates(ctx, "EXTRACTED")
        # Oldest-first carry-over ordering: earliest extractedAt / oldest item retried first.
        ordered = sorted(
            selected,
            key=lambda c: (str(c.get("extractedAt") or ""), str(c["id"])),
        )
        ctx.carried_over_from_earlier_runs += sum(
            1 for c in ordered if str(c["id"]) not in ctx.extracted_this_run_ids
        )
        return ordered

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        updates: list[dict[str, Any]] = []
        reason_counts: dict[str, int] = {}
        limiter = ctx.get_rate_limiter()
        now_iso = iso_utc(ctx.now)

        for cand in items:
            cand_id = str(cand["id"])
            try:
                clean_text = ctx.transient_texts.get(cand_id)
                if clean_text is None:
                    # Crash-resume support from EXTRACTED without storing full text in Firestore:
                    # re-fetch safely once before falling back to stored excerpts.
                    re_ext = extract_candidate_page(
                        str(cand["url"]),
                        config=ctx.config,
                        transport=ctx.transport,
                        firecrawl_api_key=ctx.firecrawl_api_key,
                        firecrawl_budget_remaining=0,
                    )
                    if re_ext.ok and re_ext.clean_text:
                        clean_text = re_ext.clean_text
                        ctx.transient_texts[cand_id] = clean_text
                        ctx.archive_records.append(
                            {
                                "kind": "extracted_page",
                                "candidateId": cand_id,
                                "sourceId": cand.get("sourceId"),
                                "url": cand.get("url"),
                                "httpStatus": re_ext.http_status,
                                "contentHash": re_ext.content_hash,
                                "sizeBytes": re_ext.size_bytes,
                                "extractor": re_ext.extractor,
                                "text": re_ext.clean_text[:8000],
                            }
                        )
                    else:
                        excerpts = (cand.get("extractMeta") or {}).get("excerpts") or []
                        clean_text = "\n".join(
                            str(ex.get("text") or "") for ex in excerpts if isinstance(ex, dict)
                        )
                        if clean_text:
                            ctx.transient_texts[cand_id] = clean_text

                cls_hint = cand.get("classification") or {}
                title_hint = str(cls_hint.get("title") or "")
                res = classify_untrusted_page(
                    raw_or_clean_text=clean_text,
                    url=str(cand["url"]),
                    config=ctx.config,
                    title_hint=title_hint,
                    groq_api_key=ctx.groq_api_key,
                    gemini_api_key=ctx.gemini_api_key,
                    ai_calls_used=ctx.ai_budgets["aiClassifications"],
                    rate_limiter=limiter,
                    transport=ctx.transport,
                )
                if res.consumed_ai_call:
                    ctx.ai_budgets["aiClassifications"] += 1
                if res.fallback_used:
                    ctx.ai_budgets["aiFallbacks"] += 1
                if res.provider_config_error:
                    ctx.provider_config_error = True
                    if res.detail_code:
                        ctx.provider_config_errors.append(res.detail_code)

                reason_code = (
                    res.reason_code
                    if res.reason_code in CLASSIFY_REASON_CODES
                    else "provider_error"
                )
                detail_code = res.detail_code or reason_code
                reason_counts[reason_code] = reason_counts.get(reason_code, 0) + 1

                ctx.logger.info(
                    "candidate_classified",
                    extra={
                        "run_id": ctx.run_id,
                        "stage": self.name,
                        "item_id": cand_id[:16],
                        "counts": {
                            "provider": res.provider,
                            "reason": reason_code,
                            "detail": detail_code,
                            "fallback_used": 1 if res.fallback_used else 0,
                            "injection_flagged": 1 if res.injection_flagged else 0,
                        },
                    },
                )

                retries = int(cand.get("retries", 0))
                deferred_count = int(cand.get("deferredCount") or 0)
                extracted_at = str(cand.get("extractedAt") or now_iso)
                next_state = "CLASSIFIED"
                outcome_kind = "ok"
                last_err: str | None = None
                verification_doc = cand.get("verification")
                next_classification: dict[str, Any] | None = res.metadata

                if reason_code == "ok":
                    outcome_kind = "ok"
                    next_state = "CLASSIFIED"
                elif reason_code == "skipped_not_opportunity":
                    outcome_kind = "skipped"
                    next_state = "REJECTED"
                    last_err = reason_code
                    verification_doc = {
                        "rule": "classify_prefilter",
                        "reason": "skipped_not_opportunity",
                        "evidence": [],
                    }
                elif reason_code in {"skipped_too_short", "injection_rejected"}:
                    outcome_kind = "skipped"
                    last_err = f"{reason_code}:{detail_code}"
                    next_state = (
                        "QUARANTINED" if reason_code == "injection_rejected" else "CLASSIFIED"
                    )
                    if reason_code == "injection_rejected":
                        verification_doc = {
                            "rule": "classify_safety",
                            "reason": "injection_rejected",
                            "evidence": [],
                        }
                elif reason_code in {"quota_deferred", "provider_unavailable"}:
                    outcome_kind = "skipped"
                    last_err = f"{reason_code}:{detail_code}"
                    if detail_code == "no_ai_provider_configured":
                        next_state = "CLASSIFIED"
                    else:
                        # Carry-over queue stays EXTRACTED (oldest-first retry next run).
                        next_state = "EXTRACTED"
                        deferred_count += 1
                        next_classification = cand.get("classification")
                else:
                    # Config/auth (404/401/403), provider_error, invalid_json count as faults.
                    outcome_kind = "failed"
                    retries += 1
                    last_err = f"{reason_code}:{detail_code}"
                    if reason_code == "provider_config_error":
                        ctx.provider_config_error = True
                    next_state = "FAILED" if retries >= MAX_RETRIES else "EXTRACTED"

                updated_doc = Candidate.model_validate(
                    {
                        **cand,
                        "state": next_state,
                        "classification": next_classification,
                        "classificationSafety": {
                            "provider": res.provider,
                            "model": res.model,
                            "injectionFlagged": res.injection_flagged,
                            "flaggedPatterns": list(res.flagged_patterns),
                            "fallbackUsed": res.fallback_used,
                        },
                        "verification": verification_doc,
                        "retries": retries,
                        "lastError": last_err,
                        "lease": None,
                        "extractedAt": extracted_at,
                        "deferredCount": deferred_count,
                        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                updates.append(
                    {
                        "id": cand_id,
                        "outcome": outcome_kind,
                        "reason_code": reason_code,
                        "deferred_to_extracted": (
                            next_state == "EXTRACTED"
                            and reason_code in {"quota_deferred", "provider_unavailable"}
                        ),
                        "error": last_err,
                        "doc": updated_doc,
                    }
                )
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                err_code = f"classify_exc:{type(exc).__name__}"
                reason_counts["provider_error"] = reason_counts.get("provider_error", 0) + 1
                updates.append(
                    {
                        "id": cand_id,
                        "outcome": "failed",
                        "reason_code": "provider_error",
                        "error": err_code,
                        "doc": migrate_candidate(
                            {
                                **cand,
                                "state": "FAILED" if retries >= MAX_RETRIES else "EXTRACTED",
                                "retries": retries,
                                "lastError": err_code,
                                "lease": None,
                            },
                            now=ctx.now,
                        ).doc,
                    }
                )
        if items:
            ctx.logger.info(
                "classify_batch_finished",
                extra={
                    "run_id": ctx.run_id,
                    "stage": self.name,
                    "counts": {
                        "selected": len(items),
                        "reason_codes": dict(sorted(reason_counts.items())),
                        "ai_providers": limiter.telemetry,
                    },
                },
            )
        return {"updates": updates}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        for entry in outcomes["updates"]:
            stats.processed += 1
            cand_id = str(entry["id"])
            ctx.touched_candidate_ids.add(cand_id)
            reason_code = str(entry.get("reason_code") or "provider_error")
            stats.bump_reason(reason_code)
            outcome_kind = entry.get("outcome")
            if entry.get("deferred_to_extracted"):
                ctx.deferred_this_run += 1
                if cand_id in ctx.tavily_candidate_ids:
                    ctx.discovery_funnel["deferred"] += 1
            elif cand_id in ctx.tavily_candidate_ids:
                if outcome_kind == "ok":
                    ctx.discovery_funnel["classified"] += 1
                elif reason_code == "skipped_not_opportunity":
                    ctx.discovery_funnel["rejected"] += 1
                elif reason_code == "injection_rejected":
                    ctx.discovery_funnel["quarantined"] += 1
            if outcome_kind == "ok":
                stats.succeeded += 1
            elif outcome_kind == "skipped":
                stats.skipped += 1
            else:
                stats.failed += 1
                stats.errors.append(f"{cand_id[:12]}:{entry['error']}")
            ctx.quota.queue_set(
                ctx.quota.db.collection("candidates").document(entry["id"]),
                entry["doc"],
            )
        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class DirectCollectStage(Stage):
    """Stage 1 (P2): Poll enabled direct collectors in priority order and upsert candidates."""

    name = "collect"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        sources = list(ctx.load_sources().values())
        return sorted(
            [s for s in sources if str(s.get("type")) in COLLECTOR_ORDER],
            key=_priority_rank,
        )

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        outcomes: list[CollectOutcome] = []
        for source in items:
            outcome = collect_source(
                source,
                transport=ctx.transport,
                github_token=ctx.github_token,
            )
            outcomes.append(outcome)
            ctx.logger.info(
                "source_collected",
                extra={
                    "run_id": ctx.run_id,
                    "stage": self.name,
                    "source_id": outcome.source_id,
                    "counts": {
                        "http_status": outcome.http_status,
                        "rate_limit_remaining": outcome.rate_limit_remaining,
                        "total_count": outcome.api_total_count,
                        "items": len(outcome.items),
                        "not_modified": 1 if outcome.not_modified else 0,
                        "ok": 1 if outcome.ok else 0,
                        "filtered": dict(outcome.filtered_counts),
                    },
                },
            )
        return {"source_outcomes": outcomes}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        source_outcomes: list[CollectOutcome] = outcomes["source_outcomes"]
        if not source_outcomes:
            return stats

        # Single collection stream avoids per-candidate .get() reads (Spark quota protection).
        existing_snaps = ctx.quota.stream_collection(ctx.quota.db.collection("candidates"))
        existing_cands: dict[str, dict[str, Any]] = {}
        for snap in existing_snaps:
            mig = migrate_candidate(snap.to_dict() or {}, now=ctx.now)
            existing_cands[snap.id] = mig.doc
            if mig.changed and mig.doc.get("state") in {
                "PROMOTED",
                "QUARANTINED",
                "REJECTED",
                "FAILED",
            }:
                ctx.quota.queue_set(
                    ctx.quota.db.collection("candidates").document(snap.id),
                    mig.doc,
                )

        sources_map = ctx.load_sources()
        seen_in_run: set[str] = set()

        for out in source_outcomes:
            stats.processed += 1
            src = _update_source_health_doc(
                ctx,
                source_id=out.source_id,
                source_type=out.source_type,
                robots_ok=out.robots_ok,
                ok=out.ok,
                error=out.error,
                items_count=len(out.items),
                etag=out.etag if out.ok else None,
                last_modified=out.last_modified if out.ok else None,
                prev_source=sources_map.get(out.source_id),
            )
            if out.ok:
                stats.succeeded += 1
            else:
                stats.failed += 1
                if out.error:
                    stats.errors.append(f"{out.source_id}:{out.error}")
            ctx.quota.queue_set(ctx.quota.db.collection("sources").document(out.source_id), src)
            if out.items:
                ctx.archive_records.append(
                    {
                        "kind": "direct_collector",
                        "sourceId": out.source_id,
                        "sourceType": out.source_type,
                        "httpStatus": out.http_status,
                        "itemCount": len(out.items),
                        "itemIds": [it.candidate_id for it in out.items],
                    }
                )

            dup_skipped = 0
            for item in out.items:
                try:
                    existing = existing_cands.get(item.candidate_id)
                    if item.candidate_id in seen_in_run:
                        dup_skipped += 1
                        continue
                    if (
                        existing
                        and existing.get("state")
                        in {"PROMOTED", "APPROVED", "QUARANTINED", "REJECTED", "FAILED"}
                        and existing.get("markdownHash") == item.source_hash
                    ):
                        dup_skipped += 1
                        continue
                    if existing and _is_actively_leased(ctx, existing):
                        continue
                    cand_model = Candidate.model_validate(
                        {
                            "id": item.candidate_id,
                            "url": item.url,
                            "sourceId": item.source_id,
                            "state": "CLASSIFIED",
                            "markdownHash": item.source_hash,
                            "classification": {
                                "title": item.title,
                                "category": item.category,
                                "opportunityKind": item.opportunity_kind,
                                "provider": item.provider,
                                "deadline": item.deadline,
                                "summary": item.summary,
                                "tags": item.tags,
                            },
                            "verification": existing.get("verification") if existing else None,
                            "retries": int(existing.get("retries", 0)) if existing else 0,
                            "lastError": None,
                            "promotedOppId": None,
                            "sourceScoreHint": item.source_score_hint,
                            "lease": None,
                            "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                        }
                    )
                    dumped = cand_model.model_dump(mode="json")
                    seen_in_run.add(item.candidate_id)
                    existing_cands[item.candidate_id] = dumped
                    ctx.quota.queue_set(
                        ctx.quota.db.collection("candidates").document(item.candidate_id),
                        dumped,
                    )
                except Exception as exc:
                    stats.processed += 1
                    stats.failed += 1
                    stats.errors.append(f"cand_invalid:{type(exc).__name__}")
                    continue

            if dup_skipped:
                ctx.logger.info(
                    "source_duplicates_skipped",
                    extra={
                        "run_id": ctx.run_id,
                        "stage": self.name,
                        "source_id": out.source_id,
                        "counts": {"duplicate_skipped": dup_skipped},
                    },
                )

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


def _select_ready_candidates(ctx: PipelineContext, state: str) -> list[dict[str, Any]]:
    snaps = ctx.quota.stream_collection(
        ctx.quota.db.collection("candidates").where(filter=FieldFilter("state", "==", state))
    )
    selected: list[dict[str, Any]] = []
    for snap in snaps:
        mig = migrate_candidate(snap.to_dict() or {}, now=ctx.now)
        data = mig.doc
        if mig.quarantined or data.get("state") != state:
            ctx.quota.queue_set(snap.reference, data)
            continue
        if int(data.get("retries", 0)) >= MAX_RETRIES:
            continue
        if _is_actively_leased(ctx, data):
            continue
        selected.append(data)
    return selected


class NormalizeDedupeStage(Stage):
    """Stage 2 (P2): Canonicalize URLs, fuzzy-dedupe against opportunities, verify direct rules."""

    name = "normalize"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        return _select_ready_candidates(ctx, "CLASSIFIED")

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        ordered_items = _order_by_source_priority(ctx, items)
        sources_map = ctx.load_sources()
        existing_opps = ctx.load_opportunities()
        # Keep in-batch dedupe index so mirrored URLs inside the same run also collapse.
        known_pairs: list[tuple[str, str, str]] = [
            (opp_id, str(opp.get("title", "")), str(opp.get("provider", "")))
            for opp_id, opp in existing_opps.items()
        ]
        updates: list[dict[str, Any]] = []

        for cand in ordered_items:
            cand_id = str(cand["id"])
            try:
                cls = cand.get("classification") or {}
                canon_url = canonicalize_url(str(cand["url"]))
                target_opp_id = deterministic_id(canon_url)
                title = str(cls.get("title") or "").strip()
                provider = str(cls.get("provider") or "").strip()
                summary = str(cls.get("summary") or title).strip()
                tags = [str(t) for t in cls.get("tags") or []]
                source_type = str(
                    (sources_map.get(str(cand.get("sourceId"))) or {}).get("type") or "rss"
                )
                if source_type == "github":
                    category, opp_kind = map_github_category_and_kind(title, summary, tags)
                elif source_type == "ctftime":
                    category = "ctf"
                    opp_kind = "event"
                else:
                    category = map_category(f"{title} {summary}", tags)
                    opp_kind = (
                        "event"
                        if category in {"ctf", "conference"}
                        else ("resource" if category == "resource" else "opportunity")
                    )

                for existing_id, ex_title, ex_provider in known_pairs:
                    if existing_id == target_opp_id or is_fuzzy_duplicate(
                        title, provider, ex_title, ex_provider
                    ):
                        target_opp_id = existing_id
                        break
                else:
                    known_pairs.append((target_opp_id, title, provider))

                is_p3_extracted = cand.get("extractMeta") is not None
                if is_p3_extracted:
                    # Leave state CLASSIFIED for deterministic P3 VerifyStage.
                    next_state = "CLASSIFIED"
                    verification = None
                    verdict_category = str(cls.get("category") or "training")
                    verdict_kind = str(cls.get("opportunityKind") or "opportunity")
                else:
                    verdict_category = category
                    verdict_kind = opp_kind
                    verdict, fee_reason = assess_direct_source_fee(summary)
                    next_state = verdict
                    page_hash = str(
                        cand.get("markdownHash")
                        or hashlib.sha256(summary.encode("utf-8")).hexdigest()
                    )
                    # Direct collectors have no fee-verification evidence yet (unverified until P3).
                    evidence = (
                        [
                            {
                                "quote": (summary[:240] if summary else title[:240]),
                                "offset": 0,
                                "pageHash": page_hash,
                            }
                        ]
                        if fee_reason is not None and verdict != "APPROVED"
                        else []
                    )
                    verification = {
                        "rule": "direct_structured_source",
                        "reason": fee_reason or "direct_collector_unverified",
                        "evidence": evidence,
                    }
                updated = Candidate.model_validate(
                    {
                        **cand,
                        "url": canon_url,
                        "state": next_state,
                        "classification": {
                            "title": title,
                            "category": verdict_category,
                            "opportunityKind": verdict_kind,
                            "provider": provider,
                            "deadline": cls.get("deadline"),
                            "summary": summary,
                            "tags": tags,
                        },
                        "verification": verification,
                        "promotedOppId": target_opp_id,
                        "lease": None,
                        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                updates.append({"id": cand_id, "ok": True, "doc": updated})
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                err_code = f"normalize_err:{type(exc).__name__}"
                failed_state = "FAILED" if retries >= MAX_RETRIES else str(cand.get("state"))
                updates.append(
                    {
                        "id": cand_id,
                        "ok": False,
                        "error": err_code,
                        "doc": migrate_candidate(
                            {
                                **cand,
                                "state": failed_state,
                                "retries": retries,
                                "lastError": err_code,
                                "lease": None,
                            },
                            now=ctx.now,
                        ).doc,
                    }
                )
        return {"updates": updates}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        for entry in outcomes["updates"]:
            stats.processed += 1
            if entry["ok"]:
                stats.succeeded += 1
            else:
                stats.failed += 1
                stats.errors.append(f"{entry['id'][:12]}:{entry['error']}")
            ctx.quota.queue_set(
                ctx.quota.db.collection("candidates").document(entry["id"]),
                entry["doc"],
            )
        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class VerifyStage(Stage):
    """Stage 6 (P3): Deterministic Verified-Free rule engine on extracted CLASSIFIED candidates."""

    name = "verify"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        return [
            cand
            for cand in _select_ready_candidates(ctx, "CLASSIFIED")
            if cand.get("extractMeta") is not None
        ]

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        updates: list[dict[str, Any]] = []
        for cand in items:
            cand_id = str(cand["id"])
            try:
                clean_text = ctx.transient_texts.get(cand_id)
                if clean_text is None:
                    re_ext = extract_candidate_page(
                        str(cand["url"]),
                        config=ctx.config,
                        transport=ctx.transport,
                        firecrawl_api_key=ctx.firecrawl_api_key,
                        firecrawl_budget_remaining=0,
                    )
                    if re_ext.ok and re_ext.clean_text:
                        clean_text = re_ext.clean_text
                        ctx.transient_texts[cand_id] = clean_text
                        ctx.archive_records.append(
                            {
                                "kind": "extracted_page",
                                "candidateId": cand_id,
                                "sourceId": cand.get("sourceId"),
                                "url": cand.get("url"),
                                "httpStatus": re_ext.http_status,
                                "contentHash": re_ext.content_hash,
                                "sizeBytes": re_ext.size_bytes,
                                "extractor": re_ext.extractor,
                                "text": re_ext.clean_text[:8000],
                            }
                        )
                    else:
                        excerpts = (cand.get("extractMeta") or {}).get("excerpts") or []
                        joined = "\n".join(
                            str(ex.get("text") or "") for ex in excerpts if isinstance(ex, dict)
                        )
                        clean_text = joined if joined else None

                safety = cand.get("classificationSafety") or {}
                raw_inj = bool(safety.get("injectionFlagged"))
                decision = verify_free_content(clean_text, raw_injection_flagged=raw_inj)
                verification = {
                    "rule": decision.rule,
                    "reason": decision.reason,
                    "evidence": [ev.to_dict() for ev in decision.evidence],
                }
                updated = Candidate.model_validate(
                    {
                        **cand,
                        "state": decision.verdict,
                        "verification": verification,
                        "lastError": decision.reason if decision.verdict != "APPROVED" else None,
                        "lease": None,
                        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                updates.append({"id": cand_id, "ok": True, "doc": updated})
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                err_code = f"verify_exc:{type(exc).__name__}"
                updates.append(
                    {
                        "id": cand_id,
                        "ok": False,
                        "error": err_code,
                        "doc": migrate_candidate(
                            {
                                **cand,
                                "state": "FAILED" if retries >= MAX_RETRIES else "CLASSIFIED",
                                "retries": retries,
                                "lastError": err_code,
                                "lease": None,
                            },
                            now=ctx.now,
                        ).doc,
                    }
                )
        return {"updates": updates}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        for entry in outcomes["updates"]:
            stats.processed += 1
            cand_id = str(entry["id"])
            ctx.touched_candidate_ids.add(cand_id)
            if entry["ok"]:
                stats.succeeded += 1
                if cand_id in ctx.tavily_candidate_ids:
                    ctx.discovery_funnel["verified"] += 1
                    st = str(entry["doc"].get("state") or "")
                    if st == "APPROVED":
                        ctx.discovery_funnel["approved"] += 1
                    elif st == "REJECTED":
                        ctx.discovery_funnel["rejected"] += 1
                    elif st == "QUARANTINED":
                        ctx.discovery_funnel["quarantined"] += 1
            else:
                stats.failed += 1
                stats.errors.append(f"{cand_id[:12]}:{entry['error']}")
            ctx.quota.queue_set(
                ctx.quota.db.collection("candidates").document(entry["id"]),
                entry["doc"],
            )
        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class EnrichPromoteStage(Stage):
    """Stage 3 (P2): Score, check link health, compute lifecycle, and upsert opportunities."""

    name = "promote"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        return _select_ready_candidates(ctx, "APPROVED")

    def _next_link_health(
        self, url: str, prev: dict[str, Any] | None, ctx: PipelineContext
    ) -> dict[str, Any]:
        now_iso = iso_utc(ctx.now)
        if prev:
            prev_checked = parse_iso_datetime(str(prev.get("checkedAt") or ""))
            if prev_checked and (ctx.now - prev_checked) < LINK_RECHECK_INTERVAL:
                return prev

        probe = check_link_health(url, transport=ctx.transport)
        if probe.ok:
            return {
                "status": "ok",
                "consecutiveFailures": 0,
                "httpStatus": probe.http_status,
                "checkedAt": now_iso,
            }

        prev_failures = int((prev or {}).get("consecutiveFailures") or 0)
        # Increment at most once per calendar day per ARCHITECTURE.md 7.6
        same_day = False
        if prev and prev.get("checkedAt"):
            prev_dt = parse_iso_datetime(str(prev["checkedAt"]))
            if prev_dt and prev_dt.date() == ctx.now.date() and prev.get("status") != "ok":
                same_day = True
        failures = prev_failures if same_day else prev_failures + 1
        status = "broken" if failures >= 3 else "degraded"
        return {
            "status": status,
            "consecutiveFailures": failures,
            "httpStatus": probe.http_status,
            "checkedAt": now_iso,
        }

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        ordered_items = _order_by_source_priority(ctx, items)
        sources_map = ctx.load_sources()
        existing_opps = ctx.load_opportunities()
        now_iso = iso_utc(ctx.now)

        cand_updates: list[dict[str, Any]] = []
        opp_upserts: dict[str, dict[str, Any]] = {}
        opp_refresh_processed = 0
        opp_refresh_succeeded = 0
        opp_refresh_failed = 0
        opp_refresh_errors: list[str] = []

        for cand in ordered_items:
            cand_id = str(cand["id"])
            try:
                cls = cand["classification"]
                ver = cand["verification"]
                opp_id = str(cand.get("promotedOppId") or cand_id)
                if opp_id in opp_upserts:
                    cand_updates.append(
                        {
                            "id": cand_id,
                            "ok": True,
                            "doc": {
                                **cand,
                                "state": "PROMOTED",
                                "promotedOppId": opp_id,
                                "lease": None,
                                "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                            },
                        }
                    )
                    continue
                existing_opp = existing_opps.get(opp_id)
                canonical_url = (
                    str(existing_opp["url"])
                    if (cand_id != opp_id and existing_opp)
                    else str(cand["url"])
                )
                source_type = str((sources_map.get(cand["sourceId"]) or {}).get("type", "rss"))

                deadline = cls.get("deadline")
                lifecycle = compute_lifecycle(deadline, now=ctx.now)
                link_health = self._next_link_health(
                    canonical_url,
                    (existing_opp or {}).get("linkHealth"),
                    ctx,
                )
                is_direct = ver.get("rule") == "direct_structured_source"
                raw_evidence = [] if is_direct else list(ver.get("evidence") or [])
                candidate_vf = {
                    "state": "verified" if (not is_direct and raw_evidence) else "unverified",
                    "evidence": raw_evidence,
                    "checkedAt": now_iso,
                    "reason": ver.get("reason") or "direct_collector_unverified",
                }
                if not can_claim_verified_free(candidate_vf):
                    candidate_vf = {
                        "state": "unverified",
                        "evidence": [],
                        "checkedAt": now_iso,
                        "reason": str(ver.get("reason") or "direct_collector_unverified"),
                    }
                opp_kind = str(cls.get("opportunityKind") or "opportunity")
                score, breakdown, priority = compute_score(
                    category=cls["category"],
                    provider=cls["provider"],
                    deadline_iso=deadline,
                    summary=str(cls.get("summary") or cls["title"]),
                    tags=list(cls.get("tags") or []),
                    evidence_count=len(candidate_vf["evidence"]),
                    source_type=source_type,
                    source_score_hint=cand.get("sourceScoreHint"),
                    now=ctx.now,
                )
                # PublishStage owns setting published=True; preserve existing flag until Publish.
                prior_published = bool((existing_opp or {}).get("published", False))
                quality_status = str((existing_opp or {}).get("qualityStatus") or "approved")
                opp_doc = Opportunity.model_validate(
                    {
                        "oppId": opp_id,
                        "title": cls["title"],
                        "summary": str(cls.get("summary") or cls["title"])[:2000],
                        "category": cls["category"],
                        "opportunityKind": opp_kind,
                        "provider": cls["provider"],
                        "url": canonical_url,
                        "tags": list(cls.get("tags") or []),
                        "deadline": deadline,
                        "lifecycle": lifecycle,
                        "published": prior_published,
                        "verifiedFree": candidate_vf,
                        "score": score,
                        "scoreBreakdown": breakdown,
                        "priorityLabel": priority,
                        "qualityStatus": quality_status,
                        "linkHealth": link_health,
                        "sourceId": cand.get("sourceId"),
                        "lastReverifiedAt": (
                            (existing_opp or {}).get("lastReverifiedAt")
                            or (now_iso if candidate_vf["state"] == "verified" else None)
                        ),
                        "demotionReason": (existing_opp or {}).get("demotionReason"),
                        "reviewOverride": (existing_opp or {}).get("reviewOverride"),
                        "rawRef": cand.get("rawRef") or (existing_opp or {}).get("rawRef"),
                        "createdAt": (existing_opp or {}).get("createdAt") or now_iso,
                        "lastSeenAt": now_iso,
                        "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")

                opp_upserts[opp_id] = opp_doc
                ctx.touched_opp_ids.add(opp_id)
                ctx.touched_candidate_ids.add(cand_id)
                cand_updates.append(
                    {
                        "id": cand_id,
                        "ok": True,
                        "doc": {
                            **cand,
                            "state": "PROMOTED",
                            "promotedOppId": opp_id,
                            "lease": None,
                            "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
                        },
                    }
                )
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                err_code = f"promote_err:{type(exc).__name__}"
                cand_updates.append(
                    {
                        "id": cand_id,
                        "ok": False,
                        "error": err_code,
                        "doc": migrate_candidate(
                            {
                                **cand,
                                "state": "FAILED" if retries >= MAX_RETRIES else "APPROVED",
                                "retries": retries,
                                "lastError": err_code,
                                "lease": None,
                            },
                            now=ctx.now,
                        ).doc,
                    }
                )

        # Refresh lifecycle/linkHealth & flush any v1->v2 migrated existing opportunities safely.
        for opp_id, opp in list(existing_opps.items()):
            if opp_id in opp_upserts:
                continue
            opp_refresh_processed += 1
            try:
                new_lifecycle = compute_lifecycle(opp.get("deadline"), now=ctx.now)
                new_link = self._next_link_health(str(opp["url"]), opp.get("linkHealth"), ctx)
                was_migrated = opp_id in ctx.migrated_opportunities_ids
                if (
                    was_migrated
                    or new_lifecycle != opp.get("lifecycle")
                    or new_link != opp.get("linkHealth")
                ):
                    migrated_next = migrate_opportunity(
                        {
                            **opp,
                            "lifecycle": new_lifecycle,
                            "linkHealth": new_link,
                        },
                        now=ctx.now,
                    )
                    opp_upserts[opp_id] = migrated_next.doc
                    quarantine_reasons = ctx.migrated_quarantined.pop(opp_id, ())
                    if migrated_next.quarantined or quarantine_reasons:
                        opp_refresh_failed += 1
                        code = (quarantine_reasons or migrated_next.reasons or ("quarantined",))[0]
                        opp_refresh_errors.append(f"{opp_id[:12]}:{code}")
                    else:
                        opp_refresh_succeeded += 1
                else:
                    opp_refresh_succeeded += 1
            except Exception as exc:
                opp_refresh_failed += 1
                opp_refresh_errors.append(f"{opp_id[:12]}:{type(exc).__name__}")
                quarantined_doc = migrate_opportunity(
                    {**opp, "qualityStatus": "quarantined", "published": False},
                    now=ctx.now,
                ).doc
                opp_upserts[opp_id] = quarantined_doc

        return {
            "cand_updates": cand_updates,
            "opp_upserts": opp_upserts,
            "opp_refresh_processed": opp_refresh_processed,
            "opp_refresh_succeeded": opp_refresh_succeeded,
            "opp_refresh_failed": opp_refresh_failed,
            "opp_refresh_errors": opp_refresh_errors,
        }

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats(
            processed=int(outcomes.get("opp_refresh_processed", 0)),
            succeeded=int(outcomes.get("opp_refresh_succeeded", 0)),
            failed=int(outcomes.get("opp_refresh_failed", 0)),
            errors=list(outcomes.get("opp_refresh_errors", [])),
        )
        opp_upserts: dict[str, dict[str, Any]] = outcomes["opp_upserts"]
        cand_updates: list[dict[str, Any]] = outcomes["cand_updates"]

        existing_opps = ctx.load_opportunities()
        for opp_id, opp_doc in opp_upserts.items():
            existing_opps[opp_id] = opp_doc
            ctx.quota.queue_set(
                ctx.quota.db.collection("opportunities").document(opp_id),
                opp_doc,
            )

        for entry in cand_updates:
            stats.processed += 1
            if entry["ok"]:
                stats.succeeded += 1
            else:
                stats.failed += 1
                stats.errors.append(f"{entry['id'][:12]}:{entry['error']}")
            ctx.quota.queue_set(
                ctx.quota.db.collection("candidates").document(entry["id"]),
                entry["doc"],
            )

        day_key = ctx.now.astimezone(UTC).strftime("%Y-%m-%d")
        for delta in ctx.source_health_deltas:
            src_id = str(delta["sourceId"])
            health_ref = (
                ctx.quota.db.collection("sources")
                .document(src_id)
                .collection("health")
                .document(day_key)
            )
            ctx.quota.queue_set(health_ref, delta)

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


class RawArchiveStage(Stage):
    """Stage 8 (P3): Push gzipped JSONL run payloads to cyberscout-data and attach rawRef."""

    name = "archive"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        if not ctx.archive_records:
            return []
        return [{"run_id": ctx.run_id}]

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        if not items:
            result = RawArchiveResult(status="skipped", error_code="no_records_to_archive")
            ctx.raw_archive_result = result
            return {"result": result}

        result = push_raw_archive(
            run_id=ctx.run_id,
            records=ctx.archive_records,
            data_repo=ctx.config.data_repo,
            data_token=ctx.data_repo_token,
            now=ctx.now,
            max_compressed_bytes=ctx.config.data_repo_max_compressed_bytes,
            retry_attempts=ctx.config.data_repo_retry_attempts,
            transport=ctx.transport,
        )
        ctx.raw_archive_result = result
        if result.status == "failed":
            ctx.logger.warning(
                "raw_archive_failed",
                extra={
                    "run_id": ctx.run_id,
                    "stage": self.name,
                    "status": result.error_code,
                    "counts": {"compressed_bytes": result.compressed_bytes},
                },
            )
        else:
            ctx.logger.info(
                "raw_archive_finished",
                extra={
                    "run_id": ctx.run_id,
                    "stage": self.name,
                    "status": result.status,
                    "counts": {"compressed_bytes": result.compressed_bytes},
                },
            )
        return {"result": result}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        result: RawArchiveResult = outcomes["result"]
        if result.status == "skipped":
            reason = result.error_code or "no_records_to_archive"
            stats = StageStats(processed=1, skipped=1, reason_codes={reason: 1})
        elif result.status == "archived":
            stats = StageStats(processed=1, succeeded=1, reason_codes={"ok": 1})
        else:
            reason = result.error_code or "archive_error"
            stats = StageStats(
                processed=1,
                failed=1,
                errors=[reason],
                reason_codes={reason: 1},
            )

        raw_ref = result.to_raw_ref()
        if raw_ref is not None:
            opps_cache = ctx.load_opportunities()
            for opp_id in ctx.touched_opp_ids:
                if opp_id in opps_cache and opps_cache[opp_id].get("rawRef") != raw_ref:
                    updated = {**opps_cache[opp_id], "rawRef": raw_ref}
                    opps_cache[opp_id] = updated
                    ctx.quota.queue_set(
                        ctx.quota.db.collection("opportunities").document(opp_id),
                        updated,
                    )
            for cand_id in ctx.touched_candidate_ids:
                ctx.quota.queue_update(
                    ctx.quota.db.collection("candidates").document(cand_id),
                    {"rawRef": raw_ref},
                )
            ctx.quota.flush()
        return stats


class PublishStage(Stage):
    """Stage 4 (P2): Set published flag, shard default vs resource feeds, bump feed_version."""

    name = "publish"

    def select(self, ctx: PipelineContext) -> list[dict[str, Any]]:
        return list(ctx.load_opportunities().values())

    @staticmethod
    def _shard_list(items: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        shards = [
            items[i : i + SNAPSHOT_SHARD_SIZE] for i in range(0, len(items), SNAPSHOT_SHARD_SIZE)
        ]
        return shards or [[]]

    @staticmethod
    def _assert_clean_for_snapshot(opp: dict[str, Any], summary: dict[str, Any]) -> None:
        vf = opp.get("verifiedFree") or {}
        vf_state = str(vf.get("state") or "")
        snap_state = str(summary.get("verifiedFreeState") or "")
        if vf_state == "verified_free" or snap_state == "verified_free":
            raise ValueError("legacy_verified_free_prohibited")
        if vf_state == "verified" and not can_claim_verified_free(vf):
            raise ValueError("unevidenced_verified_prohibited")
        if snap_state == "verified" and not can_claim_verified_free(vf):
            raise ValueError("unevidenced_snapshot_verified_prohibited")

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        visibility_updates: list[dict[str, Any]] = []
        default_summaries: list[dict[str, Any]] = []
        resource_summaries: list[dict[str, Any]] = []
        processed = 0
        succeeded = 0
        failed = 0
        errors: list[str] = []

        for raw in items:
            processed += 1
            opp_id = str((raw or {}).get("oppId") or "unknown")
            try:
                mig = migrate_opportunity(raw, now=ctx.now)
                opp = dict(mig.doc)
                if mig.quarantined:
                    failed += 1
                    errors.append(
                        f"{opp_id[:12]}:{mig.reasons[0] if mig.reasons else 'quarantined'}"
                    )
                    if mig.changed or bool(raw.get("published")):
                        visibility_updates.append(opp)
                    continue

                eligible = (
                    opp.get("qualityStatus") == "approved"
                    and opp.get("lifecycle") in {"active", "closing_soon"}
                    and (opp.get("linkHealth") or {}).get("status") != "broken"
                )
                desired_published = bool(eligible)
                if desired_published:
                    summary = to_snapshot_summary(opp)
                    self._assert_clean_for_snapshot(opp, summary)
                    is_res = (
                        summary["category"] == "resource"
                        or summary["opportunityKind"] == "resource"
                    )
                    if is_res:
                        resource_summaries.append(summary)
                    else:
                        default_summaries.append(summary)
                if bool(opp.get("published")) != desired_published or mig.changed:
                    opp["published"] = desired_published
                    visibility_updates.append(opp)
                succeeded += 1
            except Exception as exc:
                failed += 1
                errors.append(f"{opp_id[:12]}:{type(exc).__name__}")
                quarantined_doc = migrate_opportunity(
                    {**(raw or {}), "qualityStatus": "quarantined", "published": False},
                    now=ctx.now,
                ).doc
                visibility_updates.append(quarantined_doc)

        default_summaries.sort(key=lambda x: (-float(x["score"]), str(x["oppId"])))
        resource_summaries.sort(key=lambda x: (-float(x["score"]), str(x["oppId"])))
        feed_hash = hashlib.sha256(
            json.dumps(
                {"default": default_summaries, "resources": resource_summaries},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        return {
            "visibility_updates": visibility_updates,
            "default_shards": self._shard_list(default_summaries),
            "resource_shards": self._shard_list(resource_summaries),
            "default_total": len(default_summaries),
            "resources_total": len(resource_summaries),
            "feed_hash": feed_hash,
            "processed": processed,
            "succeeded": succeeded,
            "failed": failed,
            "errors": errors,
        }

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats(
            processed=int(outcomes.get("processed", 0)),
            succeeded=int(outcomes.get("succeeded", 0)),
            failed=int(outcomes.get("failed", 0)),
            errors=list(outcomes.get("errors", [])),
        )
        now_iso = iso_utc(ctx.now)
        visibility_updates: list[dict[str, Any]] = outcomes["visibility_updates"]
        default_shards: list[list[dict[str, Any]]] = outcomes["default_shards"]
        resource_shards: list[list[dict[str, Any]]] = outcomes["resource_shards"]
        default_total: int = outcomes["default_total"]
        resources_total: int = outcomes["resources_total"]
        feed_hash: str = outcomes["feed_hash"]

        opps_cache = ctx.load_opportunities()
        for opp in visibility_updates:
            opps_cache[opp["oppId"]] = opp
            ctx.quota.queue_set(
                ctx.quota.db.collection("opportunities").document(opp["oppId"]),
                opp,
            )

        version_ref = ctx.quota.db.collection("meta").document("feed_version")
        meta_snap_ref = ctx.quota.db.collection("feed_snapshots").document("meta")
        version_snap = ctx.quota.get_doc(version_ref)
        snapshot_meta = ctx.quota.get_doc(meta_snap_ref)

        snap_meta_dict = snapshot_meta.to_dict() or {}
        prev_version = int((version_snap.to_dict() or {}).get("version", 0))
        prev_hash = str(snap_meta_dict.get("feedHash", ""))
        prev_shards = int(snap_meta_dict.get("shardCount", 0))
        prev_res_shards = int(snap_meta_dict.get("resourcesShardCount", 0))
        prev_schema = int(snap_meta_dict.get("schemaVersion", 1))

        feed_changed = (
            feed_hash != prev_hash
            or not version_snap.exists
            or prev_schema < CURRENT_OPPORTUNITY_SCHEMA_VERSION
            or len(visibility_updates) > 0
        )
        if feed_changed:
            next_version = prev_version + 1
            for prefix, shard_list, prev_count in (
                ("shard_", default_shards, prev_shards),
                ("resources_shard_", resource_shards, prev_res_shards),
            ):
                for idx, items in enumerate(shard_list):
                    shard_ref = ctx.quota.db.collection("feed_snapshots").document(f"{prefix}{idx}")
                    ctx.quota.queue_set(
                        shard_ref,
                        {
                            "shardIndex": idx,
                            "version": next_version,
                            "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                            "count": len(items),
                            "items": items,
                            "updatedAt": now_iso,
                        },
                    )
                for obsolete_idx in range(len(shard_list), prev_count):
                    ctx.quota.queue_delete(
                        ctx.quota.db.collection("feed_snapshots").document(
                            f"{prefix}{obsolete_idx}"
                        )
                    )

            ctx.quota.queue_set(
                meta_snap_ref,
                {
                    "total": default_total,
                    "shardCount": len(default_shards),
                    "resourcesTotal": resources_total,
                    "resourcesShardCount": len(resource_shards),
                    "feedHash": feed_hash,
                    "version": next_version,
                    "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                    "updatedAt": now_iso,
                },
            )
            ctx.quota.queue_set(
                version_ref,
                {
                    "version": next_version,
                    "totalPublished": default_total,
                    "resourcesPublished": resources_total,
                    "feedHash": feed_hash,
                    "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                    "updatedAt": now_iso,
                },
            )

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


STAGE_REGISTRY: tuple[type[Stage], ...] = (
    TavilyDiscoverStage,
    ExtractStage,
    ClassifyStage,
    DirectCollectStage,
    NormalizeDedupeStage,
    VerifyStage,
    EnrichPromoteStage,
    RawArchiveStage,
    PublishStage,
)
