"""Pipeline runner orchestrating stages, crash-safe state updates, quota, and audit."""

from __future__ import annotations

import logging
import os
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from google.cloud import firestore

from packages.schemas.generated.python import PipelineRun
from workers.pipeline.classify import ProviderRateLimiter, check_gemini_model_available
from workers.pipeline.collectors import (
    DEFAULT_SEED_SOURCES,
    DEPRECATED_GITHUB_SEARCH_URL,
    load_seed_rss_sources,
)
from workers.pipeline.config import AiPipelineConfig, load_ai_pipeline_config
from workers.pipeline.stages import (
    STAGE_REGISTRY,
    PipelineContext,
    Stage,
    StageStats,
    iso_utc,
)
from workers.shared.audit import append_audit_entry
from workers.shared.http_client import HttpTransport
from workers.shared.logging_utils import configure_worker_logger
from workers.shared.migrations import CURRENT_RUN_SCHEMA_VERSION
from workers.shared.quota import (
    DEFAULT_MAX_RUN_READS,
    DEFAULT_MAX_RUN_WRITES,
    QuotaSession,
)

DEFAULT_FAILURE_RATE_THRESHOLD = 0.20


@dataclass(frozen=True)
class PipelineResult:
    """Summary returned by a completed pipeline run (counts and IDs only)."""

    run_id: str
    status: str
    stages: dict[str, dict[str, Any]]
    reads: int
    writes: int
    batched_commits: int
    failure_rate: float = 0.0
    infra_failed: bool = False
    raw_archive: dict[str, Any] | None = None
    ai_budgets: dict[str, int] | None = None
    discovery_domains: list[str] | None = None
    ai_providers: dict[str, dict[str, int]] | None = None
    carry_over: dict[str, Any] | None = None
    discovery_funnel: dict[str, int] | None = None


def sync_seed_rss_sources(
    db: firestore.Client,
    quota: QuotaSession | None = None,
    seed_path: Path | None = None,
) -> int:
    """Sync enabled RSS entries from feeds.seed.json and fix deprecated GitHub seed query."""
    seed_feeds = load_seed_rss_sources(seed_path)
    added = 0
    if quota is not None:
        existing_snaps = quota.stream_collection(db.collection("sources"))
        existing_map = {s.id: (s.to_dict() or {}) for s in existing_snaps}
        legacy_gh = existing_map.get("github-cyber-opps")
        if (
            legacy_gh
            and legacy_gh.get("enabled")
            and str(legacy_gh.get("feedUrl") or "") == DEPRECATED_GITHUB_SEARCH_URL
        ):
            quota.queue_update(
                db.collection("sources").document("github-cyber-opps"),
                {"enabled": False, "lastError": "deprecated_query_replaced"},
            )
            for src in DEFAULT_SEED_SOURCES:
                if src["type"] == "github" and src["id"] not in existing_map:
                    quota.queue_set(db.collection("sources").document(str(src["id"])), dict(src))
                    added += 1
        for src in seed_feeds:
            if src["id"] not in existing_map:
                quota.queue_set(db.collection("sources").document(str(src["id"])), src)
                added += 1
        if added or (
            legacy_gh
            and legacy_gh.get("enabled")
            and str(legacy_gh.get("feedUrl") or "") == DEPRECATED_GITHUB_SEARCH_URL
        ):
            quota.flush()
        return added

    existing_ids = {s.id for s in db.collection("sources").stream()}
    batch = db.batch()
    for src in seed_feeds:
        if src["id"] not in existing_ids:
            batch.set(db.collection("sources").document(str(src["id"])), src)
            added += 1
    if added:
        batch.commit()
    return added


def seed_default_sources_if_empty(
    db: firestore.Client,
    quota: QuotaSession | None = None,
    seed_path: Path | None = None,
) -> int:
    """Seed initial P2 direct sources plus any feeds in feeds.seed.json when empty."""
    combined = [*DEFAULT_SEED_SOURCES, *load_seed_rss_sources(seed_path)]
    if quota is not None:
        existing = quota.stream_collection(db.collection("sources"))
        if existing:
            sync_seed_rss_sources(db, quota=quota, seed_path=seed_path)
            return 0
        for src in combined:
            quota.queue_set(db.collection("sources").document(str(src["id"])), dict(src))
        quota.flush()
        return len(combined)

    existing_raw = list(db.collection("sources").limit(1).stream())
    if existing_raw:
        return 0
    batch = db.batch()
    for src in combined:
        batch.set(db.collection("sources").document(str(src["id"])), dict(src))
    batch.commit()
    return len(combined)


def _compute_max_failure_rate(stage_dicts: dict[str, dict[str, Any]]) -> float:
    rates: list[float] = []
    for s in stage_dicts.values():
        processed = int(s.get("processed", 0))
        skipped = int(s.get("skipped", 0))
        failed = int(s.get("failed", 0))
        effective_attempts = max(0, processed - skipped)
        if effective_attempts > 0:
            rates.append(float(failed) / float(effective_attempts))
        elif failed > 0:
            rates.append(1.0)
    return round(max(rates, default=0.0), 4)


def run_pipeline(
    db: firestore.Client,
    *,
    trigger: str = "cron",
    stages: Sequence[type[Stage]] = STAGE_REGISTRY,
    transport: HttpTransport | None = None,
    config: AiPipelineConfig | None = None,
    github_token: str | None = None,
    tavily_api_key: str | None = None,
    firecrawl_api_key: str | None = None,
    groq_api_key: str | None = None,
    gemini_api_key: str | None = None,
    data_repo_token: str | None = None,
    max_reads: int | None = None,
    max_writes: int | None = None,
    failure_rate_threshold: float | None = None,
    now: datetime | None = None,
    logger: logging.Logger | None = None,
    on_before_batch_commit: Callable[[str], None] | None = None,
    on_after_stage: Callable[[str], None] | None = None,
    seed_defaults: bool = False,
    seed_path: Path | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> PipelineResult:
    """Execute the discovery pipeline stages with bounded Spark quota and crash resume."""
    active_config = config or load_ai_pipeline_config(os.environ)
    eff_max_reads = (
        max_reads if max_reads is not None else active_config.max_reads or DEFAULT_MAX_RUN_READS
    )
    eff_max_writes = (
        max_writes if max_writes is not None else active_config.max_writes or DEFAULT_MAX_RUN_WRITES
    )
    del failure_rate_threshold
    current_time = now or datetime.now(UTC)
    run_id = f"{current_time.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    worker_log = logger or configure_worker_logger()
    quota = QuotaSession(db, max_reads=eff_max_reads, max_writes=eff_max_writes)
    resolved_gh = (
        github_token if github_token is not None else os.environ.get("GITHUB_TOKEN", "")
    ) or None
    resolved_tavily = (
        tavily_api_key if tavily_api_key is not None else os.environ.get("TAVILY_API_KEY", "")
    ) or None
    resolved_firecrawl = (
        firecrawl_api_key
        if firecrawl_api_key is not None
        else os.environ.get("FIRECRAWL_API_KEY", "")
    ) or None
    resolved_groq = (
        groq_api_key if groq_api_key is not None else os.environ.get("GROQ_API_KEY", "")
    ) or None
    resolved_gemini = (
        gemini_api_key if gemini_api_key is not None else os.environ.get("GEMINI_API_KEY", "")
    ) or None
    resolved_data_tok = (
        data_repo_token if data_repo_token is not None else os.environ.get("DATA_REPO_TOKEN", "")
    ) or None

    if seed_defaults:
        seed_default_sources_if_empty(db, quota=quota, seed_path=seed_path)
    else:
        sync_seed_rss_sources(db, quota=quota, seed_path=seed_path)

    run_ref = db.collection("runs").document(run_id)
    started_iso = iso_utc(current_time)
    stage_dicts: dict[str, dict[str, Any]] = {}
    ctx: PipelineContext | None = None

    def _persist_run(status: str, *, finished: bool = False) -> None:
        raw_archive_dict = (
            ctx.raw_archive_result.to_run_dict()
            if (ctx is not None and ctx.raw_archive_result is not None)
            else None
        )
        ai_budgets_dict = dict(ctx.ai_budgets) if ctx is not None else None
        ai_providers_dict = dict(ctx.get_rate_limiter().telemetry) if ctx is not None else None
        carry_over_dict = (
            {
                "carriedOverFromEarlierRuns": ctx.carried_over_from_earlier_runs,
                "deferredThisRun": ctx.deferred_this_run,
                "candidateStates": dict(ctx.candidate_states_snapshot),
            }
            if ctx is not None
            else None
        )
        funnel_dict = dict(ctx.discovery_funnel) if ctx is not None else None
        model = PipelineRun.model_validate(
            {
                "id": run_id,
                "trigger": trigger,
                "startedAt": started_iso,
                "finishedAt": iso_utc() if finished else None,
                "stages": stage_dicts,
                "status": status,
                "quota": quota.to_summary(),
                "rawArchive": raw_archive_dict,
                "aiBudgets": ai_budgets_dict,
                "aiProviders": ai_providers_dict,
                "discoveryDomains": list(ctx.discovery_domains) if ctx is not None else [],
                "carryOver": carry_over_dict,
                "discoveryFunnel": funnel_dict,
                "schemaVersion": CURRENT_RUN_SCHEMA_VERSION,
            }
        )
        quota.queue_set(run_ref, model.model_dump(mode="json"))
        quota.flush()

    _persist_run("running", finished=False)
    worker_log.info(
        "pipeline_started",
        extra={"run_id": run_id, "status": "running", "counts": {"trigger": trigger}},
    )

    limiter = ProviderRateLimiter(
        active_config,
        sleep_fn=sleep_fn or time.sleep,
    )
    ctx = PipelineContext(
        run_id=run_id,
        quota=quota,
        logger=worker_log,
        config=active_config,
        transport=transport,
        github_token=resolved_gh,
        tavily_api_key=resolved_tavily,
        firecrawl_api_key=resolved_firecrawl,
        groq_api_key=resolved_groq,
        gemini_api_key=resolved_gemini,
        data_repo_token=resolved_data_tok,
        now=current_time,
        on_before_batch_commit=on_before_batch_commit,
        ai_rate_limiter=limiter,
    )
    if resolved_gemini and active_config.ai_provider_startup_check:
        preflight = check_gemini_model_available(
            config=active_config,
            api_key=resolved_gemini,
            transport=transport,
        )
        if not preflight.ok:
            limiter.gemini_disabled_reason = preflight.detail_code
            limiter.telemetry["gemini"]["configErrors"] += 1
            ctx.provider_config_error = True
            ctx.provider_config_errors.append(f"gemini_startup:{preflight.detail_code}")
            worker_log.error(
                "provider_startup_check_failed",
                extra={
                    "run_id": run_id,
                    "status": preflight.reason_code,
                    "counts": {
                        "provider": "gemini",
                        "model": preflight.model,
                        "detail": preflight.detail_code,
                        "http_status": preflight.http_status or 0,
                        "available_count": preflight.available_count,
                        "sample_models": list(preflight.sample_models),
                    },
                },
            )

    any_stage_failed = False
    completed_count = 0

    try:
        for stage_cls in stages:
            stage = stage_cls()
            t0 = time.monotonic_ns()
            selected = stage.select(ctx)
            outcomes = stage.process(ctx, selected)
            stats: StageStats = stage.commit(ctx, outcomes)
            stats.duration_ms = max(0, int((time.monotonic_ns() - t0) / 1_000_000))
            stage_dicts[stage.name] = stats.to_dict()
            completed_count += 1
            if stats.failed > 0:
                any_stage_failed = True

            _persist_run("running", finished=False)
            worker_log.info(
                "stage_completed",
                extra={
                    "run_id": run_id,
                    "stage": stage.name,
                    "duration_ms": stats.duration_ms,
                    "counts": {
                        "processed": stats.processed,
                        "succeeded": stats.succeeded,
                        "skipped": stats.skipped,
                        "failed": stats.failed,
                        "reason_codes": dict(sorted(stats.reason_codes.items())),
                        "reads": quota.reads,
                        "writes": quota.writes,
                    },
                },
            )
            if on_after_stage:
                on_after_stage(stage.name)
    except Exception as exc:
        fail_status = "failed"
        try:
            append_audit_entry(
                db,
                actor="worker:pipeline",
                action="pipeline.run",
                target=f"runs/{run_id}",
                outcome="failure",
                metadata={
                    "status": fail_status,
                    "completedStages": completed_count,
                    "errorType": type(exc).__name__,
                },
            )
            quota.record_reads(1)
            quota.writes += 2
            _persist_run(fail_status, finished=True)
        except Exception as persist_exc:
            worker_log.warning(
                "pipeline_failure_persist_skipped",
                extra={"run_id": run_id, "status": type(persist_exc).__name__},
            )
        worker_log.error(
            "pipeline_failed",
            extra={
                "run_id": run_id,
                "status": fail_status,
                "counts": {
                    "completed_stages": completed_count,
                    "reads": quota.reads,
                    "writes": quota.writes,
                },
            },
        )
        raise

    failure_rate = _compute_max_failure_rate(stage_dicts)
    if ctx.provider_config_error or any(
        int(s.get("reasonCodes", {}).get("provider_config_error", 0)) > 0
        for s in stage_dicts.values()
    ):
        final_status = "completed_with_provider_errors"
    elif any_stage_failed:
        final_status = "completed_with_errors"
    else:
        final_status = "completed"
    append_audit_entry(
        db,
        actor="worker:pipeline",
        action="pipeline.run",
        target=f"runs/{run_id}",
        outcome="success" if final_status == "completed" else "failure",
        metadata={
            "status": final_status,
            "failureRate": failure_rate,
            "reads": quota.reads,
            "writes": quota.writes,
            "batchedCommits": quota.batched_commits,
        },
    )
    state_counts: dict[str, int] = {
        s: 0
        for s in (
            "DISCOVERED",
            "EXTRACTED",
            "CLASSIFIED",
            "APPROVED",
            "REJECTED",
            "QUARANTINED",
            "PROMOTED",
            "FAILED",
        )
    }
    for cand_snap in quota.stream_collection(db.collection("candidates")):
        st = str((cand_snap.to_dict() or {}).get("state") or "")
        if st:
            state_counts[st] = state_counts.get(st, 0) + 1
    ctx.candidate_states_snapshot = state_counts

    # Count audit read (audit_head/current) and 2 writes (audit_logs/{seq}, audit_head/current).
    quota.record_reads(1)
    quota.writes += 2
    _persist_run(final_status, finished=True)

    carry_over_summary = {
        "carriedOverFromEarlierRuns": ctx.carried_over_from_earlier_runs,
        "deferredThisRun": ctx.deferred_this_run,
        "candidateStates": dict(ctx.candidate_states_snapshot),
    }
    funnel_summary = dict(ctx.discovery_funnel)

    worker_log.info(
        "pipeline_finished",
        extra={
            "run_id": run_id,
            "status": final_status,
            "counts": {
                "failure_rate": failure_rate,
                "discovery_domains": list(ctx.discovery_domains),
                "ai_providers": limiter.telemetry,
                "carry_over": carry_over_summary,
                "discovery_funnel": funnel_summary,
                "reads": quota.reads,
                "writes": quota.writes,
                "batched_commits": quota.batched_commits,
            },
        },
    )
    return PipelineResult(
        run_id=run_id,
        status=final_status,
        stages=stage_dicts,
        reads=quota.reads,
        writes=quota.writes,
        batched_commits=quota.batched_commits,
        failure_rate=failure_rate,
        infra_failed=False,
        raw_archive=(
            ctx.raw_archive_result.to_run_dict() if ctx.raw_archive_result is not None else None
        ),
        ai_budgets=dict(ctx.ai_budgets),
        discovery_domains=list(ctx.discovery_domains),
        ai_providers=dict(limiter.telemetry),
        carry_over=carry_over_summary,
        discovery_funnel=funnel_summary,
    )
