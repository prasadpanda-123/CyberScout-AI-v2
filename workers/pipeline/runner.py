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
from workers.pipeline.collectors import DEFAULT_SEED_SOURCES, load_seed_rss_sources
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
from workers.shared.quota import (
    DEFAULT_MAX_RUN_READS,
    DEFAULT_MAX_RUN_WRITES,
    QuotaSession,
)


@dataclass(frozen=True)
class PipelineResult:
    """Summary returned by a completed pipeline run (counts and IDs only)."""

    run_id: str
    status: str
    stages: dict[str, dict[str, Any]]
    reads: int
    writes: int
    batched_commits: int


def sync_seed_rss_sources(
    db: firestore.Client,
    quota: QuotaSession | None = None,
    seed_path: Path | None = None,
) -> int:
    """Sync enabled RSS entries from feeds.seed.json into Firestore sources when missing."""
    seed_feeds = load_seed_rss_sources(seed_path)
    if not seed_feeds:
        return 0
    added = 0
    if quota is not None:
        existing_ids = {s.id for s in quota.stream_collection(db.collection("sources"))}
        for src in seed_feeds:
            if src["id"] not in existing_ids:
                quota.queue_set(db.collection("sources").document(str(src["id"])), src)
                added += 1
        if added:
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


def run_pipeline(
    db: firestore.Client,
    *,
    trigger: str = "cron",
    stages: Sequence[type[Stage]] = STAGE_REGISTRY,
    transport: HttpTransport | None = None,
    github_token: str | None = None,
    max_reads: int = DEFAULT_MAX_RUN_READS,
    max_writes: int = DEFAULT_MAX_RUN_WRITES,
    now: datetime | None = None,
    logger: logging.Logger | None = None,
    on_before_batch_commit: Callable[[str], None] | None = None,
    on_after_stage: Callable[[str], None] | None = None,
    seed_defaults: bool = False,
    seed_path: Path | None = None,
) -> PipelineResult:
    """Execute the discovery pipeline stages with bounded Spark quota and crash resume."""
    current_time = now or datetime.now(UTC)
    run_id = f"{current_time.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    worker_log = logger or configure_worker_logger()
    quota = QuotaSession(db, max_reads=max_reads, max_writes=max_writes)
    resolved_token = (
        github_token if github_token is not None else os.environ.get("GITHUB_TOKEN", "")
    ) or None

    if seed_defaults:
        seed_default_sources_if_empty(db, quota=quota, seed_path=seed_path)
    else:
        sync_seed_rss_sources(db, quota=quota, seed_path=seed_path)

    run_ref = db.collection("runs").document(run_id)
    started_iso = iso_utc(current_time)
    stage_dicts: dict[str, dict[str, Any]] = {}

    def _persist_run(status: str, *, finished: bool = False) -> None:
        model = PipelineRun.model_validate(
            {
                "id": run_id,
                "trigger": trigger,
                "startedAt": started_iso,
                "finishedAt": iso_utc() if finished else None,
                "stages": stage_dicts,
                "status": status,
                "quota": quota.to_summary(),
                "schemaVersion": 1,
            }
        )
        quota.queue_set(run_ref, model.model_dump(mode="json"))
        quota.flush()

    _persist_run("running", finished=False)
    worker_log.info(
        "pipeline_started",
        extra={"run_id": run_id, "status": "running", "counts": {"trigger": trigger}},
    )

    ctx = PipelineContext(
        run_id=run_id,
        quota=quota,
        logger=worker_log,
        transport=transport,
        github_token=resolved_token,
        now=current_time,
        on_before_batch_commit=on_before_batch_commit,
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
                        "failed": stats.failed,
                        "reads": quota.reads,
                        "writes": quota.writes,
                    },
                },
            )
            if on_after_stage:
                on_after_stage(stage.name)
    except Exception as exc:
        fail_status = "partial" if completed_count > 0 else "failed"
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

    final_status = "partial" if any_stage_failed else "succeeded"
    append_audit_entry(
        db,
        actor="worker:pipeline",
        action="pipeline.run",
        target=f"runs/{run_id}",
        outcome="success" if final_status == "succeeded" else "failure",
        metadata={
            "status": final_status,
            "reads": quota.reads,
            "writes": quota.writes,
            "batchedCommits": quota.batched_commits,
        },
    )
    # Count audit read (audit_head/current) and 2 writes (audit_logs/{seq}, audit_head/current).
    quota.record_reads(1)
    quota.writes += 2
    _persist_run(final_status, finished=True)

    worker_log.info(
        "pipeline_finished",
        extra={
            "run_id": run_id,
            "status": final_status,
            "counts": {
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
    )
