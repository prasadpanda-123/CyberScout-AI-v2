"""14-day Verified-Free re-verification worker with automatic demotion and audit logging."""

from __future__ import annotations

import logging
import os
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter

from packages.schemas.generated.python import Opportunity, PipelineRun
from workers.pipeline.config import AiPipelineConfig, load_ai_pipeline_config
from workers.pipeline.extract import extract_candidate_page
from workers.pipeline.normalize import parse_iso_datetime
from workers.pipeline.stages import PipelineContext, PublishStage, StageStats, iso_utc
from workers.pipeline.verify_free import verify_free_content
from workers.shared.audit import append_audit_entry
from workers.shared.honesty import can_claim_verified_free
from workers.shared.http_client import HttpTransport
from workers.shared.logging_utils import configure_worker_logger
from workers.shared.migrations import (
    CURRENT_OPPORTUNITY_SCHEMA_VERSION,
    CURRENT_RUN_SCHEMA_VERSION,
    migrate_opportunity,
)
from workers.shared.quota import QuotaSession
from workers.shared.raw_archive import push_raw_archive

DEFAULT_REVERIFY_FAILURE_THRESHOLD = 0.20


@dataclass(frozen=True)
class ReverifyResult:
    """Counts and telemetry returned by a 14-day re-verification run."""

    run_id: str
    status: str
    checked: int
    demoted: int
    unchanged: int
    failed: int
    failure_rate: float
    reads: int
    writes: int
    raw_archive: dict[str, Any] | None = None
    infra_failed: bool = False


def _priority_label(total: float) -> str:
    if total >= 80.0:
        return "Critical"
    if total >= 60.0:
        return "High"
    if total >= 35.0:
        return "Medium"
    return "Low"


def _last_checked_dt(opp: Mapping[str, Any]) -> datetime | None:
    raw_ts = (
        opp.get("lastReverifiedAt")
        or (opp.get("verifiedFree") or {}).get("checkedAt")
        or opp.get("lastSeenAt")
    )
    return parse_iso_datetime(str(raw_ts or ""))


def is_due_for_reverify(
    opp: Mapping[str, Any],
    *,
    now: datetime,
    interval_days: int = 14,
) -> bool:
    """Return True if an active published opportunity is due for 14-day re-verification."""
    if opp.get("published") is not True:
        return False
    if opp.get("lifecycle") not in {"active", "closing_soon"}:
        return False
    last_dt = _last_checked_dt(opp)
    if last_dt is None:
        return True
    return (now - last_dt) >= timedelta(days=interval_days)


def resolve_reverify_exit_code(result: ReverifyResult, failure_threshold: float) -> int:
    if result.infra_failed or result.status == "failed":
        return 1
    if result.status == "completed":
        return 0
    if result.status == "completed_with_errors" and result.failure_rate <= failure_threshold:
        return 0
    return 1


def run_reverify(
    db: firestore.Client,
    *,
    trigger: str = "reverify",
    config: AiPipelineConfig | None = None,
    transport: HttpTransport | None = None,
    firecrawl_api_key: str | None = None,
    data_repo_token: str | None = None,
    max_reads: int | None = None,
    max_writes: int | None = None,
    now: datetime | None = None,
    logger: logging.Logger | None = None,
) -> ReverifyResult:
    """Re-fetch active published items due >= 14 days ago and auto-demote on fee changes."""
    active_cfg = config or load_ai_pipeline_config(os.environ)
    eff_reads = max_reads if max_reads is not None else active_cfg.max_reads
    eff_writes = max_writes if max_writes is not None else active_cfg.max_writes
    current_time = now or datetime.now(UTC)
    now_iso = iso_utc(current_time)
    run_id = f"reverify-{current_time.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    worker_log = logger or configure_worker_logger("cyberscout.reverify")
    quota = QuotaSession(db, max_reads=eff_reads, max_writes=eff_writes)

    resolved_fc = (
        firecrawl_api_key
        if firecrawl_api_key is not None
        else os.environ.get("FIRECRAWL_API_KEY", "")
    ) or None
    resolved_data_tok = (
        data_repo_token if data_repo_token is not None else os.environ.get("DATA_REPO_TOKEN", "")
    ) or None

    run_ref = db.collection("runs").document(run_id)
    started_iso = iso_utc(current_time)
    t0 = time.monotonic_ns()

    snaps = quota.stream_collection(
        db.collection("opportunities").where(filter=FieldFilter("published", "==", True))
    )
    migrated: list[dict[str, Any]] = []
    for s in snaps:
        mig = migrate_opportunity(s.to_dict() or {}, now=current_time)
        migrated.append(mig.doc)

    due_items = [
        opp
        for opp in migrated
        if is_due_for_reverify(
            opp, now=current_time, interval_days=active_cfg.reverify_interval_days
        )
    ]
    due_items.sort(
        key=lambda o: (_last_checked_dt(o) or datetime.fromtimestamp(0, tz=UTC), str(o["oppId"]))
    )
    selected = due_items[: active_cfg.reverify_max_items_per_run]

    stats = StageStats()
    demoted_count = 0
    unchanged_count = 0
    snapshots_dirty = False
    firecrawl_used = 0
    archive_records: list[dict[str, Any]] = []
    updated_opps: dict[str, dict[str, Any]] = {}

    for raw_opp in selected:
        opp_id = str(raw_opp["oppId"])
        stats.processed += 1
        try:
            rem_fc = max(0, active_cfg.firecrawl_max_pages_per_run - firecrawl_used)
            ext = extract_candidate_page(
                str(raw_opp["url"]),
                config=active_cfg,
                transport=transport,
                firecrawl_api_key=resolved_fc,
                firecrawl_budget_remaining=rem_fc,
            )
            if ext.used_firecrawl:
                firecrawl_used += 1

            if not ext.ok:
                err_code = ext.error or "reverify_extract_failed"
                # Auto-demote immediately if URL moved onto a ToS-blocked or private/SSRF target.
                if err_code.startswith("unsafe_url:"):
                    reason = f"fee_reverify_unsafe_url:{err_code}"
                    demoted_doc = Opportunity.model_validate(
                        {
                            **raw_opp,
                            "published": False,
                            "qualityStatus": "demoted",
                            "demotionReason": reason[:500],
                            "lastReverifiedAt": now_iso,
                            "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                        }
                    ).model_dump(mode="json")
                    updated_opps[opp_id] = demoted_doc
                    quota.queue_set(db.collection("opportunities").document(opp_id), demoted_doc)
                    demoted_count += 1
                    snapshots_dirty = True
                    stats.succeeded += 1
                    append_audit_entry(
                        db,
                        actor="worker:reverify",
                        action="opportunity.auto_demote",
                        target=f"opportunities/{opp_id}",
                        outcome="success",
                        metadata={"reason": reason},
                    )
                    quota.record_reads(1)
                    quota.writes += 2
                    continue

                stats.failed += 1
                stats.errors.append(f"{opp_id[:12]}:{err_code}")
                continue

            archive_records.append(
                {
                    "kind": "reverify_page",
                    "oppId": opp_id,
                    "url": raw_opp.get("url"),
                    "httpStatus": ext.http_status,
                    "contentHash": ext.content_hash,
                    "sizeBytes": ext.size_bytes,
                    "text": ext.clean_text[:8000],
                }
            )

            decision = verify_free_content(ext.clean_text)
            prev_vf = raw_opp.get("verifiedFree") or {}
            prev_state = str(prev_vf.get("state") or "unverified")
            new_state = decision.vf_state
            ev_list = [ev.to_dict() for ev in decision.evidence]

            should_demote = (prev_state == "verified" and new_state != "verified") or (
                prev_state == "unverified" and new_state in {"paid", "conditional_free"}
            )

            if should_demote:
                demotion_reason = f"fee_state_changed:{prev_state}->{new_state}:{decision.reason}"
                new_vf = {
                    "state": new_state,
                    "evidence": ev_list,
                    "checkedAt": now_iso,
                    "reason": decision.reason,
                }
                sb = dict(raw_opp.get("scoreBreakdown") or {})
                sb["evidenceConfidence"] = 0.0
                new_score = round(sum(float(v) for v in sb.values()), 2)
                updated_doc = Opportunity.model_validate(
                    {
                        **raw_opp,
                        "published": False,
                        "qualityStatus": "demoted",
                        "demotionReason": demotion_reason[:500],
                        "verifiedFree": new_vf,
                        "score": new_score,
                        "scoreBreakdown": sb,
                        "priorityLabel": _priority_label(new_score),
                        "lastReverifiedAt": now_iso,
                        "lastSeenAt": now_iso,
                        "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                updated_opps[opp_id] = updated_doc
                quota.queue_set(db.collection("opportunities").document(opp_id), updated_doc)
                demoted_count += 1
                snapshots_dirty = True
                stats.succeeded += 1
                append_audit_entry(
                    db,
                    actor="worker:reverify",
                    action="opportunity.auto_demote",
                    target=f"opportunities/{opp_id}",
                    outcome="success",
                    metadata={
                        "prevState": prev_state,
                        "newState": new_state,
                        "reason": decision.reason,
                    },
                )
                quota.record_reads(1)
                quota.writes += 2
            else:
                if new_state == "verified" and can_claim_verified_free(
                    {"state": "verified", "evidence": ev_list}
                ):
                    refreshed_vf = {
                        "state": "verified",
                        "evidence": ev_list,
                        "checkedAt": now_iso,
                        "reason": decision.reason,
                    }
                    if prev_state != "verified":
                        snapshots_dirty = True
                else:
                    refreshed_vf = {
                        "state": "unverified",
                        "evidence": [],
                        "checkedAt": now_iso,
                        "reason": str(prev_vf.get("reason") or "direct_collector_unverified"),
                    }
                updated_doc = Opportunity.model_validate(
                    {
                        **raw_opp,
                        "verifiedFree": refreshed_vf,
                        "lastReverifiedAt": now_iso,
                        "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
                    }
                ).model_dump(mode="json")
                updated_opps[opp_id] = updated_doc
                quota.queue_set(db.collection("opportunities").document(opp_id), updated_doc)
                unchanged_count += 1
                stats.succeeded += 1
        except Exception as exc:
            stats.failed += 1
            stats.errors.append(f"{opp_id[:12]}:{type(exc).__name__}")

    quota.flush()

    archive_res = push_raw_archive(
        run_id=run_id,
        records=archive_records,
        data_repo=active_cfg.data_repo,
        data_token=resolved_data_tok,
        now=current_time,
        max_compressed_bytes=active_cfg.data_repo_max_compressed_bytes,
        retry_attempts=active_cfg.data_repo_retry_attempts,
        transport=transport,
    )
    raw_ref = archive_res.to_raw_ref()
    if raw_ref is not None and updated_opps:
        for opp_id, opp_doc in list(updated_opps.items()):
            patched = {**opp_doc, "rawRef": raw_ref}
            updated_opps[opp_id] = patched
            quota.queue_set(db.collection("opportunities").document(opp_id), patched)
        quota.flush()

    if snapshots_dirty:
        pub_ctx = PipelineContext(
            run_id=run_id,
            quota=quota,
            logger=worker_log,
            config=active_cfg,
            transport=transport,
            now=current_time,
        )
        pub_stage = PublishStage()
        all_opps = pub_stage.select(pub_ctx)
        pub_outcomes = pub_stage.process(pub_ctx, all_opps)
        pub_stage.commit(pub_ctx, pub_outcomes)

    stats.duration_ms = max(0, int((time.monotonic_ns() - t0) / 1_000_000))
    failure_rate = (
        round(float(stats.failed) / float(stats.processed), 4) if stats.processed > 0 else 0.0
    )
    status = "completed_with_errors" if stats.failed > 0 else "completed"

    append_audit_entry(
        db,
        actor="worker:reverify",
        action="reverify.run",
        target=f"runs/{run_id}",
        outcome="success" if status == "completed" else "failure",
        metadata={
            "checked": stats.processed,
            "demoted": demoted_count,
            "unchanged": unchanged_count,
            "failed": stats.failed,
            "failureRate": failure_rate,
        },
    )
    quota.record_reads(1)
    quota.writes += 2

    run_doc = PipelineRun.model_validate(
        {
            "id": run_id,
            "trigger": trigger,
            "startedAt": started_iso,
            "finishedAt": iso_utc(),
            "stages": {"reverify": stats.to_dict()},
            "status": status,
            "quota": quota.to_summary(),
            "rawArchive": archive_res.to_run_dict(),
            "schemaVersion": CURRENT_RUN_SCHEMA_VERSION,
        }
    )
    quota.queue_set(run_ref, run_doc.model_dump(mode="json"))
    quota.flush()

    worker_log.info(
        "reverify_finished",
        extra={
            "run_id": run_id,
            "status": status,
            "counts": {
                "checked": stats.processed,
                "demoted": demoted_count,
                "unchanged": unchanged_count,
                "failed": stats.failed,
                "reads": quota.reads,
                "writes": quota.writes,
            },
        },
    )
    return ReverifyResult(
        run_id=run_id,
        status=status,
        checked=stats.processed,
        demoted=demoted_count,
        unchanged=unchanged_count,
        failed=stats.failed,
        failure_rate=failure_rate,
        reads=quota.reads,
        writes=quota.writes,
        raw_archive=archive_res.to_run_dict(),
    )
