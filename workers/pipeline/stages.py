"""Modular pipeline stage registry: Collect, Normalize/Dedupe, Enrich/Promote, Publish."""

from __future__ import annotations

import hashlib
import json
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from google.cloud.firestore_v1.base_query import FieldFilter

from packages.schemas.generated.python import Candidate, Opportunity
from workers.pipeline.collectors import (
    COLLECTOR_ORDER,
    CollectOutcome,
    collect_source,
)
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
from workers.shared.honesty import can_claim_verified_free
from workers.shared.http_client import HttpTransport, check_link_health
from workers.shared.quota import QuotaSession

LEASE_SECONDS = 900  # 15 min per candidate processing lease
MAX_RETRIES = 3
SNAPSHOT_SHARD_SIZE = 200
LINK_RECHECK_INTERVAL = timedelta(hours=24)


def iso_utc(dt: datetime | None = None) -> str:
    target = (dt or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class StageStats:
    processed: int = 0
    succeeded: int = 0
    failed: int = 0
    duration_ms: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "processed": self.processed,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "durationMs": self.duration_ms,
            "errors": self.errors,
        }


@dataclass
class PipelineContext:
    """Shared execution state passed across pipeline stages within one run."""

    run_id: str
    quota: QuotaSession
    logger: logging.Logger
    transport: HttpTransport | None = None
    github_token: str | None = None
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    opportunities_cache: dict[str, dict[str, Any]] | None = None
    sources_cache: dict[str, dict[str, Any]] | None = None
    active_run_holders: dict[str, bool] = field(default_factory=dict)
    on_before_batch_commit: Callable[[str], None] | None = None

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
            self.opportunities_cache = {s.id: (s.to_dict() or {}) for s in snaps}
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
                        "items": len(outcome.items),
                        "not_modified": 1 if outcome.not_modified else 0,
                        "ok": 1 if outcome.ok else 0,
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
        existing_cands: dict[str, dict[str, Any]] = {
            s.id: (s.to_dict() or {}) for s in existing_snaps
        }
        sources_map = ctx.load_sources()
        now_iso = iso_utc(ctx.now)

        for out in source_outcomes:
            stats.processed += 1
            src = dict(sources_map.get(out.source_id, {}))
            src["robotsOk"] = out.robots_ok
            src["robotsCheckedAt"] = now_iso
            src["lastFetchedAt"] = now_iso
            if out.ok:
                src["etag"] = out.etag
                src["lastModified"] = out.last_modified
                src["lastError"] = None
                src["consecutiveFailureDays"] = 0
                src["successRate"] = min(
                    1.0, round(float(src.get("successRate", 1.0)) * 0.8 + 0.2, 3)
                )
                stats.succeeded += 1
            else:
                src["lastError"] = out.error
                src["consecutiveFailureDays"] = int(src.get("consecutiveFailureDays") or 0) + 1
                src["successRate"] = max(0.0, round(float(src.get("successRate", 1.0)) * 0.8, 3))
                stats.failed += 1
                if out.error:
                    stats.errors.append(f"{out.source_id}:{out.error}")
            ctx.quota.queue_set(ctx.quota.db.collection("sources").document(out.source_id), src)

            for item in out.items:
                existing = existing_cands.get(item.candidate_id)
                if existing and existing.get("state") in {
                    "PROMOTED",
                    "APPROVED",
                    "QUARANTINED",
                    "REJECTED",
                    "FAILED",
                } and existing.get("markdownHash") == item.source_hash:
                    # Skip already-triaged unchanged candidates to preserve strict idempotency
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
                        "schemaVersion": 1,
                    }
                )
                dumped = cand_model.model_dump(mode="json")
                existing_cands[item.candidate_id] = dumped
                ctx.quota.queue_set(
                    ctx.quota.db.collection("candidates").document(item.candidate_id),
                    dumped,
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
        data = snap.to_dict() or {}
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

                verdict, fee_reason = assess_direct_source_fee(summary)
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
                        "state": verdict,
                        "classification": {
                            "title": title,
                            "category": category,
                            "opportunityKind": opp_kind,
                            "provider": provider,
                            "deadline": cls.get("deadline"),
                            "summary": summary,
                            "tags": tags,
                        },
                        "verification": verification,
                        "promotedOppId": target_opp_id,
                        "lease": None,
                    }
                ).model_dump(mode="json")
                updates.append({"id": cand_id, "ok": True, "doc": updated})
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                failed_state = "FAILED" if retries >= MAX_RETRIES else str(cand.get("state"))
                updates.append(
                    {
                        "id": cand_id,
                        "ok": False,
                        "error": type(exc).__name__,
                        "doc": {
                            **cand,
                            "state": failed_state,
                            "retries": retries,
                            "lastError": type(exc).__name__,
                            "lease": None,
                        },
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
                        "createdAt": (existing_opp or {}).get("createdAt") or now_iso,
                        "lastSeenAt": now_iso,
                        "schemaVersion": 1,
                    }
                ).model_dump(mode="json")

                opp_upserts[opp_id] = opp_doc
                cand_updates.append(
                    {
                        "id": cand_id,
                        "ok": True,
                        "doc": {
                            **cand,
                            "state": "PROMOTED",
                            "promotedOppId": opp_id,
                            "lease": None,
                        },
                    }
                )
            except Exception as exc:
                retries = int(cand.get("retries", 0)) + 1
                cand_updates.append(
                    {
                        "id": cand_id,
                        "ok": False,
                        "error": type(exc).__name__,
                        "doc": {
                            **cand,
                            "state": "FAILED" if retries >= MAX_RETRIES else "APPROVED",
                            "retries": retries,
                            "lastError": type(exc).__name__,
                            "lease": None,
                        },
                    }
                )

        # Refresh lifecycle/linkHealth on existing opportunities not modified by candidates.
        for opp_id, opp in list(existing_opps.items()):
            if opp_id in opp_upserts:
                continue
            new_lifecycle = compute_lifecycle(opp.get("deadline"), now=ctx.now)
            new_link = self._next_link_health(str(opp["url"]), opp.get("linkHealth"), ctx)
            if new_lifecycle != opp.get("lifecycle") or new_link != opp.get("linkHealth"):
                updated_opp = Opportunity.model_validate(
                    {**opp, "lifecycle": new_lifecycle, "linkHealth": new_link}
                ).model_dump(mode="json")
                opp_upserts[opp_id] = updated_opp

        return {"cand_updates": cand_updates, "opp_upserts": opp_upserts}

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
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

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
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
            items[i : i + SNAPSHOT_SHARD_SIZE]
            for i in range(0, len(items), SNAPSHOT_SHARD_SIZE)
        ]
        return shards or [[]]

    def process(self, ctx: PipelineContext, items: list[Any]) -> dict[str, Any]:
        visibility_updates: list[dict[str, Any]] = []
        default_summaries: list[dict[str, Any]] = []
        resource_summaries: list[dict[str, Any]] = []

        for raw in items:
            opp = dict(raw)
            eligible = (
                opp.get("qualityStatus") == "approved"
                and opp.get("lifecycle") in {"active", "closing_soon"}
                and (opp.get("linkHealth") or {}).get("status") != "broken"
            )
            desired_published = bool(eligible)
            if bool(opp.get("published")) != desired_published:
                opp["published"] = desired_published
                visibility_updates.append(opp)
            if desired_published:
                summary = to_snapshot_summary(opp)
                if summary["category"] == "resource" or summary["opportunityKind"] == "resource":
                    resource_summaries.append(summary)
                else:
                    default_summaries.append(summary)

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
        }

    def commit(self, ctx: PipelineContext, outcomes: dict[str, Any]) -> StageStats:
        stats = StageStats()
        now_iso = iso_utc(ctx.now)
        visibility_updates: list[dict[str, Any]] = outcomes["visibility_updates"]
        default_shards: list[list[dict[str, Any]]] = outcomes["default_shards"]
        resource_shards: list[list[dict[str, Any]]] = outcomes["resource_shards"]
        default_total: int = outcomes["default_total"]
        resources_total: int = outcomes["resources_total"]
        feed_hash: str = outcomes["feed_hash"]

        opps_cache = ctx.load_opportunities()
        for opp in visibility_updates:
            stats.processed += 1
            stats.succeeded += 1
            opps_cache[opp["oppId"]] = opp
            ctx.quota.queue_update(
                ctx.quota.db.collection("opportunities").document(opp["oppId"]),
                {"published": opp["published"]},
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

        feed_changed = (
            feed_hash != prev_hash
            or not version_snap.exists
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
                    "updatedAt": now_iso,
                },
            )
            stats.processed = max(stats.processed, default_total + resources_total)
            stats.succeeded = max(stats.succeeded, default_total + resources_total)

        if ctx.on_before_batch_commit:
            ctx.on_before_batch_commit(self.name)
        ctx.quota.flush()
        return stats


STAGE_REGISTRY: tuple[type[Stage], ...] = (
    DirectCollectStage,
    NormalizeDedupeStage,
    EnrichPromoteStage,
    PublishStage,
)
