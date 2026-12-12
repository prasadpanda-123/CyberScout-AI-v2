"""Privileged Quarantine Review handlers for admin/editor moderation with audit overrides."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter

from apps.api.auth import AuthenticatedAdmin
from packages.schemas.generated.python import Candidate, Opportunity
from workers.pipeline.normalize import (
    canonicalize_url,
    compute_lifecycle,
    compute_score,
    deterministic_id,
    map_category,
)
from workers.pipeline.stages import PipelineContext, PublishStage, iso_utc
from workers.shared.audit import append_audit_entry
from workers.shared.honesty import can_claim_verified_free
from workers.shared.migrations import (
    CURRENT_CANDIDATE_SCHEMA_VERSION,
    CURRENT_OPPORTUNITY_SCHEMA_VERSION,
    migrate_candidate,
    migrate_opportunity,
    migrate_run,
)
from workers.shared.quota import QuotaSession

_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_ALLOWED_QUEUE_STATES = frozenset({"QUARANTINED", "FAILED", "REJECTED"})
_API_LOGGER = logging.getLogger("cyberscout.api")


class QuarantineApiError(Exception):
    """Typed HTTP error raised during quarantine review operations."""

    def __init__(self, status_code: int, error_code: str) -> None:
        super().__init__(error_code)
        self.status_code = status_code
        self.error_code = error_code


def _validate_candidate_id(
    db: firestore.Client, admin: AuthenticatedAdmin, candidate_id: str, action: str
) -> str:
    cleaned = candidate_id.strip().lower()
    if not _HEX64_RE.match(cleaned):
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action=action,
            target=f"candidates/{candidate_id[:64]}",
            outcome="failure",
            metadata={"reason": "invalid_candidate_id"},
        )
        raise QuarantineApiError(400, "invalid_candidate_id")
    return cleaned


def _rebuild_snapshots(db: firestore.Client, now: datetime) -> None:
    quota = QuotaSession(db, max_reads=6000, max_writes=2500)
    pub_ctx = PipelineContext(
        run_id=f"admin-override-{iso_utc(now)}", quota=quota, logger=_API_LOGGER, now=now
    )
    pub_stage = PublishStage()
    all_opps = pub_stage.select(pub_ctx)
    pub_outcomes = pub_stage.process(pub_ctx, all_opps)
    pub_stage.commit(pub_ctx, pub_outcomes)


def list_quarantined_candidates(
    db: firestore.Client,
    *,
    admin: AuthenticatedAdmin,
    state: str = "QUARANTINED",
    limit: int = 50,
    now: datetime | None = None,
) -> dict[str, Any]:
    """List quarantined/flagged candidates with evidence & classification summaries (audited)."""
    current = now or datetime.now(UTC)
    target_state = state.strip().upper() if state else "QUARANTINED"
    if target_state not in _ALLOWED_QUEUE_STATES:
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="quarantine.list",
            target="candidates",
            outcome="failure",
            metadata={"reason": "invalid_state"},
        )
        raise QuarantineApiError(400, "invalid_state")

    clamped_limit = max(1, min(100, int(limit)))
    snaps = (
        db.collection("candidates")
        .where(filter=FieldFilter("state", "==", target_state))
        .limit(clamped_limit)
        .stream()
    )
    items = [migrate_candidate(snap.to_dict() or {}, now=current).doc for snap in snaps]
    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="quarantine.list",
        target="candidates",
        outcome="success",
        metadata={"state": target_state, "count": len(items)},
    )
    return {"items": items, "state": target_state}


def get_quarantine_stats(
    db: firestore.Client,
    *,
    admin: AuthenticatedAdmin,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return candidate state counts, carry-over backlog, and latest run yield funnel."""
    current = now or datetime.now(UTC)
    candidate_states: dict[str, int] = {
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
    carry_over_queue = 0
    total_candidates = 0

    for snap in db.collection("candidates").stream():
        total_candidates += 1
        cand = migrate_candidate(snap.to_dict() or {}, now=current).doc
        st = str(cand.get("state") or "")
        if st:
            candidate_states[st] = candidate_states.get(st, 0) + 1
        err = str(cand.get("lastError") or "")
        if st == "EXTRACTED" and (
            int(cand.get("deferredCount") or 0) > 0
            or err.startswith(("quota_deferred:", "provider_unavailable:"))
        ):
            carry_over_queue += 1

    latest_snaps = list(
        db.collection("runs").order_by("startedAt", direction="DESCENDING").limit(1).stream()
    )
    latest_run: dict[str, Any] | None = None
    if latest_snaps:
        migrated_run = migrate_run(latest_snaps[0].to_dict() or {}, now=current).doc
        latest_run = {
            "id": migrated_run.get("id"),
            "status": migrated_run.get("status"),
            "startedAt": migrated_run.get("startedAt"),
            "finishedAt": migrated_run.get("finishedAt"),
            "discoveryFunnel": migrated_run.get("discoveryFunnel"),
            "carryOver": migrated_run.get("carryOver"),
            "aiProviders": migrated_run.get("aiProviders"),
        }

    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="quarantine.stats",
        target="candidates",
        outcome="success",
        metadata={
            "totalCandidates": total_candidates,
            "carryOverQueue": carry_over_queue,
            "latestRunId": latest_run["id"] if latest_run else None,
        },
    )
    return {
        "totalCandidates": total_candidates,
        "candidateStates": candidate_states,
        "carryOverQueue": carry_over_queue,
        "latestRun": latest_run,
    }


def get_quarantine_candidate_detail(
    db: firestore.Client,
    *,
    admin: AuthenticatedAdmin,
    candidate_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return single quarantined candidate with excerpts, verification, and opportunity link."""
    current = now or datetime.now(UTC)
    cand_id = _validate_candidate_id(db, admin, candidate_id, "quarantine.view")

    snap = db.collection("candidates").document(cand_id).get()
    if not snap.exists:
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="quarantine.view",
            target=f"candidates/{cand_id}",
            outcome="failure",
            metadata={"reason": "not_found"},
        )
        raise QuarantineApiError(404, "not_found")

    cand = migrate_candidate(snap.to_dict() or {}, now=current).doc
    opp_id = str(cand.get("promotedOppId") or cand_id)
    opp_snap = db.collection("opportunities").document(opp_id).get()
    opp_doc = (
        migrate_opportunity(opp_snap.to_dict() or {}, now=current).doc if opp_snap.exists else None
    )

    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="quarantine.view",
        target=f"candidates/{cand_id}",
        outcome="success",
        metadata={"state": cand.get("state"), "oppId": opp_id if opp_doc else None},
    )
    return {"candidate": cand, "opportunity": opp_doc}


def apply_quarantine_decision(
    db: firestore.Client,
    *,
    admin: AuthenticatedAdmin,
    candidate_id: str,
    decision: Any,
    reason: Any,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Approve or reject a quarantined candidate with a mandatory reason & audit-chain override."""
    current = now or datetime.now(UTC)
    now_iso = iso_utc(current)
    cand_id = _validate_candidate_id(db, admin, candidate_id, "quarantine.decision")

    norm_decision = str(decision or "").strip().lower()
    if norm_decision not in {"approve", "reject"}:
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="quarantine.decision",
            target=f"candidates/{cand_id}",
            outcome="failure",
            metadata={"reason": "invalid_decision"},
        )
        raise QuarantineApiError(400, "invalid_decision")

    clean_reason = reason.strip() if isinstance(reason, str) else ""
    if len(clean_reason) < 3 or len(clean_reason) > 500:
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action=f"quarantine.{norm_decision}",
            target=f"candidates/{cand_id}",
            outcome="failure",
            metadata={"reason": "reason_required"},
        )
        raise QuarantineApiError(400, "reason_required")

    cand_ref = db.collection("candidates").document(cand_id)
    snap = cand_ref.get()
    if not snap.exists:
        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action=f"quarantine.{norm_decision}",
            target=f"candidates/{cand_id}",
            outcome="failure",
            metadata={"reason": "not_found"},
        )
        raise QuarantineApiError(404, "not_found")

    cand = migrate_candidate(snap.to_dict() or {}, now=current).doc
    prev_state = str(cand.get("state") or "QUARANTINED")
    canon_url = canonicalize_url(str(cand["url"]))
    opp_id = str(cand.get("promotedOppId") or deterministic_id(canon_url))
    review_record = {
        "decision": "approved" if norm_decision == "approve" else "rejected",
        "reason": clean_reason,
        "byUid": admin.uid,
        "byRole": admin.role,
        "at": now_iso,
    }

    opp_ref = db.collection("opportunities").document(opp_id)
    opp_snap = opp_ref.get()
    existing_opp = (
        migrate_opportunity(opp_snap.to_dict() or {}, now=current).doc if opp_snap.exists else None
    )

    if norm_decision == "approve":
        cls = dict(cand.get("classification") or {})
        title = str(cls.get("title") or canon_url)[:300]
        summary = str(cls.get("summary") or title)[:2000]
        tags = [str(t) for t in (cls.get("tags") or [])]
        category = str(cls.get("category") or map_category(f"{title} {summary}", tags))
        opp_kind = str(cls.get("opportunityKind") or "opportunity")
        provider = str(cls.get("provider") or "Unknown")[:200]
        deadline = cls.get("deadline")
        lifecycle = compute_lifecycle(deadline, now=current)

        ver = dict(cand.get("verification") or {})
        raw_evidence = list(ver.get("evidence") or [])
        allow_verified = (
            ver.get("rule") != "direct_structured_source"
            and str(ver.get("reason") or "") == "affirmative_free_evidence"
            and can_claim_verified_free({"state": "verified", "evidence": raw_evidence})
        )
        vf_record = {
            "state": "verified" if allow_verified else "unverified",
            "evidence": raw_evidence if allow_verified else [],
            "checkedAt": now_iso,
            "reason": (
                "affirmative_free_evidence" if allow_verified else f"admin_override:{clean_reason}"
            ),
        }

        score, breakdown, priority = compute_score(
            category=category,  # type: ignore[arg-type]
            provider=provider,
            deadline_iso=deadline,
            summary=summary,
            tags=tags,
            evidence_count=len(vf_record["evidence"]),
            source_type=str(cand.get("sourceId") or "tavily"),
            source_score_hint=cand.get("sourceScoreHint"),
            now=current,
        )
        link_health = (existing_opp or {}).get("linkHealth") or {
            "status": "ok",
            "consecutiveFailures": 0,
            "httpStatus": 200,
            "checkedAt": now_iso,
        }
        desired_published = lifecycle in {"active", "closing_soon"} and (
            link_health.get("status") != "broken"
        )
        opp_doc = Opportunity.model_validate(
            {
                "oppId": opp_id,
                "title": title,
                "summary": summary,
                "category": category,
                "opportunityKind": opp_kind,
                "provider": provider,
                "url": canon_url,
                "tags": tags,
                "deadline": deadline,
                "lifecycle": lifecycle,
                "published": desired_published,
                "verifiedFree": vf_record,
                "score": score,
                "scoreBreakdown": breakdown,
                "priorityLabel": priority,
                "qualityStatus": "approved",
                "linkHealth": link_health,
                "sourceId": cand.get("sourceId"),
                "lastReverifiedAt": (existing_opp or {}).get("lastReverifiedAt") or now_iso,
                "demotionReason": None,
                "reviewOverride": review_record,
                "rawRef": cand.get("rawRef") or (existing_opp or {}).get("rawRef"),
                "createdAt": (existing_opp or {}).get("createdAt") or now_iso,
                "lastSeenAt": now_iso,
                "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
            }
        ).model_dump(mode="json")

        cand_doc = Candidate.model_validate(
            {
                **cand,
                "state": "PROMOTED",
                "promotedOppId": opp_id,
                "review": review_record,
                "lastError": None,
                "lease": None,
                "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
            }
        ).model_dump(mode="json")
        opp_ref.set(opp_doc)
        cand_ref.set(cand_doc)
        _rebuild_snapshots(db, current)

        append_audit_entry(
            db,
            actor=f"{admin.role}:{admin.uid}",
            action="quarantine.approve",
            target=f"candidates/{cand_id}",
            outcome="success",
            metadata={
                "override": True,
                "reason": clean_reason,
                "previousState": prev_state,
                "oppId": opp_id,
                "published": desired_published,
                "verifiedFreeState": vf_record["state"],
            },
        )
        return {"candidate": cand_doc, "opportunity": opp_doc}

    # Reject decision
    cand_doc = Candidate.model_validate(
        {
            **cand,
            "state": "REJECTED",
            "review": review_record,
            "lastError": f"admin_rejected:{clean_reason}",
            "lease": None,
            "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
        }
    ).model_dump(mode="json")
    cand_ref.set(cand_doc)

    updated_opp: dict[str, Any] | None = None
    if existing_opp is not None:
        updated_opp = Opportunity.model_validate(
            {
                **existing_opp,
                "published": False,
                "qualityStatus": "hidden",
                "demotionReason": f"admin_rejected:{clean_reason}"[:500],
                "reviewOverride": review_record,
                "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
            }
        ).model_dump(mode="json")
        opp_ref.set(updated_opp)
        _rebuild_snapshots(db, current)

    append_audit_entry(
        db,
        actor=f"{admin.role}:{admin.uid}",
        action="quarantine.reject",
        target=f"candidates/{cand_id}",
        outcome="success",
        metadata={
            "override": True,
            "reason": clean_reason,
            "previousState": prev_state,
            "oppId": opp_id if updated_opp else None,
        },
    )
    return {"candidate": cand_doc, "opportunity": updated_opp}
