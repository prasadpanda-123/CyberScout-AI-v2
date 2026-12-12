"""Pure, idempotent read-time and batch schema migrations (v1-v3 -> v3/v4) for P2/P3 workers."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError

from packages.schemas.generated.python import Candidate, Opportunity, PipelineRun

CURRENT_OPPORTUNITY_SCHEMA_VERSION = 3
CURRENT_CANDIDATE_SCHEMA_VERSION = 4
CURRENT_RUN_SCHEMA_VERSION = 5

_VALID_CATEGORIES = frozenset(
    {"ctf", "bounty", "internship", "cert", "training", "grant", "conference", "resource"}
)
_VALID_KINDS = frozenset({"event", "opportunity", "resource"})
_VALID_LIFECYCLES = frozenset({"active", "closing_soon", "expired", "archived"})
_VALID_PRIORITIES = frozenset({"Critical", "High", "Medium", "Low"})
_VALID_QUALITY = frozenset({"approved", "quarantined", "demoted", "hidden"})
_VALID_LINK_STATUS = frozenset({"ok", "degraded", "broken"})
_VALID_CAND_STATES = frozenset(
    {
        "DISCOVERED",
        "EXTRACTED",
        "CLASSIFIED",
        "APPROVED",
        "REJECTED",
        "QUARANTINED",
        "PROMOTED",
        "FAILED",
    }
)
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_DIRECT_REASONS = frozenset({"direct_source", "direct_collector_unverified"})


@dataclass(frozen=True)
class MigrationResult:
    """Result of migrating one Firestore opportunity or candidate document."""

    doc: dict[str, Any]
    changed: bool
    quarantined: bool
    reasons: tuple[str, ...] = ()


def _utc_now_iso(now: datetime | None = None) -> str:
    target = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


def infer_opportunity_kind(
    *,
    source_id: str | None = None,
    url: str | None = None,
    category: str | None = None,
) -> str:
    """Infer opportunityKind from sourceId/url/category (ctftime->event, github->resource)."""
    src = (source_id or "").lower()
    host = (urlparse(str(url or "")).hostname or "").lower()
    cat = (category or "").lower()

    if "github" in src or host == "github.com":
        return "resource"
    if "ctftime" in src or host == "ctftime.org" or host.endswith(".ctftime.org") or cat == "ctf":
        return "event"
    return "resource"


def _has_valid_markdown_evidence(
    evidence: Any,
    page_markdown: str | None,
    *,
    require_markdown: bool,
) -> list[dict[str, Any]]:
    if not isinstance(evidence, list) or not evidence:
        return []
    md_hash = (
        hashlib.sha256(page_markdown.encode("utf-8")).hexdigest()
        if page_markdown is not None
        else None
    )
    cleaned: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, Mapping):
            continue
        quote = item.get("quote")
        page_hash = item.get("pageHash")
        offset = item.get("offset", 0)
        if not (
            isinstance(quote, str)
            and quote.strip()
            and isinstance(page_hash, str)
            and _HEX64_RE.match(page_hash)
            and isinstance(offset, int)
            and not isinstance(offset, bool)
            and offset >= 0
        ):
            continue
        if page_markdown is not None:
            if page_hash != md_hash or quote not in page_markdown:
                continue
        elif require_markdown:
            continue
        cleaned.append({"quote": quote, "offset": offset, "pageHash": page_hash})
    return cleaned


def migrate_opportunity(
    doc: Mapping[str, Any],
    *,
    page_markdown: str | None = None,
    source_id: str | None = None,
    now: datetime | None = None,
) -> MigrationResult:
    """Migrate a Firestore opportunity doc safely to schemaVersion=2 (never raises)."""
    now_iso = _utc_now_iso(now)
    raw = dict(doc)
    reasons: list[str] = []
    quarantine = False

    prev_version = raw.get("schemaVersion")
    inferred_src = str(source_id or raw.get("sourceId") or "") or None
    opp_url = str(raw.get("url") or "https://invalid.local/quarantined")

    # 1. Category & opportunityKind
    cat = raw.get("category")
    if not isinstance(cat, str) or cat not in _VALID_CATEGORIES:
        cat = "resource"
        quarantine = True
        reasons.append("unknown_enum:category")

    kind = raw.get("opportunityKind")
    if kind is None:
        kind = infer_opportunity_kind(source_id=inferred_src, url=opp_url, category=cat)
        reasons.append("inferred_opportunity_kind")
    elif not isinstance(kind, str) or kind not in _VALID_KINDS:
        kind = "resource"
        quarantine = True
        reasons.append("unknown_enum:opportunityKind")

    # 2. Other enums (unknown -> quarantine with code)
    lifecycle = raw.get("lifecycle")
    if not isinstance(lifecycle, str) or lifecycle not in _VALID_LIFECYCLES:
        lifecycle = "active"
        quarantine = True
        reasons.append("unknown_enum:lifecycle")

    priority = raw.get("priorityLabel")
    if not isinstance(priority, str) or priority not in _VALID_PRIORITIES:
        priority = "Low"
        quarantine = True
        reasons.append("unknown_enum:priorityLabel")

    quality = raw.get("qualityStatus")
    if not isinstance(quality, str) or quality not in _VALID_QUALITY:
        quality = "quarantined"
        quarantine = True
        reasons.append("unknown_enum:qualityStatus")

    # 3. verifiedFree honesty migration (no legacy claim survives without markdown evidence)
    raw_vf = raw.get("verifiedFree")
    vf_map = raw_vf if isinstance(raw_vf, Mapping) else {}
    vf_state = vf_map.get("state")
    vf_reason = vf_map.get("reason")
    vf_checked = vf_map.get("checkedAt") or now_iso

    if not isinstance(vf_state, str) or vf_state not in {
        "verified_free",
        "verified",
        "unverified",
        "conditional_free",
        "paid",
        "unknown",
    }:
        new_vf: dict[str, Any] = {
            "state": "unverified",
            "evidence": [],
            "checkedAt": vf_checked,
            "reason": "unknown_enum:verifiedFree.state",
        }
        quarantine = True
        reasons.append("unknown_enum:verifiedFree.state")
    elif vf_state in {"verified_free", "verified"}:
        # Legacy pre-v2 docs ('verified_free' or schemaVersion < 2) cannot survive without
        # matching page_markdown verification; v2+ docs preserve structurally valid evidence.
        is_legacy_claim = vf_state == "verified_free" or (
            isinstance(prev_version, int) and prev_version < 2
        )
        direct_reason = isinstance(vf_reason, str) and vf_reason in _DIRECT_REASONS
        valid_evidence = (
            []
            if direct_reason
            else _has_valid_markdown_evidence(
                vf_map.get("evidence"),
                page_markdown,
                require_markdown=is_legacy_claim,
            )
        )
        if valid_evidence:
            new_vf = {
                "state": "verified",
                "evidence": valid_evidence,
                "checkedAt": vf_checked,
                "reason": str(vf_reason or "verified_evidence"),
            }
            if vf_state == "verified_free":
                reasons.append("upgraded_verified_with_evidence")
        else:
            reason = "migrated_legacy_claim" if is_legacy_claim else "missing_verified_evidence"
            new_vf = {
                "state": "unverified",
                "evidence": [],
                "checkedAt": vf_checked,
                "reason": reason,
            }
            if is_legacy_claim:
                reasons.append("downgraded_legacy_verified_free")
            else:
                quarantine = True
                reasons.append("unevidenced_verified_claim")
    elif vf_state == "unknown":
        new_vf = {
            "state": "unverified",
            "evidence": [],
            "checkedAt": vf_checked,
            "reason": "migrated_unknown_state",
        }
        reasons.append("migrated_unknown_vf_state")
    elif vf_state == "unverified":
        new_vf = {
            "state": "unverified",
            "evidence": [],
            "checkedAt": vf_checked,
            "reason": str(vf_reason or "direct_collector_unverified"),
        }
    else:
        ev_kept = _has_valid_markdown_evidence(
            vf_map.get("evidence"), page_markdown, require_markdown=False
        )
        new_vf = {
            "state": vf_state,
            "evidence": ev_kept,
            "checkedAt": vf_checked,
            "reason": str(vf_reason or vf_state),
        }

    # 4. linkHealth
    raw_lh = raw.get("linkHealth")
    lh_map = raw_lh if isinstance(raw_lh, Mapping) else {}
    lh_status = lh_map.get("status")
    if not isinstance(lh_status, str) or lh_status not in _VALID_LINK_STATUS:
        lh_status = "degraded"
        quarantine = True
        reasons.append("unknown_enum:linkHealth.status")
    link_health = {
        "status": lh_status,
        "consecutiveFailures": max(0, int(lh_map.get("consecutiveFailures") or 0)),
        "httpStatus": lh_map.get("httpStatus"),
        "checkedAt": lh_map.get("checkedAt") or now_iso,
    }

    # 5. scoreBreakdown consistency
    raw_sb = raw.get("scoreBreakdown")
    sb_map = raw_sb if isinstance(raw_sb, Mapping) else {}
    ev_conf = float(sb_map.get("evidenceConfidence") or 0.0)
    if new_vf["state"] != "verified":
        ev_conf = 0.0
    score_breakdown = {
        "topicMatch": min(30.0, max(0.0, float(sb_map.get("topicMatch") or 0.0))),
        "providerReputation": min(25.0, max(0.0, float(sb_map.get("providerReputation") or 0.0))),
        "deadlineUrgency": min(20.0, max(0.0, float(sb_map.get("deadlineUrgency") or 0.0))),
        "quality": min(15.0, max(0.0, float(sb_map.get("quality") or 0.0))),
        "evidenceConfidence": min(10.0, max(0.0, ev_conf)),
    }
    score = round(sum(score_breakdown.values()), 2)

    if quarantine:
        quality = "quarantined"
        published = False
    else:
        published = bool(raw.get("published", False))

    opp_id = str(raw.get("oppId") or "")
    if not _HEX64_RE.match(opp_id):
        opp_id = hashlib.sha256(opp_url.encode("utf-8")).hexdigest()
        quarantine = True
        quality = "quarantined"
        published = False
        reasons.append("invalid_opp_id")

    candidate_doc: dict[str, Any] = {
        "oppId": opp_id,
        "title": str(raw.get("title") or "Quarantined Opportunity").strip()[:300]
        or "Quarantined Opportunity",
        "summary": str(raw.get("summary") or "")[:2000],
        "category": cat,
        "opportunityKind": kind,
        "provider": str(raw.get("provider") or "Unknown").strip()[:200] or "Unknown",
        "url": opp_url,
        "tags": [str(t) for t in (raw.get("tags") or []) if isinstance(t, str)],
        "deadline": raw.get("deadline"),
        "lifecycle": lifecycle,
        "published": published,
        "verifiedFree": new_vf,
        "score": score,
        "scoreBreakdown": score_breakdown,
        "priorityLabel": priority,
        "qualityStatus": quality,
        "linkHealth": link_health,
        "rawRef": raw.get("rawRef"),
        "sourceId": raw.get("sourceId"),
        "lastReverifiedAt": raw.get("lastReverifiedAt"),
        "demotionReason": raw.get("demotionReason"),
        "reviewOverride": raw.get("reviewOverride"),
        "lastSeenAt": raw.get("lastSeenAt") or now_iso,
        "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
    }
    if raw.get("createdAt") is not None:
        candidate_doc["createdAt"] = raw["createdAt"]

    try:
        validated = Opportunity.model_validate(candidate_doc).model_dump(mode="json")
    except ValidationError:
        quarantine = True
        reasons.append("invalid_legacy_doc")
        fallback_doc = {
            **candidate_doc,
            "url": "https://invalid.local/quarantined",
            "deadline": None,
            "rawRef": None,
            "lastReverifiedAt": None,
            "demotionReason": "invalid_legacy_doc",
            "reviewOverride": None,
            "published": False,
            "qualityStatus": "quarantined",
            "schemaVersion": CURRENT_OPPORTUNITY_SCHEMA_VERSION,
        }
        validated = Opportunity.model_validate(fallback_doc).model_dump(mode="json")

    changed = (
        prev_version != CURRENT_OPPORTUNITY_SCHEMA_VERSION
        or validated != dict(raw)
        or quarantine
        or bool(reasons)
    )
    return MigrationResult(
        doc=validated,
        changed=changed,
        quarantined=quarantine,
        reasons=tuple(reasons),
    )


def migrate_candidate(
    doc: Mapping[str, Any],
    *,
    now: datetime | None = None,
) -> MigrationResult:
    """Migrate a Firestore candidate doc safely to schemaVersion=2 (never raises)."""
    del now
    raw = dict(doc)
    reasons: list[str] = []
    quarantine = False
    prev_version = raw.get("schemaVersion")

    cand_url = str(raw.get("url") or "https://invalid.local/quarantined")
    cand_id = str(raw.get("id") or "")
    if not _HEX64_RE.match(cand_id):
        cand_id = hashlib.sha256(cand_url.encode("utf-8")).hexdigest()
        quarantine = True
        reasons.append("invalid_candidate_id")

    state = raw.get("state")
    if not isinstance(state, str) or state not in _VALID_CAND_STATES:
        state = "QUARANTINED"
        quarantine = True
        reasons.append("unknown_enum:state")

    cls_raw = raw.get("classification")
    new_cls: dict[str, Any] | None = None
    if isinstance(cls_raw, Mapping):
        cat = cls_raw.get("category")
        if not isinstance(cat, str) or cat not in _VALID_CATEGORIES:
            cat = "resource"
            quarantine = True
            reasons.append("unknown_enum:classification.category")
        kind = cls_raw.get("opportunityKind")
        if kind is None:
            kind = infer_opportunity_kind(
                source_id=str(raw.get("sourceId") or ""), url=cand_url, category=cat
            )
            reasons.append("inferred_opportunity_kind")
        elif not isinstance(kind, str) or kind not in _VALID_KINDS:
            kind = "resource"
            quarantine = True
            reasons.append("unknown_enum:classification.opportunityKind")
        new_cls = {
            "title": str(cls_raw.get("title") or "Untitled").strip() or "Untitled",
            "category": cat,
            "opportunityKind": kind,
            "provider": str(cls_raw.get("provider") or "Unknown").strip() or "Unknown",
            "deadline": cls_raw.get("deadline"),
            "summary": str(cls_raw.get("summary") or ""),
            "tags": [str(t) for t in (cls_raw.get("tags") or []) if isinstance(t, str)],
        }

    ver_raw = raw.get("verification")
    new_ver: dict[str, Any] | None = None
    if isinstance(ver_raw, Mapping):
        rule = str(ver_raw.get("rule") or "direct_structured_source")
        ev = (
            []
            if rule == "direct_structured_source"
            and state in {"CLASSIFIED", "APPROVED", "PROMOTED"}
            else list(ver_raw.get("evidence") or [])
        )
        new_ver = {
            "rule": rule,
            "reason": ver_raw.get("reason"),
            "evidence": ev,
        }

    if quarantine:
        state = "QUARANTINED"

    promoted_opp = raw.get("promotedOppId")
    if promoted_opp is not None and not (
        isinstance(promoted_opp, str) and _HEX64_RE.match(promoted_opp)
    ):
        promoted_opp = None
        quarantine = True
        state = "QUARANTINED"
        reasons.append("invalid_promoted_opp_id")

    candidate_doc: dict[str, Any] = {
        "id": cand_id,
        "url": cand_url,
        "sourceId": str(raw.get("sourceId") or "unknown"),
        "state": state,
        "markdownHash": raw.get("markdownHash"),
        "extractMeta": raw.get("extractMeta"),
        "rawRef": raw.get("rawRef"),
        "classification": new_cls,
        "classificationSafety": raw.get("classificationSafety"),
        "review": raw.get("review"),
        "verification": new_ver,
        "retries": max(0, int(raw.get("retries") or 0)),
        "lastError": (reasons[0] if quarantine and reasons else raw.get("lastError")),
        "promotedOppId": promoted_opp,
        "sourceScoreHint": raw.get("sourceScoreHint"),
        "lease": raw.get("lease"),
        "extractedAt": raw.get("extractedAt") if isinstance(raw.get("extractedAt"), str) else None,
        "deferredCount": max(0, int(raw.get("deferredCount") or 0)),
        "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
    }

    try:
        validated = Candidate.model_validate(candidate_doc).model_dump(mode="json")
    except ValidationError:
        quarantine = True
        reasons.append("invalid_legacy_candidate")
        fallback_doc = {
            **candidate_doc,
            "url": "https://invalid.local/quarantined",
            "state": "QUARANTINED",
            "markdownHash": None,
            "extractMeta": None,
            "rawRef": None,
            "classification": None,
            "classificationSafety": None,
            "review": None,
            "verification": None,
            "lastError": "invalid_legacy_candidate",
            "extractedAt": None,
            "deferredCount": 0,
            "schemaVersion": CURRENT_CANDIDATE_SCHEMA_VERSION,
        }
        validated = Candidate.model_validate(fallback_doc).model_dump(mode="json")

    changed = (
        prev_version != CURRENT_CANDIDATE_SCHEMA_VERSION
        or validated != dict(raw)
        or quarantine
        or bool(reasons)
    )
    return MigrationResult(
        doc=validated,
        changed=changed,
        quarantined=quarantine,
        reasons=tuple(reasons),
    )


def migrate_run(doc: Mapping[str, Any], *, now: datetime | None = None) -> MigrationResult:
    """Migrate a Firestore runs/{id} doc safely to schemaVersion=2 (never raises)."""
    now_iso = _utc_now_iso(now)
    raw = dict(doc)
    prev_version = raw.get("schemaVersion")
    reasons: list[str] = []

    raw_status = str(raw.get("status") or "failed")
    if raw_status == "partial":
        raw_status = "completed_with_errors"
        reasons.append("migrated_partial_status")
    elif raw_status not in {
        "running",
        "completed",
        "completed_with_errors",
        "completed_with_provider_errors",
        "failed",
    }:
        raw_status = "failed"
        reasons.append("unknown_enum:run.status")

    stages_norm: dict[str, dict[str, Any]] = {}
    for k, v in dict(raw.get("stages") or {}).items():
        if isinstance(v, Mapping):
            stages_norm[str(k)] = {
                "processed": int(v.get("processed", 0)),
                "succeeded": int(v.get("succeeded", 0)),
                "skipped": int(v.get("skipped", 0)),
                "failed": int(v.get("failed", 0)),
                "durationMs": int(v.get("durationMs", 0)),
                "reasonCodes": {
                    str(rk): int(rv) for rk, rv in dict(v.get("reasonCodes") or {}).items()
                },
                "errors": [str(e) for e in list(v.get("errors") or [])],
            }

    candidate_run: dict[str, Any] = {
        "id": str(raw.get("id") or "migrated-run"),
        "trigger": raw.get("trigger")
        if raw.get("trigger") in {"cron", "manual", "reverify"}
        else "manual",
        "startedAt": raw.get("startedAt") or now_iso,
        "finishedAt": raw.get("finishedAt"),
        "stages": stages_norm,
        "status": raw_status,
        "quota": raw.get("quota"),
        "rawArchive": raw.get("rawArchive"),
        "aiBudgets": raw.get("aiBudgets"),
        "aiProviders": raw.get("aiProviders"),
        "discoveryDomains": [str(d) for d in list(raw.get("discoveryDomains") or [])],
        "carryOver": raw.get("carryOver"),
        "discoveryFunnel": raw.get("discoveryFunnel"),
        "schemaVersion": CURRENT_RUN_SCHEMA_VERSION,
    }
    try:
        validated = PipelineRun.model_validate(candidate_run).model_dump(mode="json")
    except ValidationError:
        reasons.append("invalid_legacy_run")
        fallback_run: dict[str, Any] = {
            "id": str(raw.get("id") or "migrated-run"),
            "trigger": "manual",
            "startedAt": now_iso,
            "finishedAt": now_iso,
            "stages": {},
            "status": "failed",
            "quota": None,
            "rawArchive": None,
            "aiBudgets": None,
            "aiProviders": None,
            "discoveryDomains": [],
            "carryOver": None,
            "discoveryFunnel": None,
            "schemaVersion": CURRENT_RUN_SCHEMA_VERSION,
        }
        validated = PipelineRun.model_validate(fallback_run).model_dump(mode="json")

    changed = prev_version != CURRENT_RUN_SCHEMA_VERSION or validated != dict(raw) or bool(reasons)
    return MigrationResult(
        doc=validated, changed=changed, quarantined=False, reasons=tuple(reasons)
    )
