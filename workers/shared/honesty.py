"""Single source of truth enforcing honest fee-verification claims across P2-P5."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

VERIFIED_FREE_CLAIM = "Verified Free"
UNVERIFIED_FEED_CLAIM = "Fee status unverified (direct feed)"
CONDITIONAL_CLAIM = "Conditional / freemium"
PAID_CLAIM = "Fee required"

_FORBIDDEN_ABSOLUTE_RE = re.compile(r"100%\s*free", re.IGNORECASE)
_VERIFIED_FREE_RE = re.compile(r"\bverified\s*free\b", re.IGNORECASE)


def can_claim_verified_free(verified_free: Mapping[str, Any] | None) -> bool:
    """Return True iff state == 'verified' AND at least one valid evidence item exists."""
    if not isinstance(verified_free, Mapping):
        return False
    if verified_free.get("state") != "verified":
        return False
    evidence = verified_free.get("evidence")
    if not isinstance(evidence, list) or len(evidence) == 0:
        return False
    for item in evidence:
        if (
            isinstance(item, Mapping)
            and isinstance(item.get("quote"), str)
            and bool(item["quote"].strip())
            and isinstance(item.get("pageHash"), str)
            and bool(item["pageHash"].strip())
        ):
            return True
    return False


def verification_badge_label(verified_free: Mapping[str, Any] | None) -> str:
    """Return an honest verification label; never 'Verified Free' unless proven."""
    if can_claim_verified_free(verified_free):
        return VERIFIED_FREE_CLAIM
    state = (verified_free or {}).get("state") if isinstance(verified_free, Mapping) else None
    if state == "conditional_free":
        return CONDITIONAL_CLAIM
    if state == "paid":
        return PAID_CLAIM
    return UNVERIFIED_FEED_CLAIM


def assert_honest_claim_text(text: str, verified_free: Mapping[str, Any] | None) -> None:
    """Fail closed if rendered UI/snapshot/email copy contains prohibited or unverified claims."""
    if _FORBIDDEN_ABSOLUTE_RE.search(text):
        raise ValueError("Rendered copy must never contain '100% free' claims.")
    if _VERIFIED_FREE_RE.search(text) and not can_claim_verified_free(verified_free):
        raise ValueError(
            "Cannot claim 'Verified Free' unless state == 'verified' with evidence."
        )


def format_email_opportunity_copy(opp: Mapping[str, Any]) -> str:
    """Render P4-safe email line for an opportunity with strict honesty enforcement."""
    vf = opp.get("verifiedFree")
    badge = verification_badge_label(vf)
    title = _FORBIDDEN_ABSOLUTE_RE.sub("cost-unverified", str(opp.get("title") or "")).strip()
    if not can_claim_verified_free(vf):
        title = _VERIFIED_FREE_RE.sub("Unverified", title)
    provider = str(opp.get("provider") or "").strip()
    url = str(opp.get("url") or "").strip()
    copy = f"[{badge}] {title} — {provider} ({url})"
    assert_honest_claim_text(copy, vf)
    return copy
