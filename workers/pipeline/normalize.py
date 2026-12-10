"""URL canonicalization, HTML stripping, deduplication, additive scoring, and lifecycle."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from difflib import SequenceMatcher
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from workers.shared.honesty import (
    assert_honest_claim_text,
    can_claim_verified_free,
    verification_badge_label,
)

Category = Literal[
    "ctf", "bounty", "internship", "cert", "training", "grant", "conference", "resource"
]
OpportunityKind = Literal["event", "opportunity", "resource"]
Lifecycle = Literal["active", "closing_soon", "expired", "archived"]
PriorityLabel = Literal["Critical", "High", "Medium", "Low"]

_TRACKING_PARAMS = frozenset(
    {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source", "utm_campaign", "utm_content",
     "utm_medium", "utm_source", "utm_term"}
)
_CATEGORY_KEYWORDS: tuple[tuple[Category, tuple[str, ...]], ...] = (
    ("ctf", ("ctf", "capture the flag", "ctftime", "pwn", "jeopardy")),
    ("bounty", ("bug bounty", "bounty", "vulnerability reward", "vrp", "hackerone", "bugcrowd")),
    ("internship", ("internship", "intern", "fellowship", "summer of code", "gsoc", "outreachy")),
    ("cert", ("certification", "cert", "exam voucher", "oscp", "security+")),
    ("grant", ("grant", "scholarship", "stipend", "funding")),
    ("conference", ("conference", "summit", "bsides", "defcon", "black hat", "cfp")),
    ("training", ("training", "workshop", "course", "bootcamp", "academy", "lab", "writeup")),
)
_PAID_HINTS = ("paid only", "registration fee", "tuition fee", "ticket price", "enroll for $")
_CONDITIONAL_HINTS = ("free trial", "freemium", "free tier then paid")


class _HtmlStripper(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        if tag.lower() in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        joined = " ".join(self._parts)
        return re.sub(r"\s+", " ", joined).strip()


def strip_html(raw: str) -> str:
    """Strip HTML tags cleanly while collapsing whitespace."""
    stripper = _HtmlStripper()
    stripper.feed(raw)
    stripper.close()
    return stripper.get_text()


def canonicalize_url(raw_url: str) -> str:
    """Normalize scheme/host, drop fragment & tracking params, and sort query keys."""
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{host}:{port}" if port else host

    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")

    clean_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in _TRACKING_PARAMS
    ]
    clean_query.sort()
    query_str = urlencode(clean_query)
    return urlunparse((scheme, netloc, path, "", query_str, ""))


def deterministic_id(canonical_url: str) -> str:
    """Return 64-char SHA-256 hex ID for candidates/{id} and opportunities/{oppId}."""
    return hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()


def map_category(text: str, tags: Iterable[str] = ()) -> Category:
    """Map raw text and tags to one of the canonical opportunity categories."""
    haystack = " ".join([text.lower(), *(t.lower() for t in tags)])
    for category, needles in _CATEGORY_KEYWORDS:
        if any(needle in haystack for needle in needles):
            return category
    return "training"


_GITHUB_RESOURCE_HINTS = (
    "awesome",
    "curated",
    "cheatsheet",
    "cheat sheet",
    "wordlist",
    "payload",
    "scanner",
    "toolkit",
    "framework",
    "cli",
    "scripts",
    "practice labs",
    "writeups",
    "syllabus",
    "notes",
    "study guide",
    "roadmap",
)
_GITHUB_OPPORTUNITY_PATTERNS: tuple[tuple[Category, OpportunityKind, tuple[str, ...]], ...] = (
    (
        "internship",
        "opportunity",
        (
            "fellowship application",
            "apply for internship",
            "summer fellowship",
            "security fellowship",
            "summer of code",
            "outreachy",
            "stipend",
        ),
    ),
    (
        "bounty",
        "opportunity",
        ("bug bounty program", "vulnerability reward program", "vrp scope", "bounty payouts"),
    ),
    ("grant", "opportunity", ("scholarship application", "microgrant", "grant program")),
    ("cert", "opportunity", ("exam voucher", "certification voucher")),
    ("conference", "event", ("call for papers", "conference registration", "submit cfp")),
    ("ctf", "event", ("ctf competition", "registration open", "capture the flag event")),
)


def map_github_category_and_kind(
    title: str,
    summary: str,
    tags: Iterable[str] = (),
) -> tuple[Category, OpportunityKind]:
    """Default GitHub repos to 'resource' unless strong opportunity patterns match."""
    haystack = " ".join([title.lower(), summary.lower(), *(t.lower() for t in tags)])
    for category, kind, patterns in _GITHUB_OPPORTUNITY_PATTERNS:
        if any(pat in haystack for pat in patterns):
            return category, kind
    if any(hint in haystack for hint in _GITHUB_RESOURCE_HINTS):
        return "resource", "resource"
    return "resource", "resource"


def _norm_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def is_fuzzy_duplicate(
    title_a: str,
    provider_a: str,
    title_b: str,
    provider_b: str,
) -> bool:
    """Detect duplicate opportunities across mirrored URLs by fuzzy title + provider match."""
    norm_ta = _norm_key(title_a)
    norm_tb = _norm_key(title_b)
    norm_pa = _norm_key(provider_a)
    norm_pb = _norm_key(provider_b)
    if not norm_ta or not norm_tb:
        return False
    if re.findall(r"\d+", norm_ta) != re.findall(r"\d+", norm_tb):
        return False
    if re.findall(r"\d+", norm_pa) != re.findall(r"\d+", norm_pb):
        return False
    if norm_ta == norm_tb and norm_pa == norm_pb:
        return True
    title_ratio = SequenceMatcher(None, norm_ta, norm_tb).ratio()
    provider_ratio = SequenceMatcher(None, norm_pa, norm_pb).ratio()
    return title_ratio >= 0.88 and provider_ratio >= 0.80


def parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def compute_lifecycle(
    deadline_iso: str | None, *, now: datetime | None = None
) -> Lifecycle:
    """Derive opportunity lifecycle state from deadline timestamp."""
    current = now or datetime.now(UTC)
    deadline = parse_iso_datetime(deadline_iso)
    if deadline is None:
        return "active"
    if deadline < current - timedelta(days=90):
        return "archived"
    if deadline < current:
        return "expired"
    if deadline <= current + timedelta(days=7):
        return "closing_soon"
    return "active"


def assess_direct_source_fee(summary: str) -> tuple[str, str | None]:
    """Quick screening for conditional/paid flags inside direct structured feeds."""
    lowered = summary.lower()
    for marker in _CONDITIONAL_HINTS:
        if marker in lowered:
            return "QUARANTINED", "conditional_free"
    for marker in _PAID_HINTS:
        if marker in lowered:
            return "REJECTED", "mandatory_fee"
    return "APPROVED", None


def compute_score(
    *,
    category: Category,
    provider: str,
    deadline_iso: str | None,
    summary: str,
    tags: list[str],
    evidence_count: int,
    source_type: str,
    source_score_hint: float | None = None,
    now: datetime | None = None,
) -> tuple[float, dict[str, float], PriorityLabel]:
    """Compute transparent additive score breakdown (0..100) matching Opportunity schema."""
    del provider
    current = now or datetime.now(UTC)

    # 1. topicMatch (0..30)
    cyber_terms = ("security", "ctf", "cyber", "bounty", "vuln", "exploit", "pentest", "infosec")
    haystack = " ".join([summary.lower(), *(t.lower() for t in tags)])
    hits = sum(1 for term in cyber_terms if term in haystack)
    base_topic = 18.0 if category in {"ctf", "bounty", "internship"} else 14.0
    topic_match = min(30.0, round(base_topic + hits * 3.0, 2))

    # 2. providerReputation (0..25)
    base_rep = {"ctftime": 22.0, "github": 18.0, "rss": 16.0}.get(source_type, 15.0)
    hint_bonus = (source_score_hint or 0.0) * 5.0
    provider_reputation = min(25.0, round(base_rep + hint_bonus, 2))

    # 3. deadlineUrgency (0..20)
    deadline_urgency = 8.0
    deadline = parse_iso_datetime(deadline_iso)
    if deadline is not None:
        days_left = (deadline - current).total_seconds() / 86400.0
        if days_left < 0:
            deadline_urgency = 0.0
        elif days_left <= 7:
            deadline_urgency = 20.0
        elif days_left <= 30:
            deadline_urgency = 15.0
        else:
            deadline_urgency = 10.0

    # 4. quality (0..15)
    quality = min(
        15.0,
        round((8.0 if len(summary) >= 40 else 4.0) + min(len(tags), 4) * 1.5 + 1.0, 2),
    )

    # 5. evidenceConfidence (0..10): 0 unless verified with evidence
    verified_count = evidence_count if evidence_count > 0 else 0
    evidence_confidence = min(10.0, float(min(verified_count, 2) * 5))

    breakdown: dict[str, float] = {
        "topicMatch": topic_match,
        "providerReputation": provider_reputation,
        "deadlineUrgency": deadline_urgency,
        "quality": quality,
        "evidenceConfidence": evidence_confidence,
    }
    total = round(sum(breakdown.values()), 2)
    priority: PriorityLabel
    if total >= 80.0:
        priority = "Critical"
    elif total >= 60.0:
        priority = "High"
    elif total >= 35.0:
        priority = "Medium"
    else:
        priority = "Low"
    return total, breakdown, priority


def to_snapshot_summary(opp: dict[str, Any]) -> dict[str, Any]:
    """Compact public summary item stored inside feed_snapshots shards."""
    vf = opp.get("verifiedFree")
    badge = verification_badge_label(vf)
    assert_honest_claim_text(badge, vf)
    vf_state = str((vf or {}).get("state") or "unverified")
    return {
        "oppId": opp["oppId"],
        "title": opp["title"],
        "category": opp["category"],
        "opportunityKind": opp.get("opportunityKind", "opportunity"),
        "provider": opp["provider"],
        "url": opp["url"],
        "deadline": opp.get("deadline"),
        "lifecycle": opp["lifecycle"],
        "score": opp["score"],
        "priorityLabel": opp["priorityLabel"],
        "verifiedFreeState": vf_state,
        "verifiedBadge": badge if can_claim_verified_free(vf) else None,
        "verificationStatus": badge,
        "tags": opp.get("tags", [])[:8],
    }
