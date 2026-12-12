"""Direct opportunity collectors (priority order: GitHub Search API, CTFtime API, RSS)."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from packages.schemas.generated.python import FeedSeedConfig
from workers.pipeline.normalize import (
    Category,
    OpportunityKind,
    canonicalize_url,
    deterministic_id,
    map_category,
    map_github_category_and_kind,
    strip_html,
)
from workers.shared.http_client import (
    HttpTransport,
    UnsafeUrlError,
    check_robots_allowed,
    safe_fetch,
    validate_public_url,
)

COLLECTOR_ORDER: tuple[str, ...] = ("github", "ctftime", "rss")
DEFAULT_FEED_SEED_PATH = Path(__file__).resolve().parent.parent.parent / "feeds.seed.json"

DEPRECATED_GITHUB_SEARCH_URL = (
    "https://api.github.com/search/repositories"
    "?q=topic:ctf+OR+topic:bug-bounty+OR+topic:cybersecurity+free&sort=updated&order=desc&per_page=25"
)
DEFAULT_GITHUB_PROGRAMS_URL = (
    "https://api.github.com/search/repositories"
    "?q=topic:bug-bounty+archived:false&sort=updated&order=desc&per_page=15"
)
DEFAULT_GITHUB_EVENTS_URL = (
    "https://api.github.com/search/repositories"
    "?q=topic:ctf+archived:false&sort=updated&order=desc&per_page=15"
)
DEFAULT_GITHUB_RESOURCES_URL = (
    "https://api.github.com/search/repositories"
    "?q=topic:cybersecurity+archived:false&sort=updated&order=desc&per_page=15"
)
DEFAULT_CTFTIME_EVENTS_URL = "https://ctftime.org/api/v1/events/?limit=25"
DEFAULT_SEED_SOURCES: tuple[dict[str, Any], ...] = (
    {
        "id": "github-cyber-programs",
        "type": "github",
        "enabled": True,
        "robotsOk": True,
        "successRate": 1.0,
        "consecutiveFailureDays": 0,
        "feedUrl": DEFAULT_GITHUB_PROGRAMS_URL,
        "schemaVersion": 1,
    },
    {
        "id": "github-ctf-events",
        "type": "github",
        "enabled": True,
        "robotsOk": True,
        "successRate": 1.0,
        "consecutiveFailureDays": 0,
        "feedUrl": DEFAULT_GITHUB_EVENTS_URL,
        "schemaVersion": 1,
    },
    {
        "id": "github-cyber-resources",
        "type": "github",
        "enabled": True,
        "robotsOk": True,
        "successRate": 1.0,
        "consecutiveFailureDays": 0,
        "feedUrl": DEFAULT_GITHUB_RESOURCES_URL,
        "schemaVersion": 1,
    },
    {
        "id": "ctftime-upcoming",
        "type": "ctftime",
        "enabled": True,
        "robotsOk": True,
        "successRate": 1.0,
        "consecutiveFailureDays": 0,
        "feedUrl": DEFAULT_CTFTIME_EVENTS_URL,
        "schemaVersion": 1,
    },
)


@dataclass(frozen=True)
class CollectedItem:
    """Structured raw opportunity discovered by a P2 direct collector."""

    candidate_id: str
    url: str
    source_id: str
    source_type: str
    title: str
    category: Category
    opportunity_kind: OpportunityKind
    provider: str
    summary: str
    deadline: str | None
    tags: list[str]
    source_hash: str
    source_score_hint: float | None = None


def load_seed_rss_sources(seed_path: Path | None = None) -> list[dict[str, Any]]:
    """Load, schema-validate, and SSRF/ToS-check RSS sources from feeds.seed.json."""
    target = seed_path or DEFAULT_FEED_SEED_PATH
    if not target.exists():
        return []
    raw = json.loads(target.read_text(encoding="utf-8"))
    cfg = FeedSeedConfig.model_validate(raw)
    sources: list[dict[str, Any]] = []
    for entry in cfg.feeds:
        feed_url = str(entry.feedUrl)
        validate_public_url(feed_url)
        if not entry.enabled:
            continue
        sources.append(
            {
                "id": str(entry.id),
                "type": "rss",
                "enabled": True,
                "robotsOk": True,
                "successRate": 1.0,
                "consecutiveFailureDays": 0,
                "feedUrl": feed_url,
                "schemaVersion": 1,
            }
        )
    return sources


@dataclass
class CollectOutcome:
    """Outcome of polling one configured source (counts and error codes only)."""

    source_id: str
    source_type: str
    robots_ok: bool
    not_modified: bool = False
    ok: bool = True
    error: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    http_status: int | None = None
    rate_limit_remaining: int | None = None
    api_total_count: int | None = None
    filtered_counts: dict[str, int] = field(
        default_factory=lambda: {
            "archived": 0,
            "disabled": 0,
            "not_matching": 0,
            "duplicate": 0,
        }
    )
    items: list[CollectedItem] = field(default_factory=list)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_date(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    cleaned = raw.strip()
    try:
        if cleaned.endswith("Z"):
            dt = datetime.fromisoformat(cleaned[:-1] + "+00:00")
        else:
            dt = datetime.fromisoformat(cleaned)
    except ValueError:
        try:
            dt = parsedate_to_datetime(cleaned)
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_candidate(
    *,
    raw_url: str,
    source_id: str,
    source_type: str,
    title: str,
    category: Category,
    opportunity_kind: OpportunityKind,
    provider: str,
    summary: str,
    deadline: str | None,
    tags: list[str],
    source_score_hint: float | None = None,
) -> CollectedItem | None:
    try:
        canon = canonicalize_url(raw_url)
    except Exception:
        return None
    parsed = urlparse(canon)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    host = (parsed.hostname or "").lower()
    if host == "linkedin.com" or host.endswith(".linkedin.com") or host == "lnkd.in":
        return None
    clean_title = title.strip()[:300]
    clean_provider = provider.strip()[:200] or parsed.netloc
    clean_summary = summary.strip()[:2000]
    if not clean_title:
        return None
    source_hash = _sha256_text(clean_summary or clean_title)
    return CollectedItem(
        candidate_id=deterministic_id(canon),
        url=canon,
        source_id=source_id,
        source_type=source_type,
        title=clean_title,
        category=category,
        opportunity_kind=opportunity_kind,
        provider=clean_provider,
        summary=clean_summary or clean_title,
        deadline=deadline,
        tags=[t.strip()[:40] for t in tags if t.strip()][:10],
        source_hash=source_hash,
        source_score_hint=source_score_hint,
    )


def _empty_filtered() -> dict[str, int]:
    return {"archived": 0, "disabled": 0, "not_matching": 0, "duplicate": 0}


def _parse_github_items(
    raw_body: bytes, source_id: str
) -> tuple[list[CollectedItem], int, dict[str, int]]:
    data = json.loads(raw_body.decode("utf-8"))
    api_total = int(data.get("total_count") or 0)
    filtered = _empty_filtered()
    out: list[CollectedItem] = []
    seen_ids: set[str] = set()
    for repo in data.get("items", []):
        if not isinstance(repo, dict):
            filtered["not_matching"] += 1
            continue
        if repo.get("archived"):
            filtered["archived"] += 1
            continue
        if repo.get("disabled"):
            filtered["disabled"] += 1
            continue
        html_url = str(repo.get("html_url") or "").strip()
        full_name = str(repo.get("full_name") or repo.get("name") or "").strip()
        owner = str((repo.get("owner") or {}).get("login") or "GitHub")
        desc = strip_html(str(repo.get("description") or ""))
        topics = [str(t) for t in repo.get("topics", []) if isinstance(t, str)]
        stars = int(repo.get("stargazers_count") or 0)
        hint = min(1.0, stars / 1000.0) if stars > 0 else 0.1
        category, opp_kind = map_github_category_and_kind(full_name, desc, topics)
        item = _safe_candidate(
            raw_url=html_url,
            source_id=source_id,
            source_type="github",
            title=full_name,
            category=category,
            opportunity_kind=opp_kind,
            provider=owner,
            summary=desc or f"GitHub repository {full_name}",
            deadline=None,
            tags=topics,
            source_score_hint=hint,
        )
        if item is None:
            filtered["not_matching"] += 1
            continue
        if item.candidate_id in seen_ids:
            filtered["duplicate"] += 1
            continue
        seen_ids.add(item.candidate_id)
        out.append(item)
    return out, api_total, filtered


def _parse_ctftime_items(
    raw_body: bytes, source_id: str
) -> tuple[list[CollectedItem], int, dict[str, int]]:
    data = json.loads(raw_body.decode("utf-8"))
    filtered = _empty_filtered()
    if not isinstance(data, list):
        return [], 0, filtered
    out: list[CollectedItem] = []
    seen_ids: set[str] = set()
    for event in data:
        if not isinstance(event, dict):
            filtered["not_matching"] += 1
            continue
        restrictions = str(event.get("restrictions") or "").strip()
        if restrictions and restrictions.lower() not in {"open", "none", "free"}:
            # Skip restricted or fee-gated competitions unless clearly open
            if "paid" in restrictions.lower() or "fee" in restrictions.lower():
                filtered["not_matching"] += 1
                continue
        url = str(event.get("ctftime_url") or event.get("url") or "").strip()
        title = str(event.get("title") or "").strip()
        orgs = [
            str(o.get("name", "")).strip()
            for o in event.get("organizers", [])
            if isinstance(o, dict) and o.get("name")
        ]
        provider = ", ".join(orgs[:2]) or "CTFtime"
        raw_desc = strip_html(str(event.get("description") or ""))
        fmt = str(event.get("format") or "CTF")
        restriction_note = f"Access: {restrictions}. " if restrictions else "Access: Open. "
        summary = f"{restriction_note}{fmt} competition. {raw_desc}".strip()
        deadline = _normalize_date(
            str(event.get("finish") or event.get("start") or "")
        )
        weight = float(event.get("weight") or 0.0)
        hint = min(1.0, weight / 100.0) if weight > 0 else 0.5
        item = _safe_candidate(
            raw_url=url,
            source_id=source_id,
            source_type="ctftime",
            title=title,
            category="ctf",
            opportunity_kind="event",
            provider=provider,
            summary=summary,
            deadline=deadline,
            tags=["ctf", fmt.lower()],
            source_score_hint=hint,
        )
        if item is None:
            filtered["not_matching"] += 1
            continue
        if item.candidate_id in seen_ids:
            filtered["duplicate"] += 1
            continue
        seen_ids.add(item.candidate_id)
        out.append(item)
    return out, len(data), filtered


def _child_text(elem: ET.Element, *tag_names: str) -> str:
    for child in elem:
        local = child.tag.rsplit("}", 1)[-1].lower()
        if local in tag_names:
            return (child.text or "").strip()
    return ""


def _parse_rss_or_atom_items(
    raw_body: bytes, source_id: str, feed_url: str
) -> tuple[list[CollectedItem], int, dict[str, int]]:
    text = raw_body.decode("utf-8", errors="replace")
    upper_head = text[:2048].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        raise ValueError("Unsafe XML DOCTYPE/ENTITY declaration rejected.")
    root = ET.fromstring(text)  # noqa: S314
    feed_host = (urlparse(feed_url).hostname or "RSS Feed").strip()

    filtered = _empty_filtered()
    out: list[CollectedItem] = []
    seen_ids: set[str] = set()
    # Support RSS 2.0 (<channel>/<item>) and Atom (<entry>)
    channel_title = ""
    root_local = root.tag.rsplit("}", 1)[-1].lower()
    if root_local == "rss":
        channel = root.find("channel")
        if channel is not None:
            channel_title = _child_text(channel, "title")
            entries = list(channel.findall("item"))
        else:
            entries = []
    else:
        channel_title = _child_text(root, "title")
        entries = [el for el in root if el.tag.rsplit("}", 1)[-1].lower() == "entry"]

    channel_provider = channel_title or feed_host
    for entry in entries:
        title = strip_html(_child_text(entry, "title"))
        link = _child_text(entry, "link")
        if not link:
            for child in entry:
                if child.tag.rsplit("}", 1)[-1].lower() == "link":
                    href = child.attrib.get("href", "").strip()
                    if href:
                        link = href
                        break
        raw_desc = _child_text(entry, "description", "summary", "content")
        summary = strip_html(raw_desc)
        item_provider = strip_html(_child_text(entry, "author", "creator")) or channel_provider
        pub_date = _normalize_date(_child_text(entry, "pubdate", "updated", "published"))
        tags = [
            (child.text or child.attrib.get("term", "")).strip()
            for child in entry
            if child.tag.rsplit("}", 1)[-1].lower() == "category"
        ]
        category = map_category(f"{title} {summary}", tags)
        opp_kind: OpportunityKind = (
            "event"
            if category in {"ctf", "conference"}
            else ("resource" if category == "resource" else "opportunity")
        )
        item = _safe_candidate(
            raw_url=link,
            source_id=source_id,
            source_type="rss",
            title=title,
            category=category,
            opportunity_kind=opp_kind,
            provider=item_provider,
            summary=summary or title,
            deadline=pub_date if "deadline" in summary.lower() else None,
            tags=tags,
            source_score_hint=0.4,
        )
        if item is None:
            filtered["not_matching"] += 1
            continue
        if item.candidate_id in seen_ids:
            filtered["duplicate"] += 1
            continue
        seen_ids.add(item.candidate_id)
        out.append(item)
    return out, len(entries), filtered


def _parse_rate_limit_remaining(headers: dict[str, str]) -> int | None:
    raw = str(headers.get("x-ratelimit-remaining") or "").strip()
    return int(raw) if raw.isdigit() else None


def collect_source(
    source: dict[str, Any],
    *,
    transport: HttpTransport | None = None,
    github_token: str | None = None,
) -> CollectOutcome:
    """Fetch a single source safely respecting robots.txt, User-Agent, and ETag/IMS."""
    source_id = str(source["id"])
    source_type = str(source["type"])
    feed_url = str(source.get("feedUrl") or "").strip()
    if not feed_url:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=False,
            ok=False,
            error="missing_feed_url",
        )

    try:
        robots_ok = check_robots_allowed(feed_url, transport=transport)
    except UnsafeUrlError:
        robots_ok = False
    if not robots_ok:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=False,
            ok=False,
            error="robots_disallowed",
        )

    extra_headers: dict[str, str] = {}
    if source_type == "github":
        extra_headers["Accept"] = "application/vnd.github+json"
        if github_token and github_token.strip():
            extra_headers["Authorization"] = f"Bearer {github_token.strip()}"
    elif source_type == "ctftime":
        extra_headers["Accept"] = "application/json"

    try:
        resp = safe_fetch(
            feed_url,
            method="GET",
            etag=source.get("etag"),
            last_modified=source.get("lastModified"),
            extra_headers=extra_headers,
            transport=transport,
        )
    except Exception as exc:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=True,
            ok=False,
            error=type(exc).__name__,
        )

    rate_rem = _parse_rate_limit_remaining(resp.headers)
    if resp.not_modified:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=True,
            not_modified=True,
            ok=True,
            etag=resp.etag or source.get("etag"),
            last_modified=resp.last_modified or source.get("lastModified"),
            http_status=resp.status,
            rate_limit_remaining=rate_rem,
        )

    if resp.status < 200 or resp.status >= 300:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=True,
            ok=False,
            error=f"http_{resp.status}",
            http_status=resp.status,
            rate_limit_remaining=rate_rem,
        )

    try:
        if source_type == "github":
            items, api_total, filtered = _parse_github_items(resp.body, source_id)
        elif source_type == "ctftime":
            items, api_total, filtered = _parse_ctftime_items(resp.body, source_id)
        elif source_type == "rss":
            items, api_total, filtered = _parse_rss_or_atom_items(resp.body, source_id, feed_url)
        else:
            return CollectOutcome(
                source_id=source_id,
                source_type=source_type,
                robots_ok=True,
                ok=False,
                error=f"unsupported_collector_{source_type}",
                http_status=resp.status,
                rate_limit_remaining=rate_rem,
            )
    except Exception as exc:
        return CollectOutcome(
            source_id=source_id,
            source_type=source_type,
            robots_ok=True,
            ok=False,
            error=type(exc).__name__,
            http_status=resp.status,
            rate_limit_remaining=rate_rem,
        )

    return CollectOutcome(
        source_id=source_id,
        source_type=source_type,
        robots_ok=True,
        ok=True,
        etag=resp.etag,
        last_modified=resp.last_modified,
        http_status=resp.status,
        rate_limit_remaining=rate_rem,
        api_total_count=api_total,
        filtered_counts=filtered,
        items=items,
    )
