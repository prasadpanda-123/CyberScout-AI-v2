"""Robots-respecting, 2 MB capped readable-text extractor and bounded pricing excerpt builder.

Never stores full third-party page text in Firestore: only sha256(clean_text), byte size,
extractor identifier, and pricing-relevant excerpts capped at EXTRACT_MAX_EXCERPT_BYTES (2 KB).
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Literal

from workers.pipeline.config import AiPipelineConfig
from workers.shared.http_client import (
    MAX_RESPONSE_BYTES,
    HttpTransport,
    UnsafeUrlError,
    check_robots_allowed,
    safe_fetch,
    validate_public_url,
)

_SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
_BLOCK_TAGS = frozenset(
    {
        "p",
        "div",
        "section",
        "article",
        "li",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "br",
        "header",
        "footer",
    }
)
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)"
    r"|font-size\s*:\s*(?:0(?:px|pt|em|rem|%)?|1px)(?:\s*;|\s*$)"
    r"|color\s*:\s*transparent"
    r"|(?:left|text-indent)\s*:\s*-\d{3,}"
    r")",
    re.IGNORECASE,
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u2060]+")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG_LOOKALIKE_RE = re.compile(r"<[a-zA-Z!/][^>]*>")

_EXCERPT_KEYWORDS_RE = re.compile(
    r"(?:\bfree\b|\bfee\b|\bfees\b|\bcost\b|\bprice\b|\bpricing\b|\btuition\b"
    r"|\bregistration\b|\benroll\b|\bpayment\b|\bpaid\b|\btrial\b|\bfreemium\b"
    r"|\btier\b|\bprize\b|\bbounty\b|\bstipend\b|\bgrant\b|\breward\b|\bpayout\b"
    r"|\bscholarship\b|\bvoucher\b|\bwaived\b|\bno charge\b|\bkostenlos\b|\bgratuit\b"
    r"|\bgratis\b|\bsin costo\b|₹|€|£|\$|\bINR\b|\bUSD\b|\bEUR\b|\bRs\.?\b)",
    re.IGNORECASE,
)


def _is_hidden_tag(tag: str, attrs: list[tuple[str, str | None]]) -> bool:
    attr_map = {k.lower(): (v or "") for k, v in attrs}
    if "hidden" in attr_map:
        return True
    if attr_map.get("aria-hidden", "").strip().lower() == "true":
        return True
    if tag == "input" and attr_map.get("type", "").strip().lower() == "hidden":
        return True
    style = attr_map.get("style", "")
    if style and _HIDDEN_STYLE_RE.search(style):
        return True
    return False


class _SafeReadableHtmlParser(HTMLParser):
    """Strip scripts, styles, comments, and CSS/attribute-hidden elements safely."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if self._skip_stack:
            self._skip_stack.append(lower)
            return
        if lower in _SKIP_TAGS or _is_hidden_tag(lower, attrs):
            self._skip_stack.append(lower)
            return
        if lower in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if not self._skip_stack and lower in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if self._skip_stack:
            if lower in self._skip_stack:
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    if popped == lower:
                        break
            return
        if lower in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_comment(self, data: str) -> None:
        # HTML comments are untrusted and stripped intentionally (prompt-injection surface).
        del data

    def handle_data(self, data: str) -> None:
        if not self._skip_stack and data:
            self._chunks.append(data)

    def get_clean_text(self) -> str:
        joined = "".join(self._chunks)
        cleaned = _ZERO_WIDTH_RE.sub("", joined)
        lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in cleaned.splitlines()]
        non_empty = [line for line in lines if line]
        return "\n".join(non_empty)


def extract_readable_text(raw: str | bytes, *, content_type: str = "text/html") -> str:
    """Extract clean readable text with hidden HTML, scripts, styles, and comments removed."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    lowered_ct = content_type.lower()
    if "html" in lowered_ct or _TAG_LOOKALIKE_RE.search(text):
        parser = _SafeReadableHtmlParser()
        parser.feed(text)
        parser.close()
        readable = parser.get_clean_text()
        # Strip any leftover HTML comments inside text nodes or malformed tags.
        readable = _HTML_COMMENT_RE.sub(" ", readable)
        return re.sub(r"[ \t]+\n", "\n", readable).strip()

    cleaned = _HTML_COMMENT_RE.sub(" ", text)
    cleaned = html.unescape(_ZERO_WIDTH_RE.sub("", cleaned))
    lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in cleaned.splitlines()]
    return "\n".join(line for line in lines if line)


def extract_pricing_excerpts(
    clean_text: str,
    *,
    max_total_bytes: int = 2048,
) -> list[dict[str, Any]]:
    """Build compact pricing/fee excerpts strictly <= max_total_bytes with exact char offsets."""
    if not clean_text or max_total_bytes <= 0:
        return []

    spans: list[tuple[int, int]] = []
    for match in _EXCERPT_KEYWORDS_RE.finditer(clean_text):
        start = max(0, match.start() - 90)
        end = min(len(clean_text), match.end() + 130)
        if spans and start <= spans[-1][1] + 20:
            prev_s, prev_e = spans[-1]
            spans[-1] = (prev_s, max(prev_e, end))
        else:
            spans.append((start, end))

    if not spans:
        head_end = min(len(clean_text), 260)
        spans = [(0, head_end)]

    excerpts: list[dict[str, Any]] = []
    used_bytes = 0
    for start, end in spans:
        snippet = clean_text[start:end]
        if not snippet.strip():
            continue
        remaining = max_total_bytes - used_bytes
        if remaining <= 0:
            break
        encoded = snippet.encode("utf-8")
        if len(encoded) > remaining:
            # Trim conservatively by char until UTF-8 byte budget fits.
            trimmed = snippet
            while trimmed and len(trimmed.encode("utf-8")) > remaining:
                trimmed = trimmed[:-1]
            snippet = trimmed
            encoded = snippet.encode("utf-8")
        if not snippet.strip():
            continue
        assert clean_text[start : start + len(snippet)] == snippet
        excerpts.append({"text": snippet, "offset": start})
        used_bytes += len(encoded)

    return excerpts


@dataclass(frozen=True)
class ExtractResult:
    """Transient extraction result + compact Firestore-safe metadata."""

    ok: bool
    extractor: Literal["own_fetcher", "firecrawl"]
    clean_text: str
    content_hash: str
    size_bytes: int
    excerpts: list[dict[str, Any]]
    http_status: int | None = None
    error: str | None = None
    used_firecrawl: bool = False


def extract_candidate_page(
    url: str,
    *,
    config: AiPipelineConfig,
    transport: HttpTransport | None = None,
    firecrawl_api_key: str | None = None,
    firecrawl_budget_remaining: int = 0,
) -> ExtractResult:
    """Safely fetch and extract readable text from an untrusted URL.

    Uses our SSRF-guarded, robots.txt-respecting own fetcher (2 MB cap) by default.
    Firecrawl is invoked only when FIRECRAWL_ENABLED=true AND budget allows, and still
    after validate_public_url + check_robots_allowed pass locally.
    """
    try:
        validated_url, _ = validate_public_url(url)
    except UnsafeUrlError as exc:
        return ExtractResult(
            ok=False,
            extractor="own_fetcher",
            clean_text="",
            content_hash=hashlib.sha256(b"").hexdigest(),
            size_bytes=0,
            excerpts=[],
            error=f"unsafe_url:{type(exc).__name__}",
        )

    if not check_robots_allowed(validated_url, transport=transport):
        return ExtractResult(
            ok=False,
            extractor="own_fetcher",
            clean_text="",
            content_hash=hashlib.sha256(b"").hexdigest(),
            size_bytes=0,
            excerpts=[],
            error="robots_disallowed",
        )

    clean_text = ""
    http_status: int | None = None
    fetch_error: str | None = None
    try:
        resp = safe_fetch(
            validated_url,
            method="GET",
            timeout=10.0,
            max_bytes=MAX_RESPONSE_BYTES,
            transport=transport,
        )
        http_status = resp.status
        if 200 <= resp.status < 300:
            ct = resp.headers.get("content-type", "text/html")
            clean_text = extract_readable_text(resp.body, content_type=ct)
        else:
            fetch_error = f"http_{resp.status}"
    except Exception as exc:
        fetch_error = type(exc).__name__

    # Optional Firecrawl fallback only if explicitly enabled and own fetcher failed or was JS-empty.
    used_firecrawl = False
    extractor_used: Literal["own_fetcher", "firecrawl"] = "own_fetcher"
    if (
        (not clean_text or len(clean_text.strip()) < 160 or fetch_error is not None)
        and config.firecrawl_enabled
        and firecrawl_api_key
        and firecrawl_api_key.strip()
        and firecrawl_budget_remaining > 0
    ):
        try:
            payload = json.dumps({"url": validated_url, "formats": ["markdown"]}).encode("utf-8")
            fc_resp = safe_fetch(
                config.firecrawl_api_url,
                method="POST",
                body=payload,
                extra_headers={
                    "Authorization": f"Bearer {firecrawl_api_key.strip()}",
                    "Content-Type": "application/json",
                },
                timeout=config.ai_request_timeout_seconds,
                max_bytes=MAX_RESPONSE_BYTES,
                transport=transport,
            )
            if 200 <= fc_resp.status < 300:
                fc_json = json.loads(fc_resp.body.decode("utf-8", errors="replace"))
                md = str((fc_json.get("data") or {}).get("markdown") or "")
                if md.strip():
                    clean_text = extract_readable_text(md, content_type="text/markdown")
                    extractor_used = "firecrawl"
                    used_firecrawl = True
                    http_status = fc_resp.status
                    fetch_error = None
        except Exception as exc:
            if fetch_error is None:
                fetch_error = f"firecrawl_{type(exc).__name__}"

    if not clean_text and fetch_error:
        return ExtractResult(
            ok=False,
            extractor=extractor_used,
            clean_text="",
            content_hash=hashlib.sha256(b"").hexdigest(),
            size_bytes=0,
            excerpts=[],
            http_status=http_status,
            error=fetch_error,
            used_firecrawl=used_firecrawl,
        )

    capped_text = clean_text[: config.extract_max_text_chars]
    content_hash = hashlib.sha256(capped_text.encode("utf-8")).hexdigest()
    size_bytes = len(clean_text.encode("utf-8"))
    excerpts = extract_pricing_excerpts(
        capped_text, max_total_bytes=config.extract_max_excerpt_bytes
    )
    return ExtractResult(
        ok=True,
        extractor=extractor_used,
        clean_text=capped_text,
        content_hash=content_hash,
        size_bytes=size_bytes,
        excerpts=excerpts,
        http_status=http_status,
        used_firecrawl=used_firecrawl,
    )
