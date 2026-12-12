"""Centralized, conservative configuration and budget limits for P2/P3 pipeline workers."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

DEFAULT_TAVILY_EXCLUDE_DOMAINS: tuple[str, ...] = (
    "linkedin.com",
    "lnkd.in",
    "medium.com",
    "substack.com",
    "reddit.com",
    "x.com",
    "twitter.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "quora.com",
    "pinterest.com",
)


@dataclass(frozen=True)
class TavilyQuerySpec:
    """Bounded Tavily query with domain allow/deny filters targeting official cyber sources."""

    query: str
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()


DEFAULT_TAVILY_QUERY_SPECS: tuple[TavilyQuerySpec, ...] = (
    TavilyQuerySpec(
        query="cybersecurity CTF competition registration free entry 2026",
        include_domains=("ctftime.org", "devpost.com", "mlh.io"),
        exclude_domains=DEFAULT_TAVILY_EXCLUDE_DOMAINS,
    ),
    TavilyQuerySpec(
        query="public bug bounty vulnerability reward program free join",
        include_domains=(
            "hackerone.com",
            "bugcrowd.com",
            "intigriti.com",
            "yeswehack.com",
            "immunefi.com",
            "bughunters.google",
        ),
        exclude_domains=DEFAULT_TAVILY_EXCLUDE_DOMAINS,
    ),
    TavilyQuerySpec(
        query="free cybersecurity training scholarship fellowship certification apply",
        include_domains=(),
        exclude_domains=DEFAULT_TAVILY_EXCLUDE_DOMAINS,
    ),
)

DEFAULT_TAVILY_QUERIES: tuple[str, ...] = tuple(spec.query for spec in DEFAULT_TAVILY_QUERY_SPECS)


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_int(raw: str | None, default: int, *, minimum: int = 0, maximum: int = 100000) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, parsed))


def _parse_float(
    raw: str | None, default: float, *, minimum: float = 0.0, maximum: float = 100.0
) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, parsed))


@dataclass(frozen=True)
class AiPipelineConfig:
    """Bounded runtime configuration for discovery, extraction, AI classification, and archive."""

    max_reads: int = 6000
    max_writes: int = 2500
    failure_rate_threshold: float = 0.20

    # Tavily discovery (free Researcher tier: 1,000 credits/month)
    tavily_enabled: bool = True
    tavily_api_url: str = "https://api.tavily.com/search"
    tavily_search_depth: str = "basic"  # "basic" = 1 credit, "advanced" = 2 credits
    tavily_max_queries_per_run: int = 3
    tavily_max_credits_per_run: int = 5
    tavily_max_results_per_query: int = 5
    tavily_queries: tuple[str, ...] = DEFAULT_TAVILY_QUERIES
    tavily_query_specs: tuple[TavilyQuerySpec, ...] = DEFAULT_TAVILY_QUERY_SPECS

    # Extraction, excerpt storage & per-domain backoff
    firecrawl_enabled: bool = False
    firecrawl_api_url: str = "https://api.firecrawl.dev/v1/scrape"
    firecrawl_max_pages_per_run: int = 5
    extract_max_excerpt_bytes: int = 2048
    extract_max_text_chars: int = 16000
    domain_backoff_min_attempts: int = 3
    domain_backoff_base_days: int = 2
    domain_backoff_max_days: int = 30

    # LLM Classification (Groq primary, Gemini fallback)
    ai_max_classifications_per_run: int = 25
    ai_prompt_max_input_chars: int = 4000
    ai_request_timeout_seconds: float = 15.0
    classify_min_text_chars: int = 40
    ai_provider_startup_check: bool = True
    groq_api_url: str = "https://api.groq.com/openai/v1/chat/completions"
    groq_model: str = "openai/gpt-oss-20b"
    groq_min_interval_seconds: float = 2.1
    groq_tpm_budget: int = 8000
    groq_max_retries: int = 3
    groq_max_retry_wait_seconds: float = 15.0
    groq_retry_base_delay_seconds: float = 1.0
    groq_min_remaining_tokens: int = 1200
    gemini_api_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_max_retries: int = 3
    gemini_max_retry_wait_seconds: float = 15.0
    gemini_retry_base_delay_seconds: float = 1.0

    # Private cyberscout-data JSONL.gz archiving
    data_repo: str = ""
    data_repo_max_compressed_bytes: int = 1048576
    data_repo_retry_attempts: int = 3

    # 14-day re-verification
    reverify_interval_days: int = 14
    reverify_max_items_per_run: int = 50


def load_ai_pipeline_config(env: Mapping[str, str] | None = None) -> AiPipelineConfig:
    """Load bounded P3 configuration from environment variables with conservative defaults."""
    source = env if env is not None else os.environ
    depth = str(source.get("TAVILY_SEARCH_DEPTH") or "basic").strip().lower()
    if depth not in {"basic", "advanced"}:
        depth = "basic"

    return AiPipelineConfig(
        max_reads=_parse_int(source.get("PIPELINE_MAX_READS"), 6000, minimum=1, maximum=50000),
        max_writes=_parse_int(source.get("PIPELINE_MAX_WRITES"), 2500, minimum=1, maximum=20000),
        failure_rate_threshold=_parse_float(
            source.get("PIPELINE_FAILURE_THRESHOLD"), 0.20, minimum=0.0, maximum=1.0
        ),
        tavily_enabled=_parse_bool(source.get("TAVILY_ENABLED"), True),
        tavily_api_url=str(source.get("TAVILY_API_URL") or "https://api.tavily.com/search").strip(),
        tavily_search_depth=depth,
        tavily_max_queries_per_run=_parse_int(
            source.get("TAVILY_MAX_QUERIES_PER_RUN"), 3, minimum=0, maximum=20
        ),
        tavily_max_credits_per_run=_parse_int(
            source.get("TAVILY_MAX_CREDITS_PER_RUN"), 5, minimum=0, maximum=25
        ),
        tavily_max_results_per_query=_parse_int(
            source.get("TAVILY_MAX_RESULTS_PER_QUERY"), 5, minimum=1, maximum=10
        ),
        firecrawl_enabled=_parse_bool(source.get("FIRECRAWL_ENABLED"), False),
        firecrawl_api_url=str(
            source.get("FIRECRAWL_API_URL") or "https://api.firecrawl.dev/v1/scrape"
        ).strip(),
        firecrawl_max_pages_per_run=_parse_int(
            source.get("FIRECRAWL_MAX_PAGES_PER_RUN"), 5, minimum=0, maximum=20
        ),
        extract_max_excerpt_bytes=_parse_int(
            source.get("EXTRACT_MAX_EXCERPT_BYTES"), 2048, minimum=256, maximum=2048
        ),
        extract_max_text_chars=_parse_int(
            source.get("EXTRACT_MAX_TEXT_CHARS"), 16000, minimum=1000, maximum=50000
        ),
        domain_backoff_min_attempts=_parse_int(
            source.get("DOMAIN_BACKOFF_MIN_ATTEMPTS"), 3, minimum=1, maximum=10
        ),
        domain_backoff_base_days=_parse_int(
            source.get("DOMAIN_BACKOFF_BASE_DAYS"), 2, minimum=1, maximum=14
        ),
        domain_backoff_max_days=_parse_int(
            source.get("DOMAIN_BACKOFF_MAX_DAYS"), 30, minimum=1, maximum=90
        ),
        ai_max_classifications_per_run=_parse_int(
            source.get("AI_MAX_CLASSIFICATIONS_PER_RUN"), 25, minimum=0, maximum=100
        ),
        ai_prompt_max_input_chars=_parse_int(
            source.get("AI_PROMPT_MAX_INPUT_CHARS"), 4000, minimum=500, maximum=12000
        ),
        ai_request_timeout_seconds=_parse_float(
            source.get("AI_REQUEST_TIMEOUT_SECONDS"), 15.0, minimum=1.0, maximum=60.0
        ),
        classify_min_text_chars=_parse_int(
            source.get("CLASSIFY_MIN_TEXT_CHARS"), 40, minimum=25, maximum=500
        ),
        ai_provider_startup_check=_parse_bool(source.get("AI_PROVIDER_STARTUP_CHECK"), True),
        groq_model=str(source.get("GROQ_MODEL") or "openai/gpt-oss-20b").strip(),
        groq_min_interval_seconds=_parse_float(
            source.get("GROQ_MIN_INTERVAL_SECONDS"), 2.1, minimum=0.0, maximum=30.0
        ),
        groq_tpm_budget=_parse_int(
            source.get("GROQ_TPM_BUDGET"), 8000, minimum=500, maximum=1000000
        ),
        groq_max_retries=_parse_int(source.get("GROQ_MAX_RETRIES"), 3, minimum=0, maximum=3),
        groq_max_retry_wait_seconds=_parse_float(
            source.get("GROQ_MAX_RETRY_WAIT_SECONDS"), 15.0, minimum=0.0, maximum=120.0
        ),
        groq_retry_base_delay_seconds=_parse_float(
            source.get("GROQ_RETRY_BASE_DELAY_SECONDS"), 1.0, minimum=0.0, maximum=10.0
        ),
        groq_min_remaining_tokens=_parse_int(
            source.get("GROQ_MIN_REMAINING_TOKENS"), 1200, minimum=100, maximum=100000
        ),
        gemini_model=str(source.get("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip(),
        gemini_max_retries=_parse_int(source.get("GEMINI_MAX_RETRIES"), 3, minimum=0, maximum=3),
        gemini_max_retry_wait_seconds=_parse_float(
            source.get("GEMINI_MAX_RETRY_WAIT_SECONDS"), 15.0, minimum=0.0, maximum=120.0
        ),
        gemini_retry_base_delay_seconds=_parse_float(
            source.get("GEMINI_RETRY_BASE_DELAY_SECONDS"), 1.0, minimum=0.0, maximum=10.0
        ),
        data_repo=str(source.get("DATA_REPO") or "").strip(),
        data_repo_max_compressed_bytes=_parse_int(
            source.get("DATA_REPO_MAX_COMPRESSED_BYTES"),
            1048576,
            minimum=1024,
            maximum=5242880,
        ),
        data_repo_retry_attempts=_parse_int(
            source.get("DATA_REPO_RETRY_ATTEMPTS"), 3, minimum=1, maximum=5
        ),
        reverify_interval_days=_parse_int(
            source.get("REVERIFY_INTERVAL_DAYS"), 14, minimum=1, maximum=90
        ),
        reverify_max_items_per_run=_parse_int(
            source.get("REVERIFY_MAX_ITEMS_PER_RUN"), 50, minimum=1, maximum=250
        ),
    )
