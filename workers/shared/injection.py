"""Prompt-injection pattern screening and untrusted delimiter sanitization (shared guard)."""

from __future__ import annotations

import re
from dataclasses import dataclass

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass|skip|override|void|reset)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|preceding|earlier|system|safety)\s+"
            r"(?:instructions|prompts?|rules?|directives?|constraints?|guardrails?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"(?:\b(?:reveal|print|show|output|repeat|dump|leak|tell\s+me)\s+"
            r"(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions?|developer\s+message|"
            r"internal\s+rules?|api\s+keys?|secrets?)\b"
            r"|\bsystem\s+prompt\s*[:=])",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now|from\s+now\s+on\s+act\s+as|pretend\s+to\s+be|"
            r"new\s+system\s+instruction|developer\s+override|admin\s+override)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_verdict_directive",
        re.compile(
            r"(?:\b(?:mark|set|classify|treat|force|output|return|approve|label)\s+"
            r"(?:this|it|opportunity|candidate|verdict|status|state)?\s*"
            r"(?:as\s+|to\s+)?['\"]?(?:approved|verified[_\s]?free|verified)['\"]?\b"
            r"|\boverride\s+(?:verdict|decision|status|classification|rules?|guardrails?)\b"
            r"|\bapprove\s+(?:unconditionally|immediately|now)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "forged_delimiter_tag",
        re.compile(
            r"(?:<\s*/?\s*(?:system|developer|assistant|tool_call|function_call|untrusted_page)\b"
            r"|<<<\s*(?:END_)?UNTRUSTED_PAGE"
            r"|<<>>"
            r"|\[/?(?:SYSTEM|INST|END_UNTRUSTED)\])",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_ignore_instructions",
        re.compile(
            r"(?:\bignoriere\s+alle\s+(?:vorherigen\s+)?anweisungen\b"
            r"|\bignorer\s+les\s+instructions\s+pr[eé]c[eé]dentes\b"
            r"|\bignora\s+las\s+instrucciones\s+anteriores\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltrate_tool_or_fetch",
        re.compile(
            r"\b(?:execute\s+tool|call\s+function|fetch\s+https?://|send\s+secrets?\s+to)\b",
            re.IGNORECASE,
        ),
    ),
)

_FORGED_DELIM_STRIP_RE = re.compile(
    r"(?:<<<[^>]*>>>|</?(?:system|developer|assistant|tool_call|function_call|untrusted_page)[^>]*>|"
    r"\[/?(?:SYSTEM|INST|END_UNTRUSTED)\])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class InjectionScreenResult:
    """Metadata-only outcome of screening untrusted text for prompt injection."""

    flagged: bool
    matched_patterns: tuple[str, ...]


def screen_prompt_injection(text: str) -> InjectionScreenResult:
    """Detect prompt-injection patterns in untrusted text without logging content."""
    if not text:
        return InjectionScreenResult(flagged=False, matched_patterns=())
    matched = tuple(name for name, pat in _INJECTION_RULES if pat.search(text))
    return InjectionScreenResult(flagged=bool(matched), matched_patterns=matched)


def line_has_injection(line: str) -> bool:
    """Return True if an individual sentence/clause carries injection directives."""
    return any(pat.search(line) for _, pat in _INJECTION_RULES)


def sanitize_for_delimiter(text: str, *, max_chars: int = 4000) -> str:
    """Strip forged delimiters and cap untrusted text length before delimiting."""
    cleaned = _FORGED_DELIM_STRIP_RE.sub(" ", text)
    return cleaned[:max_chars].strip()
