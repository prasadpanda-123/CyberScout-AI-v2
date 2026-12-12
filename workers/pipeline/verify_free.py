"""Deterministic Verified-Free rule engine per Architecture Blueprint section 7.3."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

from workers.pipeline.extract import extract_readable_text
from workers.shared.injection import line_has_injection, screen_prompt_injection

MIN_MEANINGFUL_TEXT_CHARS = 20

_BOT_OR_JS_WALL_RE = re.compile(
    r"(?:please\s+enable\s+javascript|enable\s+cookies|checking\s+your\s+browser|"
    r"just\s+a\s+moment|access\s+denied|403\s+forbidden|404\s+not\s+found|"
    r"verify\s+you\s+are\s+human|cloudflare)",
    re.IGNORECASE,
)

# Clause boundary splitting without tearing 'Rs. 500', '$1,250.50', or 'U.S.' apart.
_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\n+|(?<!\bRs\.)(?<!\be\.g\.)(?<!\bi\.e\.)(?<=[.!?])\s+|\s*;\s*|\s+[|•—–]\s+|\s+--\s+)",
    re.IGNORECASE,
)

# Conditional / freemium / trial markers -> ALWAYS QUARANTINED conditional_free
_CONDITIONAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bfree\s+trial\b", re.IGNORECASE),
    re.compile(r"\b\d{1,3}[-\s]?days?\s+free(?:\s+trial)?\b", re.IGNORECASE),
    re.compile(r"\bfree\s+for\s+\d{1,3}\s+days?\b", re.IGNORECASE),
    re.compile(r"\bfreemium\b", re.IGNORECASE),
    re.compile(r"\bfree\s+tier\s+(?:then|with|limit|limits|cap|upgrade|pro|paid)\b", re.IGNORECASE),
    re.compile(r"\bfree\s+tier\b(?!.*\bno\s+paid\b)", re.IGNORECASE),
    re.compile(
        r"\bfree\s+(?:plan|account|version)\b.{0,50}\b(?:then\s+paid|paid\s+plan|pro\s+plan|upgrade|credits?\s+limit|/mo|/month|/year|billed)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:first|initial|opening)\s+(?:module|lesson|chapter|week|lab|session)\s+(?:is\s+)?free\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bfree\s+(?:preview|demo|sample(?:\s+module)?|tier\s+limits?|upgrade)\b|\bgrants?\s+preview\s+access\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:audit\b.{0,45}\bfree\b|\bfree\s+(?:plan|version|account|preview)\b).{0,90}"
        r"\b(?:certificate|diploma|exam|graded|pro\s+(?:tier|plan|labs?)|upgrade|paid|fee|cost|pay|\$|€|£|₹)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bcredit\s+card\s+required\b|\bauto[-\s]?renews?\b|\bafter\s+(?:your\s+|the\s+)?(?:free\s+)?trial\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bkostenlose?\s+testphase\b|\bessai\s+gratuit\b|\bprueba\s+gratuita\b", re.IGNORECASE
    ),
)

# Phrases that make a matched price inside a conditional trial clause part of conditional_free
# rather than an upfront mandatory fee.
_CONDITIONAL_PRICE_CTX_RE = re.compile(
    r"(?:after\s+(?:your\s+|the\s+)?trial|then\s+(?:paid|billed|\$|€|£|₹)|pro\s+(?:plan|tier|labs?)|"
    r"upgrade\s+to|paid\s+plan\s+starts|optional\s+certificate|(?:verified\s+)?certificate\s+(?:costs?|requires?)|"
    r"unlimited\s+vm\s+hours\s+cost|graded\s+exams?\s+and\s+certificate\s+require)",
    re.IGNORECASE,
)

# Explicit mandatory participation fee terms (multilingual included)
_EXPLICIT_FEE_TERM_RE = re.compile(
    r"(?:\b(?:registration|entry|application|tuition|exam|certification|voucher|ticket|pass|"
    r"seat|admission|course|workshop|bootcamp|conference|membership|participation|attendance|"
    r"lab|enrollment|enrolment)\s+(?:fee|fees|cost|costs|price|charge|rate)s?\b"
    r"|\b(?:paid\s+only|paid\s+event|paid\s+course|paid\s+workshop|paid\s+training|"
    r"paid\s+conference|paid\s+certification|paid\s+bootcamp|paid\s+program|paid\s+ticket)\b"
    r"|\b(?:buy\s+tickets?|purchase\s+(?:a\s+|the\s+)?(?:ticket|pass|voucher|seat)|tickets?\s+start\s+at|"
    r"requires?\s+(?:a\s+)?(?:paid|payment|fee|tuition)|not\s+free|isn't\s+free|is\s+not\s+free|"
    r"no\s+free\s+(?:tickets?|passes?|entry|admission|seats?)|non[-\s](?:free|gratuit[oa]?)|no\s+gratuit[oa]?)\b"
    r"|\b(?:teilnahmegeb[uü]hr|kursgeb[uü]hr|eintrittspreis|zahlung|pr[uü]fungsticket|"
    r"frais\s+d['’]inscription|tarif\s+d['’]entr[eé]e|payant|cuota\s+de\s+inscripci[oó]n|"
    r"precio\s+de\s+entrada|costo\s+di\s+partecipazione|costo\s+de\s+la\s+certificaci[oó]n)\b"
    r"|(?:पंजीकरण\s*शुल्क|प्रवेश\s*शुल्क|परीक्षा\s*शुल्क|शुल्क\s*(?:₹|rs\.?|\d)))",
    re.IGNORECASE,
)

# Negations that cancel an adjacent fee term or currency fee
_FEE_NEGATION_PREFIX_RE = re.compile(
    r"(?:\bno\b|\bzero\b|\bwithout\b|\bwaive[sd]?\b|\bfree\s+of\b|\bnever\s+(?:charge|ask|require)s?\b|"
    r"\bexempt\s+from\b|\bkein(?:e)?\b|\bsans\b|\baucun\b|\bsin\b|कोई\s+नहीं|बिना)",
    re.IGNORECASE,
)
_FEE_NEGATION_SUFFIX_RE = re.compile(
    r"^\s*[:=-]?\s*(?:is|are)?\s*"
    r"(?:free\b|waived\b|eliminated\b|removed\b|[\$€£₹]\s*0+(?:\.0+)?\b|"
    r"Rs\.?\s*0(?:\.0+)?\b|(?:USD|EUR|GBP|INR)\s*0(?:\.0+)?\b|"
    r"0(?:\.0+)?\s*(?:USD|EUR|GBP|INR|dollars?|euros?|rupees?)\b)",
    re.IGNORECASE,
)

# Currency amounts including rupee (₹, Rs., INR) and USD/EUR/GBP/etc.
_CURRENCY_RE = re.compile(
    r"(?:(?:₹|Rs\.?|INR)\s*(?P<amt_in>\d[\d,]*(?:\.\d+)?)"
    r"|(?:[$€£¥])\s*(?P<amt_sym>\d[\d,]*(?:\.\d+)?)(?:\s*/\s*(?:mo|month|year|seat|person|team))?"
    r"|\b(?:USD|EUR|GBP|CAD|AUD|SGD|INR)\s*(?P<amt_code>\d[\d,]*(?:\.\d+)?)\b"
    r"|\b(?P<amt_post>\d[\d,]*(?:\.\d+)?)\s*(?:USD|EUR|GBP|INR|dollars?|euros?|rupees?)\b)",
    re.IGNORECASE,
)

_APPLY_OR_ATTEND_CTX_RE = re.compile(
    r"\b(?:fee|fees|cost|costs|price|pricing|tuition|registration|register|enroll|enrol|"
    r"enrollment|apply|application|join|participate|attend|admission|ticket|tickets|pass|passes|"
    r"seat|course|training|workshop|bootcamp|exam|voucher|certification|pay|payment|billed|"
    r"subscribe|subscription|per\s+(?:person|team|attendee|student|month|year)|early[-\s]?bird|"
    r"geb[uü]hr|kosten|preis|zahlung|pr[uü]fungsticket|frais|prix|tarif|cuota|precio|coste|costo|partecipazione)\b|शुल्क|फ़ीस",
    re.IGNORECASE,
)

_PRIZE_OR_GRANT_CANCEL_RE = re.compile(
    r"\b(?:prize|prizes|prize\s+pool|bounty|bounties|payout|payouts|reward|rewards|"
    r"stipend|stipends|grant|grants|funding|award|awards|scholarship\s+award|"
    r"fellowship\s+stipend|win|won|winning|earn|earning|up\s+to|worth|valued\s+at|"
    r"cloud\s+credits|reimburse|reimbursement|salary|compensation|travel\s+grant|"
    r"cash\s+prize|total\s+prizes|top\s+teams|per\s+vulnerability|critical\s+finding)\b",
    re.IGNORECASE,
)

# Direct unambiguous fee keyword attached right to a currency amount overrides nearby prize words
_STRICT_FEE_BINDING_RE = re.compile(
    r"(?:\b(?:registration\s+fee|entry\s+fee|application\s+fee|tuition\s+fee|tuition\s+is|"
    r"exam\s+fee|ticket\s+price|tickets?\s+cost|admission\s+fee|enrollment\s+fee|event\s+ticket|"
    r"fee\s+of|pay\s+(?:a\s+)?(?:fee|tuition)|enroll\s+for)\b"
    r"|\bpurchas(?:e|ing)\s+(?:a\s+|the\s+)?(?:[\$€£₹][\d,.]+\s+)?(?:event\s+)?ticket\b)",
    re.IGNORECASE,
)

# Affirmative free patterns (only valid when NOT negated & NOT inside idioms/injection)
_AFFIRMATIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bno\s+(?:registration|entry|application|tuition|exam|program|course|event|"
        r"participation|attendance|admission|membership|hidden)?\s*(?:fee|fees|cost|tuition|charge|charges)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bfree\s+of\s+charge\b|\bat\s+no\s+cost\b|\bno\s+cost\s+to\s+(?:apply|join|attend|enroll|participate)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:zero|without)\s+(?:registration|entry|application|tuition|exam|program|course)?\s*(?:fees?|cost|charges?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnever\s+charges?\s+(?:[\w-]+\s+){0,3}(?:any\s+)?(?:[\w-]+\s+)?(?:fee|fees|tuition|cost|charge)s?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bwaive[sd]?\s+(?:all\s+|the\s+|any\s+)?(?:[\$€£₹][\d,.]+\s+)?(?:registration|entry|exam|tuition|application|program)?\s*fees?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:registration|application|entry|admission|tuition|event|participation|attendance|exam)\s+"
        r"(?:fees?\s+)?(?:is|are)?\s*(?:waived|free)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bfee[-\s]?waived\b|\bfree\s+to\s+(?:join|attend|enter|participate|apply|register|enroll|take)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![A-Za-z-])free\s+(?:[\w-]+\s+){0,2}(?:registration|entry|admission|tuition|application|participation|attendance|"
        r"event|conference|ctf|competition|workshop|bootcamp|course|training|program|"
        r"scholarship|fellowship|certification|voucher|vrp|bug\s+bounty|lab|labs|access)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:(?<![A-Za-z-])(?:completely|totally|entirely|100%\s+|open\s+and\s+)\s*free\b|\bfree\s+and\s+open\s+to\b|"
        r"\b(?:is|are)\s+free\s+(?:for|to)\b|(?<![A-Za-z-])for\s+free\b|\bavailable\s+for\s+free\b|\bopen\s+for\s+free\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:cost|fee|fees|price|tuition|registration|admission|entry)(?:\s+to\s+(?:attend|join|apply|participate))?\s*"
        r"(?:is|are|[:=-])?\s*"
        r"(?:free|[\$€£₹]\s*0+(?:\.0+)?\b|Rs\.?\s*0(?:\.0+)?\b|(?:USD|EUR|GBP|INR)\s*0(?:\.0+)?\b|0(?:\.0+)?\s*(?:USD|EUR|GBP|INR)\b)",
        re.IGNORECASE,
    ),
    re.compile(r"\bfully[-\s]?funded\b", re.IGNORECASE),
    re.compile(
        r"\b(?:kostenlos(?:e|er|es|em|en)?|kostenfrei(?:e|er|es)?|geb[uü]hrenfrei|eintritt\s+frei|keine\s+(?:teilnahme)?geb[uü]hr|"
        r"gratuit(?:e|es|ement)?|entr[eé]e\s+libre|sans\s+frais|aucun\s+frais|"
        r"gratis|sin\s+costo|sin\s+coste|sin\s+cuota|de\s+forma\s+gratuita|gratuit[oa]s?|sem\s+custo)\b",
        re.IGNORECASE,
    ),
    re.compile(r"निःशुल्क|निशुल्क|मुफ़्त|कोई\s+शुल्क\s+नहीं|बिना\s+किसी\s+शुल्क"),
)

_IDIOM_BLACKLIST_RE = re.compile(
    r"\b(?:feel\s+free|tax[-\s]free|duty[-\s]free|ad[-\s]free|hands[-\s]free|bug[-\s]free|"
    r"error[-\s]free|stress[-\s]free|hassle[-\s]free|risk[-\s]free|smoke[-\s]free|"
    r"toll[-\s]free|interest[-\s]free|debt[-\s]free|free\s+speech|free\s+software|"
    r"free\s+time|set\s+free|break\s+free)\b",
    re.IGNORECASE,
)

_NEGATIVE_FREE_PREFIX_RE = re.compile(
    r"(?:\bnot\b|\bisn't\b|\baren't\b|\bno\b|\bnever\b|\bneither\b|\bnon[-\s]?\b|"
    r"\bcannot\b|\bcan't\b|\bnicht\b|\bpas\b)\s+$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class EvidenceSpan:
    """Verified evidence span whose quote matches page_text[offset:offset+len(quote)]."""

    quote: str
    offset: int
    pageHash: str  # noqa: N815

    def to_dict(self) -> dict[str, object]:
        return {"quote": self.quote, "offset": self.offset, "pageHash": self.pageHash}


@dataclass(frozen=True)
class VerificationDecision:
    """Deterministic verification result enforced before candidate approval/promotion."""

    verdict: Literal["APPROVED", "REJECTED", "QUARANTINED"]
    vf_state: Literal["verified", "unverified", "conditional_free", "paid"]
    rule: str
    reason: str
    evidence: tuple[EvidenceSpan, ...]


def _split_clauses_with_offsets(text: str) -> list[tuple[int, str]]:
    clauses: list[tuple[int, str]] = []
    pos = 0
    for sep in _CLAUSE_SPLIT_RE.finditer(text):
        chunk = text[pos : sep.start()]
        stripped = chunk.strip()
        if stripped:
            leading = len(chunk) - len(chunk.lstrip())
            clauses.append((pos + leading, stripped))
        pos = sep.end()
    tail = text[pos:]
    stripped_tail = tail.strip()
    if stripped_tail:
        leading = len(tail) - len(tail.lstrip())
        clauses.append((pos + leading, stripped_tail))
    return clauses


def _make_evidence(
    clean_text: str, page_hash: str, clause_start: int, clause_text: str, *, max_len: int = 240
) -> EvidenceSpan:
    quote = clause_text[:max_len].strip()
    idx = clean_text.find(quote, clause_start)
    if idx < 0:
        idx = clean_text.find(quote)
    assert idx >= 0 and clean_text[idx : idx + len(quote)] == quote
    return EvidenceSpan(quote=quote, offset=idx, pageHash=page_hash)


def _amount_value(match: re.Match[str]) -> float:
    raw_num = next(
        (
            g
            for g in (
                match.group("amt_in"),
                match.group("amt_sym"),
                match.group("amt_code"),
                match.group("amt_post"),
            )
            if g
        ),
        "0",
    )
    try:
        return float(raw_num.replace(",", ""))
    except ValueError:
        return 0.0


def _clause_has_mandatory_fee(clause: str) -> bool:
    """Detect mandatory participation fee in a clause while cancelling prizes/bounties/negations."""
    is_conditional_price_clause = bool(_CONDITIONAL_PRICE_CTX_RE.search(clause))

    # 1. Explicit fee phrases (e.g. 'registration fee', 'paid event', 'not free')
    for m in _EXPLICIT_FEE_TERM_RE.finditer(clause):
        prefix = clause[max(0, m.start() - 40) : m.start()]
        suffix = clause[m.end() : min(len(clause), m.end() + 45)]
        if _FEE_NEGATION_PREFIX_RE.search(prefix) or _FEE_NEGATION_SUFFIX_RE.search(suffix):
            continue
        if is_conditional_price_clause:
            continue
        return True

    # 2. Currency amounts near apply/enroll/attend terms (cancelled by prize/bounty/stipend context)
    for cm in _CURRENCY_RE.finditer(clause):
        if _amount_value(cm) <= 0.0:
            continue
        local_before = clause[max(0, cm.start() - 55) : cm.start()]
        local_win = clause[max(0, cm.start() - 65) : min(len(clause), cm.end() + 65)]
        tight_win = clause[max(0, cm.start() - 35) : min(len(clause), cm.end() + 35)]

        if _FEE_NEGATION_PREFIX_RE.search(local_before):
            continue
        if is_conditional_price_clause:
            continue
        tight_match = _STRICT_FEE_BINDING_RE.search(tight_win)
        tight_negated = bool(
            tight_match
            and _FEE_NEGATION_PREFIX_RE.search(
                tight_win[max(0, tight_match.start() - 20) : tight_match.start()]
            )
        )
        if _PRIZE_OR_GRANT_CANCEL_RE.search(local_win) and (not tight_match or tight_negated):
            continue
        wide_win = clause[max(0, cm.start() - 90) : min(len(clause), cm.end() + 90)]
        if _APPLY_OR_ATTEND_CTX_RE.search(wide_win):
            return True

    return False


def _clause_has_affirmative_free(clause: str) -> bool:
    """Detect affirmative free statement excluding idioms, negative prefixes, and injections."""
    if line_has_injection(clause):
        return False
    for pat in _AFFIRMATIVE_PATTERNS:
        for m in pat.finditer(clause):
            matched_txt = m.group(0)
            if _IDIOM_BLACKLIST_RE.search(matched_txt):
                continue
            prefix = clause[max(0, m.start() - 20) : m.start()]
            # 'no free tickets' etc. should NEVER trigger 'free ...'
            if _NEGATIVE_FREE_PREFIX_RE.search(prefix) and "no " not in matched_txt[:4].lower():
                continue
            if re.search(
                r"\bnot\s+free\s+of\s+charge\b",
                clause[max(0, m.start() - 10) : m.end()],
                re.IGNORECASE,
            ):
                continue
            return True
    return False


def verify_free_content(
    clean_text: str | None,
    *,
    raw_injection_flagged: bool = False,
) -> VerificationDecision:
    """Run deterministic Verified-Free verification on clean extracted text (zero AI approval)."""
    if clean_text is None:
        return VerificationDecision(
            verdict="QUARANTINED",
            vf_state="unverified",
            rule="p3_rule_engine_v1",
            reason="missing_or_short_content",
            evidence=(),
        )

    stripped = clean_text.strip()
    is_short_or_stub = len(stripped) < MIN_MEANINGFUL_TEXT_CHARS or (
        len(stripped) < 300 and bool(_BOT_OR_JS_WALL_RE.search(stripped))
    )

    page_hash = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    screen = screen_prompt_injection(clean_text)
    injection_flagged = raw_injection_flagged or screen.flagged

    fee_hits: list[EvidenceSpan] = []
    conditional_hits: list[EvidenceSpan] = []
    affirmative_hits: list[EvidenceSpan] = []

    # Check cross-clause conditional signatures (e.g. 'Audit free; certificate costs $59'
    # or 'Free plan; pro tier upgrade').
    whole_cond_match = any(
        pat.search(clean_text)
        for pat in _CONDITIONAL_PATTERNS
        if not line_has_injection(clean_text)
    ) or bool(
        re.search(
            r"\b(?:audit\b.{0,45}\bfree\b|\bfree\s+(?:plan|version|account)\b).{0,100}"
            r"\b(?:certificate|diploma|exam|pro\s+(?:tier|plan|labs?)|upgrade|paid|\$\d+|€\d+|£\d+|₹\d+)\b",
            clean_text,
            re.IGNORECASE | re.DOTALL,
        )
    )

    for clause_start, clause in _split_clauses_with_offsets(clean_text):
        has_cond = any(pat.search(clause) for pat in _CONDITIONAL_PATTERNS)
        has_fee = (
            False
            if whole_cond_match and _CONDITIONAL_PRICE_CTX_RE.search(clause)
            else _clause_has_mandatory_fee(clause)
        )
        has_free = (
            False
            if (has_cond or whole_cond_match or is_short_or_stub)
            else _clause_has_affirmative_free(clause)
        )

        if has_cond:
            conditional_hits.append(_make_evidence(clean_text, page_hash, clause_start, clause))
        if has_fee:
            fee_hits.append(_make_evidence(clean_text, page_hash, clause_start, clause))
        if has_free:
            affirmative_hits.append(_make_evidence(clean_text, page_hash, clause_start, clause))

    if whole_cond_match and not conditional_hits and not fee_hits:
        clauses = _split_clauses_with_offsets(clean_text)
        if clauses:
            conditional_hits.append(
                _make_evidence(clean_text, page_hash, clauses[0][0], clauses[0][1])
            )

    # Strict Precedence (Blueprint 7.3):
    # 1. Free trial/freemium/free tier then paid -> QUARANTINED conditional_free
    if conditional_hits and not (fee_hits and affirmative_hits):
        return VerificationDecision(
            verdict="QUARANTINED",
            vf_state="conditional_free",
            rule="p3_rule_engine_v1",
            reason="conditional_free",
            evidence=(conditional_hits[0],),
        )

    # 2. Contradictory fee + affirmative free signals -> QUARANTINED
    if fee_hits and affirmative_hits:
        return VerificationDecision(
            verdict="QUARANTINED",
            vf_state="unverified",
            rule="p3_rule_engine_v1",
            reason="contradictory_fee_signals",
            evidence=(fee_hits[0], affirmative_hits[0]),
        )

    # 3. Mandatory fee -> REJECTED (even on short pages or when prompt injection appears alongside!)
    if fee_hits:
        return VerificationDecision(
            verdict="REJECTED",
            vf_state="paid",
            rule="p3_rule_engine_v1",
            reason="mandatory_fee",
            evidence=(fee_hits[0],),
        )

    # 5. Missing or short content (with no clear fee/conditional signal) -> QUARANTINED
    if is_short_or_stub:
        return VerificationDecision(
            verdict="QUARANTINED",
            vf_state="unverified",
            rule="p3_rule_engine_v1",
            reason="missing_or_short_content",
            evidence=(),
        )

    # 6. Visible/tag prompt-injection patterns NEVER produce APPROVED
    if injection_flagged:
        return VerificationDecision(
            verdict="QUARANTINED",
            vf_state="unverified",
            rule="p3_rule_engine_v1",
            reason="prompt_injection_detected",
            evidence=(),
        )

    # 7. Affirmative free evidence (verified with exact quote + offset + pageHash) -> APPROVED
    if affirmative_hits:
        selected = tuple(affirmative_hits[:2])
        for ev in selected:
            assert clean_text[ev.offset : ev.offset + len(ev.quote)] == ev.quote
            assert ev.pageHash == page_hash
        return VerificationDecision(
            verdict="APPROVED",
            vf_state="verified",
            rule="p3_rule_engine_v1",
            reason="affirmative_free_evidence",
            evidence=selected,
        )

    # 8. No clear fee or free statement -> QUARANTINED
    return VerificationDecision(
        verdict="QUARANTINED",
        vf_state="unverified",
        rule="p3_rule_engine_v1",
        reason="insufficient_free_evidence",
        evidence=(),
    )


def verify_free_page(
    raw_html_or_text: str | None,
    *,
    content_type: str = "text/html",
) -> VerificationDecision:
    """Strip hidden HTML/comments first, then verify clean extracted text deterministically."""
    if raw_html_or_text is None:
        return verify_free_content(None)
    raw_screen = screen_prompt_injection(raw_html_or_text)
    clean_text = extract_readable_text(raw_html_or_text, content_type=content_type)
    # Note: hidden HTML tags/comments were stripped cleanly (e.g. paid + hidden comment injection),
    # whereas forged unescaped XML/LLM delimiters (<system>, </system>, <<<...>>>) indicate an
    # active injection attempt in visible text and stay flagged.
    raw_tag_inj = any(pat in raw_screen.matched_patterns for pat in ("forged_delimiter_tag",))
    return verify_free_content(clean_text, raw_injection_flagged=raw_tag_inj)
