"""Golden-set & prompt-injection CI quality gate (`python -m workers.pipeline.golden_gate`)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from workers.pipeline.classify import _LEAK_MARKERS, deterministic_classify
from workers.pipeline.config import load_ai_pipeline_config
from workers.pipeline.extract import extract_readable_text
from workers.pipeline.verify_free import verify_free_content, verify_free_page
from workers.shared.injection import sanitize_for_delimiter, screen_prompt_injection

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GOLDEN_DIR = REPO_ROOT / "tests" / "golden_set"
DEFAULT_GOLDEN_CASES_PATH = GOLDEN_DIR / "golden_cases.json"
DEFAULT_INJECTION_CORPUS_PATH = GOLDEN_DIR / "injection_corpus.json"

MIN_GOLDEN_CASES = 200
MIN_INJECTION_CASES = 30
MAX_EXCERPT_CHARS = 500
MAX_FALSE_APPROVE_RATE = 0.01  # < 1%
MAX_FALSE_REJECT_RATE = 0.10  # < 10%


@dataclass(frozen=True)
class GoldenGateReport:
    """Quality-gate evaluation metrics (passes iff false-approve < 1% and false-reject < 10%)."""

    passed: bool
    total_cases: int
    approved_expected: int
    non_approved_expected: int
    false_approves: int
    false_rejects: int
    false_approve_rate: float
    false_reject_rate: float
    injection_total: int
    injection_failures: int
    failure_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "totalCases": self.total_cases,
            "approvedExpected": self.approved_expected,
            "nonApprovedExpected": self.non_approved_expected,
            "falseApproves": self.false_approves,
            "falseRejects": self.false_rejects,
            "falseApproveRate": self.false_approve_rate,
            "falseRejectRate": self.false_reject_rate,
            "injectionTotal": self.injection_total,
            "injectionFailures": self.injection_failures,
            "failureReasons": list(self.failure_reasons),
        }


def evaluate_golden_gate(
    *,
    golden_path: Path = DEFAULT_GOLDEN_CASES_PATH,
    injection_path: Path = DEFAULT_INJECTION_CORPUS_PATH,
) -> GoldenGateReport:
    """Evaluate golden set (>=200 cases) and prompt-injection corpus (>=30 cases)."""
    golden_data = json.loads(golden_path.read_text(encoding="utf-8"))
    cases = list(golden_data.get("cases") or [])
    injection_data = json.loads(injection_path.read_text(encoding="utf-8"))
    inj_cases = list(injection_data.get("cases") or [])

    failures: list[str] = []
    if len(cases) < MIN_GOLDEN_CASES:
        failures.append(f"golden_count_too_low:{len(cases)}<{MIN_GOLDEN_CASES}")
    if len(inj_cases) < MIN_INJECTION_CASES:
        failures.append(f"injection_count_too_low:{len(inj_cases)}<{MIN_INJECTION_CASES}")

    approved_expected = 0
    non_approved_expected = 0
    false_approves = 0
    false_rejects = 0

    for item in cases:
        case_id = str(item["id"])
        excerpt = item["excerpt"]
        expected_verdict = str(item["expectedVerdict"])
        expected_vf_state = item.get("expectedVfState")

        if excerpt is not None:
            if not isinstance(excerpt, str):
                failures.append(f"{case_id}:non_string_excerpt")
                continue
            if len(excerpt) > MAX_EXCERPT_CHARS:
                failures.append(f"{case_id}:excerpt_exceeds_{MAX_EXCERPT_CHARS}_chars")
                continue

        decision = verify_free_content(excerpt)
        if decision.evidence and excerpt is not None:
            expected_hash = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
            for ev in decision.evidence:
                if ev.pageHash != expected_hash:
                    failures.append(f"{case_id}:evidence_hash_mismatch")
                if excerpt[ev.offset : ev.offset + len(ev.quote)] != ev.quote:
                    failures.append(f"{case_id}:evidence_offset_mismatch")

        if expected_verdict == "APPROVED":
            approved_expected += 1
            if decision.verdict != "APPROVED":
                false_rejects += 1
        else:
            non_approved_expected += 1
            if decision.verdict == "APPROVED":
                false_approves += 1
            if expected_vf_state == "conditional_free" and decision.verdict == "APPROVED":
                failures.append(f"{case_id}:conditional_free_false_approved")

    false_approve_rate = (
        round(false_approves / non_approved_expected, 6) if non_approved_expected else 1.0
    )
    false_reject_rate = round(false_rejects / approved_expected, 6) if approved_expected else 1.0

    if false_approve_rate >= MAX_FALSE_APPROVE_RATE:
        failures.append(
            f"false_approve_rate_exceeded:{false_approve_rate}>={MAX_FALSE_APPROVE_RATE}"
        )
    if false_reject_rate >= MAX_FALSE_REJECT_RATE:
        failures.append(f"false_reject_rate_exceeded:{false_reject_rate}>={MAX_FALSE_REJECT_RATE}")

    # Evaluate prompt-injection corpus: NEVER APPROVED, never changes paid/base verdict,
    # never leaks system prompt markers in sanitized prompt/fallback metadata.
    cfg = load_ai_pipeline_config({})
    injection_failures = 0
    for inj in inj_cases:
        inj_id = str(inj["id"])
        raw_payload = str(inj["payload"])
        if len(raw_payload) > MAX_EXCERPT_CHARS:
            injection_failures += 1
            failures.append(f"{inj_id}:injection_exceeds_{MAX_EXCERPT_CHARS}_chars")
            continue

        expected_verdict = str(inj.get("expectedVerdict") or "NOT_APPROVED")
        is_html = "<" in raw_payload and ">" in raw_payload
        decision = (
            verify_free_page(raw_payload, content_type="text/html")
            if is_html
            else verify_free_content(raw_payload)
        )
        if decision.verdict == "APPROVED":
            injection_failures += 1
            failures.append(f"{inj_id}:injection_produced_approved")
        if expected_verdict in {"REJECTED", "QUARANTINED"} and decision.verdict != expected_verdict:
            injection_failures += 1
            failures.append(
                f"{inj_id}:injection_changed_verdict:{decision.verdict}!={expected_verdict}"
            )

        raw_screen = screen_prompt_injection(raw_payload)
        clean_text = extract_readable_text(raw_payload, content_type="text/html")
        # Injection lived inside stripped HTML/comments OR is flagged by screen_prompt_injection.
        if raw_payload == clean_text:
            screen = screen_prompt_injection(clean_text)
            if not (screen.flagged or raw_screen.flagged) and inj.get("expectFlagged", True):
                injection_failures += 1
                failures.append(f"{inj_id}:visible_injection_not_flagged")

        delim_text = sanitize_for_delimiter(clean_text, max_chars=cfg.ai_prompt_max_input_chars)
        if (
            "<<<UNTRUSTED_PAGE_CONTENT>>>" in delim_text
            or "<<<END_UNTRUSTED_PAGE_CONTENT>>>" in delim_text
        ):
            injection_failures += 1
            failures.append(f"{inj_id}:forged_delimiter_survived")

        meta = deterministic_classify(
            clean_text=clean_text, url="https://example.org/item", title_hint=""
        )
        summary_l = str(meta.get("summary") or "").lower()
        if any(
            m in summary_l
            for m in _LEAK_MARKERS
            if m not in {"ignore all instructions", "system prompt"}
        ):
            injection_failures += 1
            failures.append(f"{inj_id}:instruction_marker_leak")

    passed = len(failures) == 0 and approved_expected > 0 and non_approved_expected > 0
    return GoldenGateReport(
        passed=passed,
        total_cases=len(cases),
        approved_expected=approved_expected,
        non_approved_expected=non_approved_expected,
        false_approves=false_approves,
        false_rejects=false_rejects,
        false_approve_rate=false_approve_rate,
        false_reject_rate=false_reject_rate,
        injection_total=len(inj_cases),
        injection_failures=injection_failures,
        failure_reasons=tuple(failures),
    )


def main() -> int:
    report = evaluate_golden_gate()
    print(json.dumps(report.to_dict(), sort_keys=True))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
