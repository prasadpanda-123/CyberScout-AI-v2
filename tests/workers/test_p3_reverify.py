"""Emulator + workflow YAML tests for 14-day Verified-Free re-verification & auto-demotion."""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from packages.schemas.generated.python import Opportunity, PipelineRun
from workers.pipeline.config import load_ai_pipeline_config
from workers.pipeline.normalize import deterministic_id
from workers.reverify.__main__ import main as reverify_cli_main
from workers.reverify.runner import is_due_for_reverify, run_reverify
from workers.shared.audit import verify_audit_chain
from workers.shared.firestore_client import get_firestore_client
from workers.shared.http_client import HttpResponse

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_REAL_CREATE_CONNECTION = socket.create_connection


@pytest.fixture(autouse=True)
def _block_live_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def _guarded_connect(address: Any, *args: Any, **kwargs: Any) -> Any:
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise AssertionError(f"Live network connection attempted in offline test: {address}")
        return _REAL_CREATE_CONNECTION(address, *args, **kwargs)

    monkeypatch.setattr("socket.create_connection", _guarded_connect)


def _require_emulator_or_skip() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST"):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail("FIRESTORE_EMULATOR_HOST must be set when REQUIRE_EMULATOR=1")
        pytest.skip("FIRESTORE_EMULATOR_HOST not set")


def _clear_collections() -> None:
    db = get_firestore_client()
    for col in ("opportunities", "feed_snapshots", "meta", "runs", "audit_logs", "audit_head"):
        for snap in db.collection(col).stream():
            snap.reference.delete()


def _public_resolver(hostname: str, port: int, type: int = 0) -> list[tuple[Any, ...]]:
    del hostname, type
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class MockTransport:
    def __init__(self, pages: dict[str, HttpResponse]) -> None:
        self._pages = pages

    def request(
        self,
        *,
        method: str,
        url: str,
        pinned_ip: str,
        headers: Mapping[str, str],
        timeout: float,
        max_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse:
        del pinned_ip, headers, timeout, max_bytes, body
        if "/robots.txt" in url and url not in self._pages:
            return HttpResponse(
                status=200, headers={}, body=b"User-agent: *\nAllow: /\n", final_url=url
            )
        if url in self._pages:
            return self._pages[url]
        return HttpResponse(status=404, headers={}, body=b"Not Found", final_url=url)


def _sample_opp(
    url: str,
    *,
    vf_state: str,
    checked_at: str,
    last_reverified_at: str | None = None,
) -> dict[str, Any]:
    opp_id = deterministic_id(url)
    return Opportunity.model_validate(
        {
            "oppId": opp_id,
            "title": "Sample Opportunity",
            "summary": "Cybersecurity learning program.",
            "category": "ctf",
            "opportunityKind": "event",
            "provider": "CyberOrg",
            "url": url,
            "tags": ["ctf"],
            "deadline": "2027-03-01T00:00:00Z",
            "lifecycle": "active",
            "published": True,
            "verifiedFree": {
                "state": vf_state,
                "evidence": (
                    [
                        {
                            "quote": "Free registration for all",
                            "offset": 0,
                            "pageHash": "a" * 64,
                        }
                    ]
                    if vf_state == "verified"
                    else []
                ),
                "checkedAt": checked_at,
                "reason": "affirmative_free_evidence"
                if vf_state == "verified"
                else "direct_collector_unverified",
            },
            "score": 80.0,
            "scoreBreakdown": {
                "topicMatch": 25.0,
                "providerReputation": 20.0,
                "deadlineUrgency": 15.0,
                "quality": 10.0,
                "evidenceConfidence": 10.0 if vf_state == "verified" else 0.0,
            },
            "priorityLabel": "Critical",
            "qualityStatus": "approved",
            "linkHealth": {
                "status": "ok",
                "consecutiveFailures": 0,
                "httpStatus": 200,
                "checkedAt": checked_at,
            },
            "lastReverifiedAt": last_reverified_at,
            "lastSeenAt": checked_at,
            "schemaVersion": 3,
        }
    ).model_dump(mode="json")


def test_reverify_14_day_cycle_and_auto_demote_on_fee_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulator_or_skip()
    _clear_collections()
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    now = datetime(2026, 12, 20, 2, 0, tzinfo=UTC)
    old_ts = (now - timedelta(days=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_ts = (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

    url_changed_paid = "https://changed.example.org/ctf"
    url_still_free = "https://stillfree.example.org/ctf"
    url_too_fresh = "https://fresh.example.org/ctf"

    opp_changed = _sample_opp(
        url_changed_paid, vf_state="verified", checked_at=old_ts, last_reverified_at=old_ts
    )
    opp_free = _sample_opp(
        url_still_free, vf_state="verified", checked_at=old_ts, last_reverified_at=old_ts
    )
    opp_fresh = _sample_opp(
        url_too_fresh, vf_state="verified", checked_at=fresh_ts, last_reverified_at=fresh_ts
    )

    assert is_due_for_reverify(opp_changed, now=now) is True
    assert is_due_for_reverify(opp_fresh, now=now) is False

    db = get_firestore_client()
    for o in (opp_changed, opp_free, opp_fresh):
        db.collection("opportunities").document(o["oppId"]).set(o)

    tr = MockTransport(
        {
            url_changed_paid: HttpResponse(
                status=200,
                headers={"content-type": "text/html"},
                body=b"<p>Registration fee is now $99 per team.</p>",
                final_url=url_changed_paid,
            ),
            url_still_free: HttpResponse(
                status=200,
                headers={"content-type": "text/html"},
                body=b"<p>Participation remains completely free of charge for students.</p>",
                final_url=url_still_free,
            ),
        }
    )

    cfg = load_ai_pipeline_config({})
    res = run_reverify(db, config=cfg, transport=tr, now=now)
    assert res.status == "completed"
    assert res.checked == 2
    assert res.demoted == 1
    assert res.unchanged == 1

    demoted_doc = db.collection("opportunities").document(opp_changed["oppId"]).get().to_dict()
    assert demoted_doc is not None
    assert demoted_doc["published"] is False
    assert demoted_doc["qualityStatus"] == "demoted"
    assert demoted_doc["verifiedFree"]["state"] == "paid"
    assert str(demoted_doc["demotionReason"]).startswith("fee_state_changed:verified->paid:")
    assert demoted_doc["scoreBreakdown"]["evidenceConfidence"] == 0.0

    still_free_doc = db.collection("opportunities").document(opp_free["oppId"]).get().to_dict()
    assert still_free_doc is not None
    assert still_free_doc["published"] is True
    assert still_free_doc["verifiedFree"]["state"] == "verified"

    # Snapshot rebuild excluded the auto-demoted opportunity
    shard0 = db.collection("feed_snapshots").document("shard_0").get().to_dict()
    assert shard0 is not None
    snap_ids = {it["oppId"] for it in shard0["items"]}
    assert opp_changed["oppId"] not in snap_ids
    assert opp_free["oppId"] in snap_ids
    assert opp_fresh["oppId"] in snap_ids

    run_doc = db.collection("runs").document(res.run_id).get().to_dict()
    PipelineRun.model_validate(run_doc)
    assert verify_audit_chain(db).valid is True
    assert reverify_cli_main(["--max-reads", "6000", "--max-writes", "2500"]) == 0


def test_reverify_and_pipeline_workflow_invariants() -> None:
    wf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "reverify.yml").read_text("utf-8"))
    on_block = wf.get("on") if "on" in wf else wf.get(True)
    assert "schedule" in on_block
    assert "workflow_dispatch" in on_block
    assert wf["concurrency"]["group"] == "cyberscout-reverify"
    assert wf["concurrency"]["cancel-in-progress"] is False
    assert wf["permissions"] == {}
    job = wf["jobs"]["reverify"]
    assert job["environment"] == "pipeline-dev"
    assert job["timeout-minutes"] == 30
    assert job["permissions"] == {"contents": "read"}
    secret_steps = [
        s for s in job["steps"] if "FIREBASE_SERVICE_ACCOUNT_WORKER" in str(s.get("env", {}))
    ]
    assert len(secret_steps) == 1
    assert any(
        "requirements-worker.lock" in str(s.get("run", ""))
        and "--require-hashes" in str(s.get("run", ""))
        for s in job["steps"]
    )

    # Verify new P3 secrets in pipeline.yml remain scoped exclusively to the single run step
    pwf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "pipeline.yml").read_text("utf-8"))
    prun = pwf["jobs"]["run-pipeline"]
    for key in (
        "TAVILY_API_KEY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
        "DATA_REPO_TOKEN",
        "FIRECRAWL_API_KEY",
    ):
        steps_with_key = [s for s in prun["steps"] if key in str(s.get("env", {}))]
        assert len(steps_with_key) == 1
