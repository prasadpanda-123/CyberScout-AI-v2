"""Emulator API tests for P3 Quarantine Review (list, view evidence, audited overrides)."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request

import pyotp
import pytest
from cryptography.fernet import Fernet

from apps.api import create_app
from packages.schemas.generated.python import Candidate, Opportunity
from scripts.bootstrap_admin import bootstrap_admin
from workers.pipeline.normalize import deterministic_id
from workers.shared.audit import verify_audit_chain
from workers.shared.firestore_client import get_firestore_client

_SIGNING = "quarantineTest_AdminSigningKey_32plus_chars_secure"
_FERNET = Fernet.generate_key().decode("ascii")
_UNSUB = "quarantineTest_UnsubKey_32plus_chars_secure_v2"


def _require_emulators_or_skip() -> None:
    if not os.environ.get("FIRESTORE_EMULATOR_HOST") or not os.environ.get(
        "FIREBASE_AUTH_EMULATOR_HOST"
    ):
        if os.environ.get("REQUIRE_EMULATOR") == "1":
            pytest.fail("Auth + Firestore emulators required when REQUIRE_EMULATOR=1")
        pytest.skip("Emulators not running")


def _clear_all() -> None:
    db = get_firestore_client()
    for col in (
        "admins",
        "admin_sessions",
        "login_attempts",
        "audit_logs",
        "audit_head",
        "candidates",
        "opportunities",
        "feed_snapshots",
        "meta",
        "runs",
    ):
        for snap in db.collection(col).stream():
            snap.reference.delete()

    auth_host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
    project_id = os.environ.get("FIREBASE_PROJECT_ID", "demo-cyberscout")
    req = urllib.request.Request(  # noqa: S310
        f"http://{auth_host}/emulator/v1/projects/{project_id}/accounts",
        method="DELETE",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        assert resp.status == 200


def _sign_in_emulator(email: str, password: str) -> str:
    auth_host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
    url = (
        f"http://{auth_host}/identitytoolkit.googleapis.com/v1/"
        "accounts:signInWithPassword?key=demo-api-key"
    )
    payload = json.dumps({"email": email, "password": password, "returnSecureToken": True}).encode(
        "utf-8"
    )
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )  # noqa: S310
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        return str(json.loads(resp.read().decode("utf-8"))["idToken"])


def _extract_secret(uri: str) -> str:
    from urllib.parse import parse_qs, urlparse

    return parse_qs(urlparse(uri).query)["secret"][0]


def test_quarantine_review_list_view_and_audited_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulators_or_skip()
    _clear_all()
    monkeypatch.setenv("ADMIN_TOKEN_SIGNING_KEY", _SIGNING)
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", _FERNET)
    monkeypatch.setenv("UNSUB_HMAC_KEY", _UNSUB)
    monkeypatch.setenv("ALLOWED_ORIGIN", "https://cyberscout-dev.web.app")
    monkeypatch.setenv("FIREBASE_PROJECT_ID", "demo-cyberscout")

    editor = bootstrap_admin(
        email="mod-editor@example.com", password="StrongPassword!2026", role="editor"
    )
    id_tok = _sign_in_emulator("mod-editor@example.com", "StrongPassword!2026")

    app = create_app({"TESTING": True})
    client = app.test_client()
    login_r = client.post(
        "/auth/admin/login",
        json={
            "idToken": id_tok,
            "totpCode": pyotp.TOTP(_extract_secret(editor.provisioning_uri)).now(),
        },
    )
    assert login_r.status_code == 200
    bearer = login_r.get_json()["accessToken"]
    hdrs = {"Authorization": f"Bearer {bearer}"}

    db = get_firestore_client()
    url_a = "https://quarantined.example.org/fellowship-a"
    url_b = "https://quarantined.example.org/course-b"
    id_a = deterministic_id(url_a)
    id_b = deterministic_id(url_b)
    page_hash = hashlib.sha256(b"7-day free trial then paid").hexdigest()

    for cid, url, title, reason in (
        (id_a, url_a, "Quarantined Fellowship A", "conditional_free"),
        (id_b, url_b, "Quarantined Course B", "insufficient_free_evidence"),
    ):
        cand = Candidate.model_validate(
            {
                "id": cid,
                "url": url,
                "sourceId": "tavily-discovery",
                "state": "QUARANTINED",
                "markdownHash": page_hash,
                "extractMeta": {
                    "contentHash": page_hash,
                    "sizeBytes": 1200,
                    "extractor": "own_fetcher",
                    "excerpts": [{"text": "7-day free trial then paid", "offset": 0}],
                },
                "classification": {
                    "title": title,
                    "category": "internship",
                    "opportunityKind": "opportunity",
                    "provider": "SponsorOrg",
                    "deadline": "2027-04-01T00:00:00Z",
                    "summary": f"{title} summary",
                    "tags": ["cyber"],
                },
                "classificationSafety": {
                    "provider": "groq",
                    "model": "openai/gpt-oss-20b",
                    "injectionFlagged": False,
                    "flaggedPatterns": [],
                    "fallbackUsed": False,
                },
                "verification": {
                    "rule": "p3_rule_engine_v1",
                    "reason": reason,
                    "evidence": [
                        {"quote": "7-day free trial then paid", "offset": 0, "pageHash": page_hash}
                    ],
                },
                "retries": 0,
                "lastError": reason,
                "schemaVersion": 4,
            }
        ).model_dump(mode="json")
        db.collection("candidates").document(cid).set(cand)

    # 1. Unauthorized rejected
    assert client.get("/admin/api/candidates/quarantine").status_code == 401

    # 2. List & view evidence
    list_r = client.get("/admin/api/candidates/quarantine", headers=hdrs)
    assert list_r.status_code == 200
    assert len(list_r.get_json()["items"]) == 2

    view_r = client.get(f"/admin/api/candidates/quarantine/{id_a}", headers=hdrs)
    assert view_r.status_code == 200
    body = view_r.get_json()
    assert body["candidate"]["extractMeta"]["excerpts"][0]["text"] == "7-day free trial then paid"

    assert (
        client.get("/admin/api/candidates/quarantine/not-a-hex-id", headers=hdrs).status_code == 400
    )
    assert (
        client.get(f"/admin/api/candidates/quarantine/{'f' * 64}", headers=hdrs).status_code == 404
    )

    # 3. Missing/blank reason fails closed 400 (and logs failure audit)
    no_reason = client.post(
        f"/admin/api/candidates/quarantine/{id_a}/approve",
        headers=hdrs,
        json={"reason": "   "},
    )
    assert no_reason.status_code == 400
    assert no_reason.get_json()["error"] == "reason_required"

    # 4. Approve override with mandatory reason -> published=True, honest unverified kept!
    ok_app = client.post(
        f"/admin/api/candidates/quarantine/{id_a}/approve",
        headers=hdrs,
        json={"reason": "Confirmed free student cohort with organizer"},
    )
    assert ok_app.status_code == 200
    opp_a = ok_app.get_json()["opportunity"]
    Opportunity.model_validate(opp_a)
    assert opp_a["published"] is True
    assert opp_a["verifiedFree"]["state"] == "unverified"  # Honesty invariant!
    assert opp_a["reviewOverride"]["reason"] == "Confirmed free student cohort with organizer"
    assert opp_a["reviewOverride"]["byUid"] == editor.uid

    # 5. Reject decision -> marks REJECTED, keeps out of snapshots
    ok_rej = client.post(
        f"/admin/api/candidates/quarantine/{id_b}/decision",
        headers=hdrs,
        json={"decision": "reject", "reason": "Requires paid tuition fee"},
    )
    assert ok_rej.status_code == 200
    assert ok_rej.get_json()["candidate"]["state"] == "REJECTED"

    # Rejecting already-promoted opportunity hides & unpublishes it cleanly!
    hide_a = client.post(
        f"/admin/api/candidates/quarantine/{id_a}/reject",
        headers=hdrs,
        json={"reason": "Sponsor ended free track"},
    )
    assert hide_a.status_code == 200
    assert db.collection("opportunities").document(id_a).get().to_dict()["published"] is False

    # 6. Admin quarantine/stats exposes state counts, carry-over backlog, and latest yield funnel.
    assert client.get("/admin/api/quarantine/stats").status_code == 401
    deferred_cid = deterministic_id("https://deferred.example.org/open-ctf")
    db.collection("candidates").document(deferred_cid).set(
        {
            "id": deferred_cid,
            "url": "https://deferred.example.org/open-ctf",
            "sourceId": "tavily-discovery",
            "state": "EXTRACTED",
            "retries": 0,
            "deferredCount": 1,
            "lastError": "provider_unavailable:gemini_http_503",
            "extractedAt": "2026-12-12T09:00:00Z",
            "schemaVersion": 4,
        }
    )
    db.collection("runs").document("run-stats-latest").set(
        {
            "id": "run-stats-latest",
            "trigger": "cron",
            "startedAt": "2026-12-12T10:00:00Z",
            "finishedAt": "2026-12-12T10:02:00Z",
            "stages": {},
            "status": "completed",
            "carryOver": {
                "carriedOverFromEarlierRuns": 1,
                "deferredThisRun": 1,
                "candidateStates": {"EXTRACTED": 1, "REJECTED": 2},
            },
            "discoveryFunnel": {
                "urlsReturned": 15,
                "urlsAccepted": 15,
                "urlsUntrustedRejected": 0,
                "extractSkipped": 6,
                "extractFailed": 0,
                "extracted": 9,
                "classified": 8,
                "verified": 8,
                "approved": 5,
                "rejected": 2,
                "quarantined": 1,
                "deferred": 1,
            },
            "schemaVersion": 5,
        }
    )
    stats_r = client.get("/admin/api/quarantine/stats", headers=hdrs)
    assert stats_r.status_code == 200
    stats_body = stats_r.get_json()
    assert stats_body["totalCandidates"] == 3
    assert stats_body["carryOverQueue"] == 1
    assert stats_body["candidateStates"]["EXTRACTED"] == 1
    assert stats_body["candidateStates"]["REJECTED"] == 2
    assert stats_body["latestRun"]["id"] == "run-stats-latest"
    assert stats_body["latestRun"]["discoveryFunnel"]["approved"] == 5
    assert stats_body["latestRun"]["discoveryFunnel"]["deferred"] == 1
    assert client.get("/admin/api/candidates/quarantine/stats", headers=hdrs).status_code == 200

    # Audit chain remained valid across list, view, stats, errors, approve, and reject overrides!
    chain = verify_audit_chain(db)
    assert chain.valid is True
    actions = {(s.to_dict() or {}).get("action") for s in db.collection("audit_logs").stream()}
    assert {
        "quarantine.list",
        "quarantine.view",
        "quarantine.stats",
        "quarantine.approve",
        "quarantine.reject",
    } <= actions
