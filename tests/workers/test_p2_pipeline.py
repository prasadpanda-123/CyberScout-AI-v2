"""Comprehensive offline + Firestore Emulator tests for P2 Discovery Pipeline core."""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import logging
import os
import socket
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
import yaml

from packages.schemas.generated.python import FeedSeedConfig, Opportunity, PipelineRun, SourceConfig
from workers.pipeline.__main__ import resolve_exit_code
from workers.pipeline.collectors import (
    COLLECTOR_ORDER,
    DEFAULT_SEED_SOURCES,
    DEPRECATED_GITHUB_SEARCH_URL,
    collect_source,
    load_seed_rss_sources,
)
from workers.pipeline.normalize import (
    canonicalize_url,
    deterministic_id,
    is_fuzzy_duplicate,
    to_snapshot_summary,
)
from workers.pipeline.runner import PipelineResult, run_pipeline
from workers.shared.audit import verify_audit_chain
from workers.shared.firestore_client import get_firestore_client
from workers.shared.honesty import (
    assert_honest_claim_text,
    can_claim_verified_free,
    format_email_opportunity_copy,
    verification_badge_label,
)
from workers.shared.http_client import (
    USER_AGENT,
    HttpResponse,
    ResponseTooLargeError,
    UnsafeUrlError,
    check_link_health,
    check_robots_allowed,
    safe_fetch,
    validate_public_url,
)
from workers.shared.logging_utils import configure_worker_logger
from workers.shared.migrations import migrate_candidate, migrate_opportunity
from workers.shared.quota import QuotaExceededError, QuotaSession

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "p2"
_REAL_CREATE_CONNECTION = socket.create_connection


@pytest.fixture(autouse=True)
def _block_live_network_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail if any test attempts a non-localhost network connection."""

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


def _clear_pipeline_collections() -> None:
    db = get_firestore_client()
    for col in (
        "sources",
        "candidates",
        "opportunities",
        "feed_snapshots",
        "meta",
        "runs",
        "audit_logs",
        "audit_head",
    ):
        for snap in db.collection(col).stream():
            snap.reference.delete()


def _public_resolver(hostname: str, port: int, type: int = 0) -> list[tuple[Any, ...]]:
    del hostname, type
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class RecordedFixtureTransport:
    """Offline recorded-fixture HTTP transport (zero real network I/O)."""

    def __init__(self, routes: dict[str, list[HttpResponse] | HttpResponse]) -> None:
        self._routes = routes
        self.calls: list[dict[str, Any]] = []
        self._cursors: dict[str, int] = {}

    def request(
        self,
        *,
        method: str,
        url: str,
        pinned_ip: str,
        headers: Mapping[str, str],
        timeout: float,
        max_bytes: int,
    ) -> HttpResponse:
        del timeout
        self.calls.append(
            {"method": method, "url": url, "pinned_ip": pinned_ip, "headers": dict(headers)}
        )
        key = f"{method.upper()} {url}"
        entry = self._routes.get(key) or self._routes.get(url)
        if entry is None:
            parsed = urlparse(url)
            if parsed.path == "/robots.txt":
                return HttpResponse(
                    status=200,
                    headers={"content-type": "text/plain"},
                    body=(FIXTURES_DIR / "robots_allow.txt").read_bytes(),
                    final_url=url,
                )
            if method.upper() == "HEAD":
                return HttpResponse(status=200, headers={}, body=b"", final_url=url)
            return HttpResponse(status=404, headers={}, body=b"Not Found", final_url=url)

        if isinstance(entry, list):
            idx = min(self._cursors.get(key, 0), len(entry) - 1)
            self._cursors[key] = idx + 1
            resp = entry[idx]
        else:
            resp = entry

        if len(resp.body) > max_bytes:
            raise ResponseTooLargeError("Simulated max_bytes exceeded")

        if method.upper() == "GET":
            inm = headers.get("If-None-Match")
            ims = headers.get("If-Modified-Since")
            if (inm and resp.etag and inm == resp.etag) or (
                ims and resp.last_modified and ims == resp.last_modified
            ):
                return HttpResponse(
                    status=304,
                    headers=resp.headers,
                    body=b"",
                    final_url=resp.final_url,
                    not_modified=True,
                    etag=resp.etag,
                    last_modified=resp.last_modified,
                )
        return resp


def _seed_recorded_sources(db: Any) -> None:
    sources = [
        # Seed intentionally out of collector priority order to prove runner enforces priority.
        {
            "id": "rss-secgrants",
            "type": "rss",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "consecutiveFailureDays": 0,
            "feedUrl": "https://feeds.example.org/secgrants.xml",
            "schemaVersion": 1,
        },
        {
            "id": "ctftime-events",
            "type": "ctftime",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "consecutiveFailureDays": 0,
            "feedUrl": "https://ctftime.org/api/v1/events/?limit=25",
            "schemaVersion": 1,
        },
        {
            "id": "github-search",
            "type": "github",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "consecutiveFailureDays": 0,
            "feedUrl": "https://api.github.com/search/repositories?q=topic:ctf",
            "schemaVersion": 1,
        },
    ]
    for src in sources:
        SourceConfig.model_validate(src)
        db.collection("sources").document(src["id"]).set(src)


def _default_fixture_transport() -> RecordedFixtureTransport:
    gh_bytes = (FIXTURES_DIR / "github_search_sample.json").read_bytes()
    ctf_bytes = (FIXTURES_DIR / "ctftime_events_sample.json").read_bytes()
    rss_bytes = (FIXTURES_DIR / "rss_feed_sample.xml").read_bytes()
    return RecordedFixtureTransport(
        {
            "https://api.github.com/search/repositories?q=topic:ctf": HttpResponse(
                status=200,
                headers={
                    "etag": '"gh-v1"',
                    "last-modified": "Tue, 01 Dec 2026 00:00:00 GMT",
                    "x-ratelimit-remaining": "28",
                },
                body=gh_bytes,
                final_url="https://api.github.com/search/repositories?q=topic:ctf",
                etag='"gh-v1"',
                last_modified="Tue, 01 Dec 2026 00:00:00 GMT",
            ),
            "https://ctftime.org/api/v1/events/?limit=25": HttpResponse(
                status=200,
                headers={"etag": '"ctf-v1"'},
                body=ctf_bytes,
                final_url="https://ctftime.org/api/v1/events/?limit=25",
                etag='"ctf-v1"',
            ),
            "https://feeds.example.org/secgrants.xml": HttpResponse(
                status=200,
                headers={"etag": '"rss-v1"'},
                body=rss_bytes,
                final_url="https://feeds.example.org/secgrants.xml",
                etag='"rss-v1"',
            ),
        }
    )


def test_ssrf_guard_robots_tos_conditionals_and_link_health_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.org/file",
        "https://user:pass@example.org/",
        "https://www.linkedin.com/jobs/view/1",
        "https://lnkd.in/abc",
    ):
        with pytest.raises(UnsafeUrlError):
            validate_public_url(bad_url, resolver=_public_resolver)

    for private_ip in (
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):

        def _priv_res(h: str, p: int, type: int = 0, ip: str = private_ip) -> list[tuple[Any, ...]]:
            del h, type
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return [(fam, socket.SOCK_STREAM, 6, "", (ip, p))]

        with pytest.raises(UnsafeUrlError):
            validate_public_url("https://metadata.example.org/latest", resolver=_priv_res)

    # Redirects to private targets or > 3 hops fail closed; Auth stripped on cross-origin redirect
    transport = RecordedFixtureTransport(
        {
            "GET https://public.example.org/hop1": HttpResponse(
                status=302,
                headers={"location": "https://www.linkedin.com/trap"},
                body=b"",
                final_url="https://public.example.org/hop1",
            ),
            "GET https://public.example.org/auth-redir": HttpResponse(
                status=302,
                headers={"location": "https://other.example.org/dest"},
                body=b"",
                final_url="https://public.example.org/auth-redir",
            ),
            "GET https://other.example.org/dest": HttpResponse(
                status=200,
                headers={},
                body=b"ok",
                final_url="https://other.example.org/dest",
            ),
            "https://blocked.example.org/robots.txt": HttpResponse(
                status=200,
                headers={},
                body=(FIXTURES_DIR / "robots_disallow.txt").read_bytes(),
                final_url="https://blocked.example.org/robots.txt",
            ),
            "HEAD https://range.example.org/opp": HttpResponse(
                status=405,
                headers={},
                body=b"",
                final_url="https://range.example.org/opp",
            ),
            "GET https://range.example.org/opp": HttpResponse(
                status=206,
                headers={},
                body=b"ok",
                final_url="https://range.example.org/opp",
            ),
        }
    )

    with pytest.raises(UnsafeUrlError):
        safe_fetch("https://public.example.org/hop1", transport=transport)

    redir_ok = safe_fetch(
        "https://public.example.org/auth-redir",
        extra_headers={"Authorization": "Bearer secret-tok", "Cookie": "session=bad"},
        transport=transport,
    )
    assert redir_ok.status == 200
    assert transport.calls[-2]["headers"]["User-Agent"] == USER_AGENT
    assert "Cookie" not in transport.calls[-2]["headers"]
    assert "Authorization" not in transport.calls[-1]["headers"]

    assert check_robots_allowed("https://blocked.example.org/feed", transport=transport) is False

    link_probe = check_link_health("https://range.example.org/opp", transport=transport)
    assert link_probe.ok is True
    assert link_probe.method_used == "GET_RANGE"
    assert link_probe.http_status == 206


def test_full_pipeline_priority_publish_snapshots_crash_resume_and_idempotent_rerun(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulator_or_skip()
    _clear_pipeline_collections()
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    db = get_firestore_client()
    _seed_recorded_sources(db)
    transport = _default_fixture_transport()
    log_stream = io.StringIO()
    logger = configure_worker_logger("cyberscout.worker.test")
    for h in logger.handlers:
        if isinstance(h, logging.StreamHandler):
            h.setStream(log_stream)

    # 1. Crash mid-run right after 'normalize' (before 'promote' & 'publish' commit).
    def _crash_after_normalize(stage_name: str) -> None:
        if stage_name == "normalize":
            raise RuntimeError("simulated worker crash mid-run")

    with pytest.raises(RuntimeError, match="simulated worker crash"):
        run_pipeline(
            db,
            trigger="manual",
            transport=transport,
            github_token="ghp_testSecretToken_ShouldNeverLog",
            logger=logger,
            on_after_stage=_crash_after_normalize,
        )

    # Confirm priority collector order: github -> ctftime -> rss
    collect_urls = [c["url"] for c in transport.calls if "/robots.txt" in c["url"]]
    assert [urlparse(u).hostname for u in collect_urls] == [
        "api.github.com",
        "ctftime.org",
        "feeds.example.org",
    ]
    # No opportunities published yet after pre-publish crash
    assert list(db.collection("opportunities").stream()) == []
    assert len(list(db.collection("runs").stream())) == 1
    crashed_run = list(db.collection("runs").stream())[0].to_dict()
    assert crashed_run is not None
    assert crashed_run["status"] == "failed"

    # Simulate an orphaned unexpired lease left behind by the crashed run on one APPROVED
    # candidate: resume must reclaim dead-run leases immediately without waiting 15 minutes.
    approved_cands = [
        s
        for s in db.collection("candidates").stream()
        if (s.to_dict() or {}).get("state") == "APPROVED"
    ]
    # 14 APPROVED candidates (10 GitHub + 2 CTFtime + 2 RSS where mirror shares oppId)
    assert len(approved_cands) == 14
    orphan_ref = approved_cands[0].reference
    orphan_ref.update(
        {
            "lease": {
                "holder": crashed_run["id"],
                "expiresAt": (datetime.now(UTC) + timedelta(minutes=15)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            }
        }
    )

    # 2. Resume run cleanly from Firestore state (zero duplicates!)
    resumed = run_pipeline(
        db,
        trigger="cron",
        transport=transport,
        github_token="ghp_testSecretToken_ShouldNeverLog",
        logger=logger,
    )
    assert resumed.status == "completed"
    assert resumed.writes <= 2000
    assert resumed.reads <= 5000

    # Verify Run telemetry schema + Audit chain
    run_doc = db.collection("runs").document(resumed.run_id).get().to_dict()
    PipelineRun.model_validate(run_doc)
    assert run_doc is not None and run_doc["quota"] is not None
    assert verify_audit_chain(db).valid is True

    opps = {s.id: (s.to_dict() or {}) for s in db.collection("opportunities").stream()}
    # Expected 13 promoted opportunities (10 GitHub + 2 CTFtime + 1 non-mirror RSS):
    # - 8 GitHub resource repos (published=True, category='resource', opportunityKind='resource')
    # - 2 GitHub opportunity repos (OpenVRP bounty & CyberFellows internship, published=True)
    # - ctftime 25001 Global Cyber Cup 2026 (active, published=True, kind='event'; mirror collapsed)
    # - ctftime 25002 Expired Old CTF 2020 (expired, published=False, kind='event')
    # - rss Open Cyber Fellowship 2026 (active, published=True; HTML stripped & utm stripped)
    assert len(opps) == 13
    for opp_data in opps.values():
        Opportunity.model_validate(opp_data)
        assert opp_data["verifiedFree"]["state"] == "unverified"
        assert opp_data["verifiedFree"]["evidence"] == []
        assert opp_data["scoreBreakdown"]["evidenceConfidence"] == 0.0
        email_line = format_email_opportunity_copy(opp_data)
        assert "Verified Free" not in email_line
        assert "100% free" not in email_line.lower()

    published_opps = [o for o in opps.values() if o["published"] is True]
    unpublished_opps = [o for o in opps.values() if o["published"] is False]
    assert len(published_opps) == 12
    assert len(unpublished_opps) == 1
    assert "Expired Old CTF 2020" in unpublished_opps[0]["title"]

    ctftime_id = deterministic_id("https://ctftime.org/event/25001")
    assert opps[ctftime_id]["opportunityKind"] == "event"

    fellowship_id = deterministic_id(canonicalize_url("https://grants.example.org/fellowship"))
    assert fellowship_id in opps
    assert "<p>" not in opps[fellowship_id]["summary"]
    assert "utm_source" not in opps[fellowship_id]["url"]

    # Fuzzy duplicate mirror URL was NOT promoted separately
    mirror_id = deterministic_id("https://mirror.example.org/global-cyber-cup-mirror")
    assert mirror_id not in opps
    assert is_fuzzy_duplicate(
        "Global Cyber Cup 2026",
        "CyberCup Team",
        "Global Cyber Cup 2026",
        "CyberCup Team",
    )

    # Quarantined candidate stayed in candidates with state=QUARANTINED
    trial_id = deterministic_id("https://cloudlab.example.org/trial")
    trial_cand = db.collection("candidates").document(trial_id).get().to_dict()
    assert trial_cand is not None and trial_cand["state"] == "QUARANTINED"

    # feed_snapshots/shard_0 excludes resources; resources_shard_0 holds the 8 GitHub resources
    feed_ver = db.collection("meta").document("feed_version").get().to_dict()
    assert feed_ver is not None and feed_ver["version"] == 1
    assert feed_ver["totalPublished"] == 4
    assert feed_ver["resourcesPublished"] == 8
    shard0 = db.collection("feed_snapshots").document("shard_0").get().to_dict()
    assert shard0 is not None and shard0["count"] == 4
    assert len(shard0["items"]) == 4
    assert all(
        item["category"] != "resource" and item["opportunityKind"] != "resource"
        for item in shard0["items"]
    )
    assert all(
        item["verifiedFreeState"] == "unverified" and item["verifiedBadge"] is None
        for item in shard0["items"]
    )
    res_shard0 = db.collection("feed_snapshots").document("resources_shard_0").get().to_dict()
    assert res_shard0 is not None and res_shard0["count"] == 8
    assert all(item["opportunityKind"] == "resource" for item in res_shard0["items"])

    # 3. Re-run idempotently: conditional ETag hits 304 Not Modified; zero duplicate docs or bump
    calls_before = len(transport.calls)
    rerun = run_pipeline(
        db,
        trigger="cron",
        transport=transport,
        github_token="ghp_testSecretToken_ShouldNeverLog",
        logger=logger,
    )
    assert rerun.status == "completed"
    assert len(list(db.collection("opportunities").stream())) == 13
    assert db.collection("meta").document("feed_version").get().to_dict()["version"] == 1
    # Verify If-None-Match was actually sent on conditional re-run
    get_headers = [
        c["headers"]
        for c in transport.calls[calls_before:]
        if c["method"] == "GET" and "/robots.txt" not in c["url"]
    ]
    assert any("If-None-Match" in h for h in get_headers)

    # Verify public CI logs contain counts/IDs/telemetry only and zero secrets/emails/HTML
    logs = log_stream.getvalue()
    assert "ghp_testSecretToken_ShouldNeverLog" not in logs
    assert "<p>" not in logs
    assert "PIPELINE_ENABLED" not in logs
    assert "@" not in logs
    assert '"rate_limit_remaining":28' in logs
    assert '"total_count":11' in logs
    assert '"archived":1' in logs
    assert list(COLLECTOR_ORDER) == ["github", "ctftime", "rss"]


def test_write_budget_250_items_within_2000_writes_and_5000_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulator_or_skip()
    _clear_pipeline_collections()
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    db = get_firestore_client()
    items_xml = "\n".join(
        f"""
        <item>
          <title>Free Cyber Opportunity {i}</title>
          <author>Provider-{i}</author>
          <link>https://opps.example.org/item/{i}</link>
          <description>Free cybersecurity training challenge lab #{i} for students.</description>
          <category>training</category>
        </item>
        """
        for i in range(250)
    )
    rss_payload = (
        '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
        "<title>Bulk Feed</title><link>https://bulk.example.org/</link>"
        f"{items_xml}</channel></rss>"
    ).encode()

    db.collection("sources").document("bulk-rss").set(
        {
            "id": "bulk-rss",
            "type": "rss",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "consecutiveFailureDays": 0,
            "feedUrl": "https://bulk.example.org/feed.xml",
            "schemaVersion": 1,
        }
    )

    transport = RecordedFixtureTransport(
        {
            "https://bulk.example.org/feed.xml": HttpResponse(
                status=200,
                headers={},
                body=rss_payload,
                final_url="https://bulk.example.org/feed.xml",
            )
        }
    )

    res = run_pipeline(db, trigger="manual", transport=transport)
    assert res.status == "completed"
    assert res.writes <= 2000
    assert res.reads <= 5000
    assert res.batched_commits >= 3

    shard_meta = db.collection("feed_snapshots").document("meta").get().to_dict()
    assert shard_meta is not None
    assert shard_meta["total"] == 250
    assert shard_meta["shardCount"] == 2
    assert db.collection("feed_snapshots").document("shard_0").get().to_dict()["count"] == 200
    assert db.collection("feed_snapshots").document("shard_1").get().to_dict()["count"] == 50

    # QuotaSession fail-closed unit check
    qs = QuotaSession(db, max_reads=2, max_writes=1)
    qs.record_reads(2)
    with pytest.raises(QuotaExceededError):
        qs.record_reads(1)
    qs.queue_set(db.collection("meta").document("qtest"), {"v": 1})
    with pytest.raises(QuotaExceededError):
        qs.queue_set(db.collection("meta").document("qtest2"), {"v": 2})


def test_link_health_three_day_failures_auto_demotes_published(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_emulator_or_skip()
    _clear_pipeline_collections()
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    db = get_firestore_client()
    base_time = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    db.collection("sources").document("rss-one").set(
        {
            "id": "rss-one",
            "type": "rss",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "consecutiveFailureDays": 0,
            "feedUrl": "https://one.example.org/feed.xml",
            "schemaVersion": 1,
        }
    )
    rss_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<rss version="2.0"><channel><title>One</title><link>https://one.example.org/</link>'
        b"<item><title>Target Lab</title><link>https://target.example.org/lab</link>"
        b"<description>Free cybersecurity training lab.</description></item></channel></rss>"
    )

    routes: dict[str, list[HttpResponse] | HttpResponse] = {
        "https://one.example.org/feed.xml": HttpResponse(
            status=200, headers={}, body=rss_xml, final_url="https://one.example.org/feed.xml"
        ),
        "HEAD https://target.example.org/lab": [
            HttpResponse(
                status=200, headers={}, body=b"", final_url="https://target.example.org/lab"
            ),
            HttpResponse(
                status=500, headers={}, body=b"", final_url="https://target.example.org/lab"
            ),
            HttpResponse(
                status=500, headers={}, body=b"", final_url="https://target.example.org/lab"
            ),
            HttpResponse(
                status=500, headers={}, body=b"", final_url="https://target.example.org/lab"
            ),
        ],
    }
    transport = RecordedFixtureTransport(routes)

    opp_id = deterministic_id("https://target.example.org/lab")
    run_pipeline(db, trigger="cron", transport=transport, now=base_time)
    assert db.collection("opportunities").document(opp_id).get().to_dict()["published"] is True

    # Fail across 3 consecutive days -> 3rd failure marks broken & sets published=False
    for day_offset, expected_pub in ((1, True), (2, True), (3, False)):
        run_pipeline(
            db,
            trigger="cron",
            transport=transport,
            now=base_time + timedelta(days=day_offset),
        )
        opp = db.collection("opportunities").document(opp_id).get().to_dict()
        assert opp["published"] is expected_pub

    opp_final = db.collection("opportunities").document(opp_id).get().to_dict()
    assert opp_final["linkHealth"]["status"] == "broken"
    assert opp_final["linkHealth"]["consecutiveFailures"] == 3


def test_pipeline_workflow_yaml_invariants() -> None:
    wf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "pipeline.yml").read_text("utf-8"))
    # PyYAML parses bare `on:` as boolean True unless quoted
    on_block = wf.get("on") if "on" in wf else wf.get(True)
    crons = [item["cron"] for item in on_block["schedule"]]
    assert "30 18 * * *" in crons
    assert "0 0 1 * *" in crons
    assert "workflow_dispatch" in on_block
    assert "pull_request" not in on_block and "pull_request_target" not in on_block
    assert wf["concurrency"]["cancel-in-progress"] is False
    assert wf["permissions"] == {}
    assert "env" not in wf

    run_job = wf["jobs"]["run-pipeline"]
    assert run_job["timeout-minutes"] == 30
    assert run_job["environment"] == "pipeline-dev"
    assert run_job["permissions"] == {"contents": "read"}
    assert "env" not in run_job
    assert any(
        "--require-hashes" in str(s.get("run", ""))
        and "requirements-worker.lock" in str(s.get("run", ""))
        for s in run_job["steps"]
    )
    sa_steps = [
        s for s in run_job["steps"] if "FIREBASE_SERVICE_ACCOUNT_WORKER" in str(s.get("env", {}))
    ]
    assert len(sa_steps) == 1

    hb_job = wf["jobs"]["heartbeat"]
    assert hb_job["permissions"] == {"contents": "write"}
    assert "FIREBASE_SERVICE_ACCOUNT_WORKER" not in str(hb_job)
    hb_run = "\n".join(str(s.get("run", "")) for s in hb_job["steps"])
    assert "git push origin heartbeat" in hb_run
    assert "git push origin main" not in hb_run

    codeowners = (REPO_ROOT / ".github" / "CODEOWNERS").read_text("utf-8")
    assert ".github/workflows/**" in codeowners
    assert "/scripts/**" in codeowners
    assert "/workers/**" in codeowners


def test_honesty_guard_github_kinds_and_feeds_seed_config(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    # 1. Honesty rule: Verified Free / 100% free never emitted unless state=verified+evidence
    for vf in (
        {"state": "unverified", "evidence": []},
        {"state": "conditional_free", "evidence": [{"quote": "free tier", "pageHash": "a" * 64}]},
        {"state": "paid", "evidence": []},
        {"state": "verified", "evidence": []},
    ):
        assert can_claim_verified_free(vf) is False
        label = verification_badge_label(vf)
        assert "verified free" not in label.lower()
        assert "100% free" not in label.lower()
        with pytest.raises(ValueError):
            assert_honest_claim_text("Verified Free program", vf)
        with pytest.raises(ValueError):
            assert_honest_claim_text("100% free program", vf)

    fake_unverified_opp = {
        "oppId": "e" * 64,
        "title": "100% free Verified Free CTF Lab",
        "category": "ctf",
        "opportunityKind": "event",
        "provider": "CTFOrg",
        "url": "https://example.org/ctf",
        "lifecycle": "active",
        "score": 50.0,
        "priorityLabel": "Medium",
        "verifiedFree": {"state": "unverified", "evidence": []},
        "tags": [],
    }
    snap = to_snapshot_summary(fake_unverified_opp)
    assert snap["verifiedBadge"] is None
    assert snap["verifiedFreeState"] == "unverified"
    assert "verified free" not in snap["verificationStatus"].lower()
    email_copy = format_email_opportunity_copy(fake_unverified_opp)
    assert "100% free" not in email_copy.lower()
    assert "verified free" not in email_copy.lower()

    verified_vf = {
        "state": "verified",
        "evidence": [{"quote": "Free for all participants", "offset": 0, "pageHash": "f" * 64}],
    }
    assert can_claim_verified_free(verified_vf) is True
    assert verification_badge_label(verified_vf) == "Verified Free"

    # 2. Recorded GitHub fixture normalizes 10 items: 8 resource + 2 opportunity matches
    transport = _default_fixture_transport()
    outcome = collect_source(
        {
            "id": "github-search",
            "type": "github",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "feedUrl": "https://api.github.com/search/repositories?q=topic:ctf",
            "schemaVersion": 1,
        },
        transport=transport,
    )
    assert outcome.ok is True
    assert len(outcome.items) == 10
    resources = [i for i in outcome.items if i.category == "resource"]
    opps = [i for i in outcome.items if i.category != "resource"]
    assert len(resources) == 8
    assert all(i.opportunity_kind == "resource" for i in resources)
    assert len(opps) == 2
    assert all(i.opportunity_kind == "opportunity" for i in opps)

    # 3. feeds.seed.json: root config valid & empty; custom valid feed loads; ToS link fails
    root_seed = FeedSeedConfig.model_validate_json(
        (REPO_ROOT / "feeds.seed.json").read_text("utf-8")
    )
    assert root_seed.feeds == []
    assert load_seed_rss_sources(REPO_ROOT / "feeds.seed.json") == []

    custom_seed = tmp_path / "feeds.seed.json"
    custom_seed.write_text(
        '{"schemaVersion": 1, "feeds": [{"id": "rss-custom", "type": "rss", '
        '"feedUrl": "https://feeds.example.org/rss.xml", "enabled": true}]}',
        encoding="utf-8",
    )
    loaded = load_seed_rss_sources(custom_seed)
    assert len(loaded) == 1 and loaded[0]["id"] == "rss-custom"

    blocked_seed = tmp_path / "feeds.blocked.json"
    blocked_seed.write_text(
        '{"schemaVersion": 1, "feeds": [{"id": "rss-bad", "type": "rss", '
        '"feedUrl": "https://www.linkedin.com/jobs/feed", "enabled": true}]}',
        encoding="utf-8",
    )
    with pytest.raises(UnsafeUrlError):
        load_seed_rss_sources(blocked_seed)


def test_legacy_v1_migration_and_full_pipeline_preseeded_emulator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run against pre-existing v1 Firestore docs cleanly with snapshot rebuild & idempotence."""
    _require_emulator_or_skip()
    _clear_pipeline_collections()
    monkeypatch.setattr("workers.shared.http_client.socket.getaddrinfo", _public_resolver)

    legacy = json.loads((FIXTURES_DIR / "legacy_v1_docs.json").read_text("utf-8"))
    page_md = str(legacy["valid_markdown_page"])
    md_hash = hashlib.sha256(page_md.encode("utf-8")).hexdigest()

    # 1. Pure migration unit checks
    failing_ctf = legacy["opportunities"][0]
    res_ctf = migrate_opportunity(failing_ctf)
    assert res_ctf.doc["schemaVersion"] == 3
    assert res_ctf.doc["opportunityKind"] == "event"
    assert res_ctf.doc["verifiedFree"]["state"] == "unverified"
    assert res_ctf.doc["verifiedFree"]["evidence"] == []
    assert res_ctf.doc["scoreBreakdown"]["evidenceConfidence"] == 0.0

    # Legacy verified_free WITH matching markdown evidence upgrades cleanly to 'verified'
    verified_legacy = {
        **failing_ctf,
        "verifiedFree": {
            "state": "verified_free",
            "evidence": [
                {
                    "quote": "Verified zero-cost registration fee",
                    "offset": 35,
                    "pageHash": md_hash,
                }
            ],
            "checkedAt": "2026-12-01T00:00:00Z",
            "reason": "verified_evidence",
        },
    }
    res_verified = migrate_opportunity(verified_legacy, page_markdown=page_md)
    assert res_verified.doc["verifiedFree"]["state"] == "verified"
    assert len(res_verified.doc["verifiedFree"]["evidence"]) == 1

    # Unknown enum quarantines cleanly with reason code and published=False
    bad_enum_doc = legacy["opportunities"][2]
    res_bad = migrate_opportunity(bad_enum_doc)
    assert res_bad.quarantined is True
    assert res_bad.doc["published"] is False
    assert res_bad.doc["qualityStatus"] == "quarantined"
    assert any(r.startswith("unknown_enum:") for r in res_bad.reasons)

    # 2. Seed emulator DB with legacy v1 docs, stale verified_free snapshot, & deprecated GH query
    db = get_firestore_client()
    for doc_data in legacy["opportunities"]:
        db.collection("opportunities").document(doc_data["oppId"]).set(doc_data)
    for cand_data in legacy["candidates"]:
        db.collection("candidates").document(cand_data["id"]).set(cand_data)
    db.collection("feed_snapshots").document("shard_0").set(
        {
            "shardIndex": 0,
            "version": 1,
            "count": 1,
            "items": [{"oppId": failing_ctf["oppId"], "verifiedFreeState": "verified_free"}],
        }
    )
    db.collection("sources").document("github-cyber-opps").set(
        {
            "id": "github-cyber-opps",
            "type": "github",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "feedUrl": DEPRECATED_GITHUB_SEARCH_URL,
            "schemaVersion": 1,
        }
    )
    db.collection("sources").document("ctftime-upcoming").set(
        {
            "id": "ctftime-upcoming",
            "type": "ctftime",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "feedUrl": "https://ctftime.org/api/v1/events/?limit=25",
            "schemaVersion": 1,
        }
    )

    # Dry-run migration prints counts only and writes 0 documents
    mig_mod = importlib.import_module("migrations.001_migrate_v1_to_v2")
    dry = mig_mod.run_migration(db, apply=False)
    assert dry["dryRun"] is True
    assert dry["writes"] == 0
    assert dry["collections"]["opportunities"]["needsMigration"] == 3
    assert dry["collections"]["opportunities"]["downgradedClaims"] >= 2
    assert dry["collections"]["candidates"]["needsMigration"] == 1

    # 3. Run full pipeline WITHOUT applying batch migration first: read-time migration saves run!
    gh_bytes = (FIXTURES_DIR / "github_search_sample.json").read_bytes()
    ctf_bytes = (FIXTURES_DIR / "ctftime_events_sample.json").read_bytes()
    transport = RecordedFixtureTransport(
        {
            s["feedUrl"]: HttpResponse(
                status=200,
                headers={"x-ratelimit-remaining": "25"},
                body=gh_bytes if s["type"] == "github" else ctf_bytes,
                final_url=s["feedUrl"],
            )
            for s in DEFAULT_SEED_SOURCES
        }
    )

    res = run_pipeline(db, trigger="manual", transport=transport)
    assert res.status == "completed_with_errors"  # unknown-enum legacy doc quarantined cleanly
    assert "unknown_enum:" in json.dumps(res.stages["promote"]["errors"])

    # Legacy broken query disabled and replaced cleanly with the 3 working GitHub sources
    old_gh = db.collection("sources").document("github-cyber-opps").get().to_dict()
    assert old_gh is not None and old_gh["enabled"] is False
    for sid in ("github-cyber-programs", "github-ctf-events", "github-cyber-resources"):
        assert db.collection("sources").document(sid).get().exists

    # All opportunities & candidates upgraded to schemaVersion 3; zero legacy/unevidenced claims
    for snap in db.collection("opportunities").stream():
        d = snap.to_dict() or {}
        Opportunity.model_validate(d)
        assert d["schemaVersion"] == 3
        assert d["verifiedFree"]["state"] != "verified_free"
        if d["verifiedFree"]["state"] == "verified":
            assert can_claim_verified_free(d["verifiedFree"])
    for snap in db.collection("candidates").stream():
        assert (snap.to_dict() or {})["schemaVersion"] == 4

    bad_doc = db.collection("opportunities").document(bad_enum_doc["oppId"]).get().to_dict()
    assert bad_doc is not None
    assert bad_doc["published"] is False
    assert bad_doc["qualityStatus"] == "quarantined"

    # Rebuilt feed_snapshots contain ZERO 'verified_free' or unevidenced 'verified'
    snap_meta = db.collection("feed_snapshots").document("meta").get().to_dict()
    assert snap_meta is not None and snap_meta["schemaVersion"] == 3
    for snap in db.collection("feed_snapshots").stream():
        if snap.id == "meta":
            continue
        for item in (snap.to_dict() or {}).get("items", []):
            assert item["verifiedFreeState"] != "verified_free"
            assert item["verifiedBadge"] is None

    # 4. Re-run idempotently: zero duplicates
    opp_count_before = len(list(db.collection("opportunities").stream()))
    rerun = run_pipeline(db, trigger="cron", transport=transport)
    assert rerun.status == "completed"
    assert len(list(db.collection("opportunities").stream())) == opp_count_before


def test_per_item_isolation_and_failure_threshold_exit_codes() -> None:
    assert (
        resolve_exit_code(
            PipelineResult("r1", "completed", {}, 1, 1, 1, failure_rate=0.0, infra_failed=False),
            0.20,
        )
        == 0
    )
    assert (
        resolve_exit_code(
            PipelineResult(
                "r2", "completed_with_errors", {}, 1, 1, 1, failure_rate=0.15, infra_failed=False
            ),
            0.20,
        )
        == 0
    )
    assert (
        resolve_exit_code(
            PipelineResult(
                "r3", "completed_with_errors", {}, 1, 1, 1, failure_rate=0.25, infra_failed=False
            ),
            0.20,
        )
        == 1
    )
    assert (
        resolve_exit_code(
            PipelineResult("r4", "failed", {}, 1, 1, 1, failure_rate=0.0, infra_failed=True), 0.20
        )
        == 1
    )

    mig = migrate_candidate(
        {
            "id": "5" * 64,
            "url": "https://example.org/c",
            "sourceId": "github-search",
            "state": "WEIRD_UNKNOWN_STATE",
            "retries": 0,
            "schemaVersion": 1,
        }
    )
    assert mig.quarantined is True and mig.doc["state"] == "QUARANTINED"
    assert mig.doc["schemaVersion"] == 4

    # Direct PublishStage isolation: unevidenced 'verified' is quarantined, valid item publishes
    from workers.pipeline.stages import PipelineContext, PublishStage

    stage = PublishStage()
    good_id = "6" * 64
    bad_id = "7" * 64
    base_fields = {
        "title": "Sample CTF",
        "category": "ctf",
        "opportunityKind": "event",
        "provider": "CTFOrg",
        "url": "https://ctftime.org/event/1",
        "lifecycle": "active",
        "published": True,
        "score": 60.0,
        "scoreBreakdown": {
            "topicMatch": 20.0,
            "providerReputation": 22.0,
            "deadlineUrgency": 10.0,
            "quality": 8.0,
            "evidenceConfidence": 0.0,
        },
        "priorityLabel": "High",
        "qualityStatus": "approved",
        "linkHealth": {
            "status": "ok",
            "consecutiveFailures": 0,
            "httpStatus": 200,
            "checkedAt": "2026-12-12T00:00:00Z",
        },
        "lastSeenAt": "2026-12-12T00:00:00Z",
        "schemaVersion": 3,
    }
    good_opp = {
        **base_fields,
        "oppId": good_id,
        "verifiedFree": {
            "state": "unverified",
            "evidence": [],
            "checkedAt": "2026-12-12T00:00:00Z",
        },
    }
    unevidenced_verified_opp = {
        **base_fields,
        "oppId": bad_id,
        "verifiedFree": {
            "state": "verified",
            "evidence": [],
            "checkedAt": "2026-12-12T00:00:00Z",
        },
    }
    dummy_ctx = PipelineContext(
        run_id="r-test",
        quota=QuotaSession(db=None),  # type: ignore[arg-type]
        logger=configure_worker_logger("cyberscout.worker.pubtest"),
    )
    outcomes = stage.process(dummy_ctx, [good_opp, unevidenced_verified_opp])
    assert outcomes["processed"] == 2
    assert outcomes["succeeded"] == 1
    assert outcomes["failed"] == 1
    assert len(outcomes["default_shards"][0]) == 1
    assert outcomes["default_shards"][0][0]["oppId"] == good_id
    quarantined_updates = [u for u in outcomes["visibility_updates"] if u["oppId"] == bad_id]
    assert quarantined_updates and quarantined_updates[0]["published"] is False
