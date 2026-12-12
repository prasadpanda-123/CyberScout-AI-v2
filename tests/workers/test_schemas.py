"""Tests for JSON Schemas and generated Pydantic models."""

from __future__ import annotations

from packages.schemas.generated.python import (
    AuditHead,
    AuditLogEntry,
    Campaign,
    Candidate,
    FeedSeedConfig,
    Opportunity,
    PipelineRun,
    SourceConfig,
    UserProfile,
)


def test_opportunity_requires_explicit_published_flag() -> None:
    opp = Opportunity.model_validate(
        {
            "oppId": "a" * 64,
            "title": "Zero-Cost Cyber CTF",
            "category": "ctf",
            "opportunityKind": "event",
            "provider": "CTFOrg",
            "url": "https://example.org/ctf",
            "lifecycle": "active",
            "published": True,
            "verifiedFree": {
                "state": "verified",
                "evidence": [{"quote": "Free entry", "offset": 0, "pageHash": "b" * 64}],
                "checkedAt": "2026-11-29T00:00:00Z",
            },
            "score": 85,
            "scoreBreakdown": {
                "topicMatch": 25,
                "providerReputation": 20,
                "deadlineUrgency": 15,
                "quality": 15,
                "evidenceConfidence": 10,
            },
            "priorityLabel": "High",
            "qualityStatus": "approved",
            "linkHealth": {
                "status": "ok",
                "consecutiveFailures": 0,
                "checkedAt": "2026-11-29T00:00:00Z",
            },
            "lastSeenAt": "2026-11-29T00:00:00Z",
            "schemaVersion": 3,
        }
    )
    assert opp.published is True


def test_all_generated_models_instantiate() -> None:
    user = UserProfile.model_validate(
        {
            "email": "user@example.org",
            "role": "viewer",
            "status": "active",
            "consent": {
                "announcements": False,
                "digest": True,
                "at": "2026-11-29T00:00:00Z",
            },
            "createdAt": "2026-11-29T00:00:00Z",
            "schemaVersion": 1,
        }
    )
    assert user.role.value == "viewer"

    candidate = Candidate.model_validate(
        {
            "id": "c" * 64,
            "url": "https://example.org/item",
            "sourceId": "github",
            "state": "DISCOVERED",
            "retries": 0,
            "extractedAt": "2026-12-12T00:00:00Z",
            "deferredCount": 0,
            "schemaVersion": 4,
        }
    )
    assert candidate.state.value == "DISCOVERED"

    campaign = Campaign.model_validate(
        {
            "id": "cmp-1",
            "messageClass": "P2",
            "subject": "Welcome",
            "bodyRef": "templates/welcome.md",
            "segment": {"kind": "all_users"},
            "status": "draft",
            "counts": {"queued": 0, "sent": 0, "failed": 0, "bounced": 0, "unsubscribed": 0},
            "approvals": [],
            "schemaVersion": 1,
        }
    )
    assert campaign.status.value == "draft"

    head = AuditHead.model_validate(
        {
            "seq": 1,
            "hash": "d" * 64,
            "updatedAt": "2026-11-29T00:00:00Z",
            "schemaVersion": 1,
        }
    )
    entry = AuditLogEntry.model_validate(
        {
            "seq": 1,
            "ts": "2026-11-29T00:00:00Z",
            "actor": "admin:u1",
            "action": "test",
            "target": "system",
            "outcome": "success",
            "prevHash": "0" * 64,
            "hash": "d" * 64,
            "schemaVersion": 1,
        }
    )
    assert head.seq == entry.seq

    run = PipelineRun.model_validate(
        {
            "id": "run-1",
            "trigger": "cron",
            "startedAt": "2026-11-29T00:00:00Z",
            "stages": {},
            "status": "completed_with_provider_errors",
            "discoveryDomains": ["ctftime.org"],
            "aiProviders": {
                "groq": {
                    "calls": 1,
                    "succeeded": 0,
                    "retries": 0,
                    "estimatedPromptTokens": 100,
                    "estimatedCompletionTokens": 0,
                    "observedTokens": 0,
                    "rateLimitHits": 1,
                    "configErrors": 0,
                }
            },
            "carryOver": {
                "carriedOverFromEarlierRuns": 1,
                "deferredThisRun": 1,
                "candidateStates": {"EXTRACTED": 1},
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
                "approved": 4,
                "rejected": 2,
                "quarantined": 2,
                "deferred": 1,
            },
            "schemaVersion": 5,
        }
    )
    source = SourceConfig.model_validate(
        {
            "id": "github",
            "type": "github",
            "enabled": True,
            "robotsOk": True,
            "successRate": 1.0,
            "schemaVersion": 1,
        }
    )
    assert run.status.value == "completed_with_provider_errors"
    assert source.enabled is True
    seed_cfg = FeedSeedConfig.model_validate({"schemaVersion": 1, "feeds": []})
    assert seed_cfg.feeds == []
