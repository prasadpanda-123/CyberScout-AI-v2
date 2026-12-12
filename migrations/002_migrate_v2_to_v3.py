"""Batch Firestore migration: upgrade opportunities/candidates (v1/v2 -> v3) & runs (v1 -> v2).

Defaults to --dry-run (counts only, zero writes). Never deletes any document.
Usage:
  python -m migrations.002_migrate_v2_to_v3 --dry-run
  python -m migrations.002_migrate_v2_to_v3 --apply
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from google.cloud import firestore

from workers.shared.firestore_client import get_firestore_client
from workers.shared.migrations import migrate_candidate, migrate_opportunity, migrate_run
from workers.shared.quota import QuotaSession


def run_migration(
    db: firestore.Client,
    *,
    apply: bool = False,
    max_reads: int = 6000,
    max_writes: int = 2500,
) -> dict[str, Any]:
    """Migrate opportunities/candidates to v3 and runs to v2 within Spark quota."""
    quota = QuotaSession(db, max_reads=max_reads, max_writes=max_writes)
    summary: dict[str, dict[str, int]] = {
        "opportunities": {
            "scanned": 0,
            "needsMigration": 0,
            "updated": 0,
            "quarantined": 0,
            "downgradedClaims": 0,
        },
        "candidates": {
            "scanned": 0,
            "needsMigration": 0,
            "updated": 0,
            "quarantined": 0,
        },
        "runs": {
            "scanned": 0,
            "needsMigration": 0,
            "updated": 0,
        },
    }

    for snap in quota.stream_collection(db.collection("opportunities")):
        summary["opportunities"]["scanned"] += 1
        res = migrate_opportunity(snap.to_dict() or {})
        if not res.changed:
            continue
        summary["opportunities"]["needsMigration"] += 1
        if res.quarantined:
            summary["opportunities"]["quarantined"] += 1
        if "downgraded_legacy_verified_free" in res.reasons:
            summary["opportunities"]["downgradedClaims"] += 1
        if apply:
            quota.queue_set(snap.reference, res.doc)
            summary["opportunities"]["updated"] += 1

    for snap in quota.stream_collection(db.collection("candidates")):
        summary["candidates"]["scanned"] += 1
        res = migrate_candidate(snap.to_dict() or {})
        if not res.changed:
            continue
        summary["candidates"]["needsMigration"] += 1
        if res.quarantined:
            summary["candidates"]["quarantined"] += 1
        if apply:
            quota.queue_set(snap.reference, res.doc)
            summary["candidates"]["updated"] += 1

    for snap in quota.stream_collection(db.collection("runs")):
        summary["runs"]["scanned"] += 1
        res = migrate_run(snap.to_dict() or {})
        if not res.changed:
            continue
        summary["runs"]["needsMigration"] += 1
        if apply:
            quota.queue_set(snap.reference, res.doc)
            summary["runs"]["updated"] += 1

    if apply:
        quota.flush()

    return {
        "dryRun": not apply,
        "collections": summary,
        "reads": quota.reads,
        "writes": quota.writes,
        "batchedCommits": quota.batched_commits,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Migrate opportunities/candidates to v3 and runs to v2."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print counts only (default).")
    mode.add_argument("--apply", action="store_true", help="Write migrated docs in batches.")
    parser.add_argument("--max-reads", type=int, default=6000)
    parser.add_argument("--max-writes", type=int, default=2500)
    args = parser.parse_args()

    db = get_firestore_client()
    result = run_migration(
        db,
        apply=bool(args.apply),
        max_reads=args.max_reads,
        max_writes=args.max_writes,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
