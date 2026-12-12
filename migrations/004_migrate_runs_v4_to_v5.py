"""Batch Firestore migration: upgrade PipelineRun docs (v1-v4 -> v5).

Defaults to --dry-run (counts only, zero writes). Never deletes any document.
Usage:
  python -m migrations.004_migrate_runs_v4_to_v5 --dry-run
  python -m migrations.004_migrate_runs_v4_to_v5 --apply
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from google.cloud import firestore

from workers.shared.firestore_client import get_firestore_client
from workers.shared.migrations import migrate_run
from workers.shared.quota import QuotaSession


def run_migration(
    db: firestore.Client,
    *,
    apply: bool = False,
    max_reads: int = 6000,
    max_writes: int = 2500,
) -> dict[str, Any]:
    """Migrate legacy v1-v4 runs to schemaVersion=5 within Spark quota."""
    quota = QuotaSession(db, max_reads=max_reads, max_writes=max_writes)
    summary: dict[str, int] = {"scanned": 0, "needsMigration": 0, "updated": 0}

    for snap in quota.stream_collection(db.collection("runs")):
        summary["scanned"] += 1
        res = migrate_run(snap.to_dict() or {})
        if not res.changed:
            continue
        summary["needsMigration"] += 1
        if apply:
            quota.queue_set(snap.reference, res.doc)
            summary["updated"] += 1

    if apply:
        quota.flush()

    return {
        "dryRun": not apply,
        "collections": {"runs": summary},
        "reads": quota.reads,
        "writes": quota.writes,
        "batchedCommits": quota.batched_commits,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate PipelineRun docs from v1-v4 to v5.")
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
