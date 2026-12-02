"""CLI entry point for CyberScout AI v2 discovery pipeline (`python -m workers.pipeline`)."""

from __future__ import annotations

import argparse
import json

from workers.pipeline.runner import run_pipeline
from workers.shared.firestore_client import get_firestore_client


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CyberScout AI v2 P2 discovery pipeline.")
    parser.add_argument(
        "--trigger",
        choices=["cron", "manual", "reverify"],
        default="cron",
    )
    parser.add_argument(
        "--seed-default-sources",
        action="store_true",
        help="Seed default direct sources when Firestore sources collection is empty.",
    )
    parser.add_argument("--max-reads", type=int, default=5000)
    parser.add_argument("--max-writes", type=int, default=2000)
    args = parser.parse_args()

    db = get_firestore_client()
    result = run_pipeline(
        db,
        trigger=args.trigger,
        max_reads=args.max_reads,
        max_writes=args.max_writes,
        seed_defaults=args.seed_default_sources,
    )
    # Output IDs and counts only (public Actions log safe).
    print(
        json.dumps(
            {
                "runId": result.run_id,
                "status": result.status,
                "reads": result.reads,
                "writes": result.writes,
                "batchedCommits": result.batched_commits,
                "stages": {
                    k: {
                        "processed": v["processed"],
                        "succeeded": v["succeeded"],
                        "failed": v["failed"],
                    }
                    for k, v in result.stages.items()
                },
            }
        )
    )
    return 0 if result.status in {"succeeded", "partial"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
