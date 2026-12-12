"""CLI entry point for CyberScout AI v2 discovery pipeline (`python -m workers.pipeline`)."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from workers.pipeline.runner import DEFAULT_FAILURE_RATE_THRESHOLD, PipelineResult, run_pipeline
from workers.shared.firestore_client import get_firestore_client


def resolve_exit_code(result: PipelineResult, failure_threshold: float) -> int:
    """Exit non-zero only for infra failures or stage error rates exceeding threshold."""
    if result.infra_failed or result.status == "failed":
        return 1
    if result.status == "completed":
        return 0
    if result.status == "completed_with_errors" and result.failure_rate <= failure_threshold:
        return 0
    return 1


def main(argv: Sequence[str] | None = None) -> int:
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
    parser.add_argument("--max-reads", type=int, default=None)
    parser.add_argument("--max-writes", type=int, default=None)
    parser.add_argument(
        "--failure-threshold",
        type=float,
        default=DEFAULT_FAILURE_RATE_THRESHOLD,
        help="Maximum allowed stage failure rate before returning exit code 1 (default 0.20).",
    )
    args = parser.parse_args(argv)

    db = get_firestore_client()
    try:
        result = run_pipeline(
            db,
            trigger=args.trigger,
            max_reads=args.max_reads,
            max_writes=args.max_writes,
            failure_rate_threshold=args.failure_threshold,
            seed_defaults=args.seed_default_sources,
        )
    except Exception as exc:
        print(json.dumps({"status": "failed", "errorType": type(exc).__name__}))
        return 1

    # Output IDs, counts, and error codes only (public Actions log safe).
    print(
        json.dumps(
            {
                "runId": result.run_id,
                "status": result.status,
                "failureRate": result.failure_rate,
                "reads": result.reads,
                "writes": result.writes,
                "batchedCommits": result.batched_commits,
                "discoveryDomains": result.discovery_domains or [],
                "stages": {
                    k: {
                        "processed": v["processed"],
                        "succeeded": v["succeeded"],
                        "skipped": v.get("skipped", 0),
                        "failed": v["failed"],
                        "reasonCodes": v.get("reasonCodes", {}),
                        "errorCount": len(v.get("errors", [])),
                    }
                    for k, v in result.stages.items()
                },
            }
        )
    )
    return resolve_exit_code(result, args.failure_threshold)


if __name__ == "__main__":
    raise SystemExit(main())
