"""CLI entry point for 14-day Verified-Free re-verification (`python -m workers.reverify`)."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from workers.reverify.runner import (
    DEFAULT_REVERIFY_FAILURE_THRESHOLD,
    resolve_reverify_exit_code,
    run_reverify,
)
from workers.shared.firestore_client import get_firestore_client


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run CyberScout AI v2 14-day re-verification.")
    parser.add_argument("--max-reads", type=int, default=None)
    parser.add_argument("--max-writes", type=int, default=None)
    parser.add_argument(
        "--failure-threshold",
        type=float,
        default=DEFAULT_REVERIFY_FAILURE_THRESHOLD,
    )
    args = parser.parse_args(argv)

    db = get_firestore_client()
    try:
        res = run_reverify(
            db,
            max_reads=args.max_reads,
            max_writes=args.max_writes,
        )
    except Exception as exc:
        print(json.dumps({"status": "failed", "errorType": type(exc).__name__}))
        return 1

    print(
        json.dumps(
            {
                "runId": res.run_id,
                "status": res.status,
                "checked": res.checked,
                "demoted": res.demoted,
                "unchanged": res.unchanged,
                "failed": res.failed,
                "failureRate": res.failure_rate,
                "reads": res.reads,
                "writes": res.writes,
            }
        )
    )
    return resolve_reverify_exit_code(res, args.failure_threshold)


if __name__ == "__main__":
    raise SystemExit(main())
