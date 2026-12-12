"""CLI entry point for CyberScout AI v2 discovery pipeline (`python -m workers.pipeline`)."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence

from workers.pipeline.classify import check_gemini_model_available
from workers.pipeline.config import load_ai_pipeline_config
from workers.pipeline.runner import DEFAULT_FAILURE_RATE_THRESHOLD, PipelineResult, run_pipeline
from workers.shared.firestore_client import get_firestore_client


def resolve_exit_code(result: PipelineResult, failure_threshold: float) -> int:
    """Exit non-zero for infra failures, provider misconfigs, or fault rates above threshold."""
    if result.infra_failed or result.status in {"failed", "completed_with_provider_errors"}:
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
    parser.add_argument(
        "--check-providers",
        action="store_true",
        help="Validate configured AI provider models and exit 1 on misconfiguration.",
    )
    args = parser.parse_args(argv)

    if args.check_providers:
        cfg = load_ai_pipeline_config(os.environ)
        gem_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
        if not gem_key:
            print(
                json.dumps(
                    {
                        "provider": "gemini",
                        "model": cfg.gemini_model,
                        "ok": False,
                        "reasonCode": "provider_config_error",
                        "detailCode": "missing_gemini_api_key",
                    }
                )
            )
            return 1
        check = check_gemini_model_available(config=cfg, api_key=gem_key)
        print(
            json.dumps(
                {
                    "provider": check.provider,
                    "model": check.model,
                    "ok": check.ok,
                    "reasonCode": check.reason_code,
                    "detailCode": check.detail_code,
                    "httpStatus": check.http_status,
                    "availableCount": check.available_count,
                    "sampleModels": list(check.sample_models),
                }
            )
        )
        return 0 if check.ok else 1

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
                "aiProviders": result.ai_providers or {},
                "carryOver": result.carry_over or {},
                "discoveryFunnel": result.discovery_funnel or {},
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
