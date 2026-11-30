"""Post-deploy smoke test for Render API (/health/live, /health/ready) and Static Site."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _fetch(url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "CyberScout-Smoke/1.0"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.read().decode("utf-8", errors="replace")
        return int(resp.status), headers, body


def _poll_ready(url: str, expected_key: str, expected_val: str, max_wait_s: int) -> None:
    deadline = time.monotonic() + max_wait_s
    last_error = ""
    while time.monotonic() < deadline:
        try:
            status, _, body = _fetch(url, timeout=10.0)
            if status == 200:
                parsed = json.loads(body)
                if parsed.get(expected_key) == expected_val:
                    return
                last_error = f"Unexpected payload: {parsed}"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = str(exc)
        time.sleep(3)
    raise RuntimeError(f"Smoke check timed out for {url}: {last_error}")


def run_smoke_check(
    api_url: str,
    web_url: str,
    *,
    cold_start_wait_s: int = 90,
    check_live_csp: bool = False,
) -> None:
    """Verify API liveness/readiness and Static Site SPA + security headers."""
    api_base = api_url.rstrip("/")
    web_base = web_url.rstrip("/")

    _poll_ready(f"{api_base}/health/live", "status", "ok", max_wait_s=cold_start_wait_s)
    _poll_ready(f"{api_base}/health/ready", "status", "ready", max_wait_s=30)

    for path in ("/", "/opportunities/smoke-check"):
        status, headers, body = _fetch(f"{web_base}{path}", timeout=15.0)
        if status != 200:
            raise RuntimeError(f"Static route {path} returned HTTP {status}")
        if '<div id="root"></div>' not in body:
            raise RuntimeError(f"Static route {path} missing SPA root container")
        for required_hdr in (
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
        ):
            if required_hdr not in headers:
                raise RuntimeError(f"Static route {path} missing security header: {required_hdr}")
        if headers.get("x-content-type-options") != "nosniff":
            raise RuntimeError("X-Content-Type-Options must be 'nosniff'")

    if check_live_csp:
        from scripts.check_live_csp import run_live_csp_check

        csp_res = run_live_csp_check(web_base)
        print(f"Live Auth/CSP check passed: {json.dumps(csp_res)}")

    print(f"Post-deploy smoke check passed for API={api_base} and WEB={web_base}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CyberScout Render post-deploy smoke test.")
    parser.add_argument("--api-url", default=os.environ.get("RENDER_API_URL", ""))
    parser.add_argument("--web-url", default=os.environ.get("RENDER_WEB_URL", ""))
    parser.add_argument("--wait-seconds", type=int, default=90)
    parser.add_argument(
        "--check-live-csp",
        action="store_true",
        help="Also execute live Chromium Auth + CSP flow verification against --web-url.",
    )
    args = parser.parse_args()

    if not args.api_url or not args.web_url:
        print(
            "Both --api-url and --web-url (or RENDER_API_URL/RENDER_WEB_URL) are required.",
            file=sys.stderr,
        )
        return 2

    run_smoke_check(
        args.api_url,
        args.web_url,
        cold_start_wait_s=args.wait_seconds,
        check_live_csp=args.check_live_csp,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
