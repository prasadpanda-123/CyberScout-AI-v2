"""Single source of truth for API origin -> Vite build env & firebase.json CSP connect-src."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "deployment.config.json"
DEFAULT_FIREBASE_JSON = REPO_ROOT / "firebase.json"

CSP_TEMPLATE = (
    "default-src 'self'; "
    "script-src 'self' https://apis.google.com https://www.google.com/recaptcha/ "
    "https://www.gstatic.com/recaptcha/; "
    "style-src 'self'; "
    "connect-src 'self' {api_origin} https://*.googleapis.com "
    "https://identitytoolkit.googleapis.com https://securetoken.googleapis.com "
    "https://firestore.googleapis.com; "
    "frame-src 'self' https://accounts.google.com https://cyberscout-dev.firebaseapp.com "
    "https://cyberscout-prod.firebaseapp.com https://www.google.com https://recaptcha.google.com; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def normalize_api_origin(raw: str) -> str:
    """Validate and normalize an API origin string (scheme + host[:port], no trailing slash)."""
    cleaned = raw.strip().rstrip("/")
    if not cleaned or "*" in cleaned:
        raise ValueError(f"Invalid API origin: {raw!r}")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"API origin must include http/https scheme and host: {raw!r}")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(f"API origin must not contain path, query, or fragment: {raw!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


def resolve_api_origin(
    origin_override: str | None = None,
    config_path: Path = DEFAULT_CONFIG_PATH,
) -> str:
    """Resolve API origin from explicit override, API_ORIGIN env, or deployment.config.json."""
    if origin_override and origin_override.strip():
        return normalize_api_origin(origin_override)
    env_val = os.environ.get("API_ORIGIN", "").strip()
    if env_val:
        return normalize_api_origin(env_val)
    data = json.loads(config_path.read_text(encoding="utf-8"))
    return normalize_api_origin(str(data["apiOrigin"]))


def build_csp(api_origin: str) -> str:
    """Render the strict no-nonce Content-Security-Policy header for Firebase Hosting."""
    return CSP_TEMPLATE.format(api_origin=normalize_api_origin(api_origin))


def _find_csp_entry(firebase_data: dict[str, Any]) -> dict[str, str]:
    hosting = firebase_data.get("hosting", {})
    for block in hosting.get("headers", []):
        if block.get("source") == "**":
            for hdr in block.get("headers", []):
                if hdr.get("key") == "Content-Security-Policy":
                    return hdr  # type: ignore[no-any-return]
    raise RuntimeError("Content-Security-Policy header entry for '**' not found in firebase.json")


def sync_firebase_csp(
    *,
    api_origin: str | None = None,
    config_path: Path = DEFAULT_CONFIG_PATH,
    firebase_json_path: Path = DEFAULT_FIREBASE_JSON,
    check_only: bool = False,
    write_config: bool = False,
) -> str:
    """Sync firebase.json CSP connect-src (and optionally deployment.config.json) to API origin."""
    resolved_origin = resolve_api_origin(api_origin, config_path=config_path)
    expected_csp = build_csp(resolved_origin)
    firebase_data = json.loads(firebase_json_path.read_text(encoding="utf-8"))
    csp_entry = _find_csp_entry(firebase_data)
    current_csp = str(csp_entry.get("value", ""))

    if check_only:
        if current_csp != expected_csp:
            raise RuntimeError(
                "firebase.json CSP connect-src is out of sync with API origin.\n"
                f"Expected: {expected_csp}\n"
                f"Actual:   {current_csp}"
            )
        return resolved_origin

    if write_config:
        config_path.write_text(
            json.dumps({"apiOrigin": resolved_origin}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    csp_entry["value"] = expected_csp
    firebase_json_path.write_text(
        json.dumps(firebase_data, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return resolved_origin


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync or check API origin in deployment.config.json and firebase.json CSP."
    )
    parser.add_argument("--origin", default=None, help="Explicit API origin override.")
    parser.add_argument(
        "--write-config",
        action="store_true",
        help="Persist resolved API origin into deployment.config.json as well as firebase.json.",
    )
    parser.add_argument("--check", action="store_true", help="Fail if firebase.json CSP drifted.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--firebase-json", type=Path, default=DEFAULT_FIREBASE_JSON)
    args = parser.parse_args()

    if args.check and args.write_config:
        print("ERROR: --check and --write-config cannot be used together.", file=sys.stderr)
        return 2

    try:
        origin = sync_firebase_csp(
            api_origin=args.origin,
            config_path=args.config,
            firebase_json_path=args.firebase_json,
            check_only=args.check,
            write_config=args.write_config,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    action = "verified" if args.check else "synced"
    print(f"API origin {action}: {origin}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
