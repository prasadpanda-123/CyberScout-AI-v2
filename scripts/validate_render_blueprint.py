"""Validate render.yaml against Render's official JSON Schema and security invariants."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BLUEPRINT = REPO_ROOT / "render.yaml"
VENDORED_SCHEMA = Path(__file__).resolve().parent / "vendor" / "render.yaml.schema.json"
RENDER_SCHEMA_URL = "https://render.com/schema/render.yaml.json"


def load_render_schema(*, online: bool = False) -> dict[str, Any]:
    """Load Render's official Blueprint JSON Schema (vendored or fetched live)."""
    if online:
        req = urllib.request.Request(
            RENDER_SCHEMA_URL,
            headers={"User-Agent": "CyberScout-Blueprint-Validator/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
            return data
    local_data: dict[str, Any] = json.loads(VENDORED_SCHEMA.read_text(encoding="utf-8"))
    return local_data


def _env_map(service: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(item["key"]): item for item in service.get("envVars", [])}


def validate_blueprint(
    blueprint_path: Path = DEFAULT_BLUEPRINT, *, online: bool = False
) -> list[str]:
    """Validate render.yaml against Render's schema and CyberScout invariants."""
    errors: list[str] = []
    blueprint = yaml.safe_load(blueprint_path.read_text(encoding="utf-8"))
    schema = load_render_schema(online=online)

    try:
        jsonschema.validate(instance=blueprint, schema=schema)
    except jsonschema.ValidationError as exc:
        errors.append(f"Render schema validation error: {exc.message}")
        return errors

    services = {svc["name"]: svc for svc in blueprint.get("services", [])}
    api = services.get("cyberscout-api")
    web = services.get("cyberscout-web")

    if not api:
        errors.append("Missing cyberscout-api service in render.yaml.")
    else:
        if api.get("runtime") != "python":
            errors.append("cyberscout-api runtime must be 'python'.")
        if api.get("region") != "singapore":
            errors.append("cyberscout-api region must be 'singapore'.")
        if api.get("plan") != "free":
            errors.append("cyberscout-api plan must be 'free'.")
        if api.get("healthCheckPath") != "/health/ready":
            errors.append("cyberscout-api healthCheckPath must be '/health/ready'.")
        if api.get("autoDeployTrigger") != "checksPass":
            errors.append("cyberscout-api autoDeployTrigger must be 'checksPass'.")
        api_env = _env_map(api)
        py_ver = str(api_env.get("PYTHON_VERSION", {}).get("value", ""))
        if not py_ver.startswith("3.12."):
            errors.append(f"PYTHON_VERSION must be qualified 3.12.x (got {py_ver!r}).")
        for secret_key in (
            "FIREBASE_SERVICE_ACCOUNT_API",
            "ADMIN_TOKEN_SIGNING_KEY",
            "TOTP_ENCRYPTION_KEY",
            "UNSUB_HMAC_KEY",
            "ALLOWED_ORIGIN",
        ):
            if api_env.get(secret_key, {}).get("sync") is not False:
                errors.append(f"{secret_key} must set sync: false.")

    if not web:
        errors.append("Missing cyberscout-web service in render.yaml.")
    else:
        if web.get("runtime") != "static":
            errors.append("cyberscout-web runtime must be 'static'.")
        if web.get("staticPublishPath") != "apps/web/dist":
            errors.append("cyberscout-web staticPublishPath must be 'apps/web/dist'.")
        if web.get("autoDeployTrigger") != "checksPass":
            errors.append("cyberscout-web autoDeployTrigger must be 'checksPass'.")
        web_env = _env_map(web)
        if str(web_env.get("NODE_VERSION", {}).get("value", "")) != "20":
            errors.append("NODE_VERSION must be '20'.")

        routes = web.get("routes", [])
        if not any(
            r.get("type") == "rewrite"
            and r.get("source") == "/*"
            and r.get("destination") == "/index.html"
            for r in routes
        ):
            errors.append("cyberscout-web missing SPA fallback rewrite (/* -> /index.html).")

        headers = web.get("headers", [])
        header_index = {(h.get("path"), h.get("name")): str(h.get("value", "")) for h in headers}
        csp = header_index.get(("/*", "Content-Security-Policy"), "")
        if not csp:
            errors.append("Missing Content-Security-Policy header on '/*'.")
        else:
            for forbidden in ("unsafe-inline", "unsafe-eval"):
                if forbidden in csp:
                    errors.append(f"CSP must not contain {forbidden!r}.")
            for required_dir in (
                "default-src 'self'",
                "script-src 'self'",
                "style-src 'self'",
                "object-src 'none'",
                "base-uri 'self'",
                "frame-ancestors 'none'",
            ):
                if required_dir not in csp:
                    errors.append(f"CSP missing required directive: {required_dir}")

        for req_path, req_name in (
            ("/*", "Strict-Transport-Security"),
            ("/*", "X-Content-Type-Options"),
            ("/*", "Referrer-Policy"),
            ("/*", "Permissions-Policy"),
            ("/assets/*", "Cache-Control"),
            ("/index.html", "Cache-Control"),
            ("/firebase-messaging-sw.js", "Cache-Control"),
        ):
            if (req_path, req_name) not in header_index:
                errors.append(f"Missing header ({req_path}, {req_name}).")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate render.yaml Blueprint.")
    parser.add_argument("--online", action="store_true", help="Fetch schema live from render.com.")
    parser.add_argument("--blueprint", type=Path, default=DEFAULT_BLUEPRINT)
    args = parser.parse_args()

    errors = validate_blueprint(args.blueprint, online=args.online)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Blueprint valid: {args.blueprint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
