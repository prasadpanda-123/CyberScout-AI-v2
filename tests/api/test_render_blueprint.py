"""Tests for Render Blueprint validation and post-deploy smoke tooling."""

from __future__ import annotations

import functools
import threading
from pathlib import Path

from werkzeug.serving import make_server

from apps.api import create_app
from scripts.check_static_csp import (
    _RenderStaticHandler,
    load_static_service_rules,
    resolve_headers_for_path,
)
from scripts.post_deploy_smoke import run_smoke_check
from scripts.validate_render_blueprint import validate_blueprint


def test_render_yaml_validates_against_official_schema_and_invariants() -> None:
    errors = validate_blueprint()
    assert errors == []

    rules, spa_rewrite = load_static_service_rules()
    assert spa_rewrite is True
    sw_headers = resolve_headers_for_path(rules, "/firebase-messaging-sw.js")
    assert sw_headers["Cache-Control"] == "no-cache"
    asset_headers = resolve_headers_for_path(rules, "/assets/app-123.js")
    assert asset_headers["Cache-Control"] == "public, max-age=31536000, immutable"


def test_post_deploy_smoke_passes_against_local_wsgi_and_static_headers(
    tmp_path: Path, monkeypatch: object
) -> None:
    # Build minimal static fixture directory to verify smoke script independently of Vite build.
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    html = '<!doctype html><html><body><div id="root"></div></body></html>'
    (dist_dir / "index.html").write_text(html, encoding="utf-8")

    app = create_app({"TESTING": True})
    import apps.api.app as api_app_mod

    monkeypatch.setattr(api_app_mod, "check_firestore_ready", lambda timeout_seconds=2.0: True)  # type: ignore[attr-defined]
    api_srv = make_server("127.0.0.1", 0, app)
    api_thread = threading.Thread(target=api_srv.serve_forever, daemon=True)
    api_thread.start()

    header_rules, spa_rewrite = load_static_service_rules()
    static_handler = functools.partial(
        _RenderStaticHandler,
        dist_dir=dist_dir,
        header_rules=header_rules,
        spa_rewrite=spa_rewrite,
    )
    from scripts.check_static_csp import _ReusableThreadingHTTPServer

    web_srv = _ReusableThreadingHTTPServer(("127.0.0.1", 0), static_handler)
    web_thread = threading.Thread(target=web_srv.serve_forever, daemon=True)
    web_thread.start()

    try:
        api_url = f"http://127.0.0.1:{api_srv.server_port}"
        web_url = f"http://127.0.0.1:{web_srv.server_address[1]}"
        run_smoke_check(api_url, web_url, cold_start_wait_s=5)
    finally:
        api_srv.shutdown()
        web_srv.shutdown()
        web_srv.server_close()
