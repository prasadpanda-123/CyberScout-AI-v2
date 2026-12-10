"""Tests for Render API-only Blueprint, Firebase Hosting CSP/headers, bundle budget, and smoke."""

from __future__ import annotations

import functools
import json
import sys
import threading
from pathlib import Path

import pytest
import yaml
from werkzeug.serving import make_server

import apps.api.app as api_app_mod
from apps.api import create_app
from scripts import check_bundle_budget
from scripts.check_bundle_budget import measure_initial_js_gzip_bytes
from scripts.check_static_csp import (
    _HostingStaticHandler,
    _port_is_open,
    _ReusableThreadingHTTPServer,
    build_headless_browser_command,
    load_hosting_rules,
    open_headless_cdp_browser,
    resolve_headers_for_path,
)
from scripts.post_deploy_smoke import run_smoke_check
from scripts.sync_api_origin import build_csp, sync_firebase_csp
from scripts.validate_render_blueprint import validate_blueprint


def test_render_yaml_validates_api_only_and_rejects_static_site(tmp_path: Path) -> None:
    assert validate_blueprint() == []

    bad_yaml = tmp_path / "render.yaml"
    bad_yaml.write_text(
        "services:\n"
        "  - type: web\n"
        "    name: cyberscout-api\n"
        "    runtime: python\n"
        "  - type: web\n"
        "    name: static-site\n"
        "    runtime: static\n"
        "    staticPublishPath: apps/web/dist\n",
        encoding="utf-8",
    )
    errors = validate_blueprint(bad_yaml)
    assert any("Static sites must not be hosted on Render" in e for e in errors)

    ready_probe_yaml = tmp_path / "render-ready.yaml"
    ready_probe_yaml.write_text(
        Path("render.yaml").read_text(encoding="utf-8").replace(
            "healthCheckPath: /health/live", "healthCheckPath: /health/ready"
        ),
        encoding="utf-8",
    )
    ready_errors = validate_blueprint(ready_probe_yaml)
    assert any("healthCheckPath must be '/health/live'" in e for e in ready_errors)


def test_firebase_hosting_headers_and_single_origin_sync(tmp_path: Path) -> None:
    blocks, spa_rewrite = load_hosting_rules()
    assert spa_rewrite is True
    sw_headers = resolve_headers_for_path(blocks, "/firebase-messaging-sw.js")
    assert sw_headers["Cache-Control"] == "no-cache"
    asset_headers = resolve_headers_for_path(blocks, "/assets/app-123.js")
    assert asset_headers["Cache-Control"] == "public, max-age=31536000, immutable"
    root_headers = resolve_headers_for_path(blocks, "/")
    assert root_headers["Cache-Control"] == "no-cache"
    dev_csp = root_headers["Content-Security-Policy"]
    assert "https://cyberscout-dev.firebaseapp.com" in dev_csp
    assert "cyberscout-prod" not in dev_csp
    assert "cyberscout-prod" not in Path("firebase.json").read_text(encoding="utf-8")

    # Sync check against canonical deployment.config.json passes without hardcoding URLs here.
    expected_origin = json.loads(Path("deployment.config.json").read_text(encoding="utf-8"))[
        "apiOrigin"
    ]
    assert sync_firebase_csp(check_only=True) == expected_origin

    # Custom Render URL suffix updates CSP connect-src in firebase.json and detects drift.
    cfg = tmp_path / "deployment.config.json"
    cfg.write_text(json.dumps({"apiOrigin": expected_origin}), encoding="utf-8")
    fb = tmp_path / "firebase.json"
    fb.write_text(Path("firebase.json").read_text(encoding="utf-8"), encoding="utf-8")

    custom = "https://cyberscout-api-ab12.onrender.com"
    assert sync_firebase_csp(api_origin=custom, config_path=cfg, firebase_json_path=fb) == custom
    updated = json.loads(fb.read_text(encoding="utf-8"))
    csp_val = updated["hosting"]["headers"][0]["headers"][0]["value"]
    assert csp_val == build_csp(custom)

    with pytest.raises(RuntimeError, match="out of sync"):
        sync_firebase_csp(config_path=cfg, firebase_json_path=fb, check_only=True)

    # --write-config persists the updated origin into deployment.config.json as well.
    assert (
        sync_firebase_csp(
            api_origin=custom,
            config_path=cfg,
            firebase_json_path=fb,
            write_config=True,
        )
        == custom
    )
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"apiOrigin": custom}
    assert sync_firebase_csp(config_path=cfg, firebase_json_path=fb, check_only=True) == custom

    # Prod target injects only prod origins into frame-src and excludes dev origins.
    sync_firebase_csp(
        api_origin=custom,
        firebase_project="cyberscout-prod",
        config_path=cfg,
        firebase_json_path=fb,
    )
    prod_csp = json.loads(fb.read_text(encoding="utf-8"))["hosting"]["headers"][0]["headers"][0][
        "value"
    ]
    assert "https://cyberscout-prod.firebaseapp.com" in prod_csp
    assert "cyberscout-dev" not in prod_csp
    assert prod_csp == build_csp(
        custom, firebase_frame_origins=("https://cyberscout-prod.firebaseapp.com",)
    )


def test_bundle_budget_check_passes_and_rejects_oversize(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><head><script type="module" src="/assets/index-1.js"></script>'
        "</head><body><div id='root'></div></body></html>",
        encoding="utf-8",
    )
    (assets_dir / "index-1.js").write_text("console.log('ok');", encoding="utf-8")
    total, breakdown = measure_initial_js_gzip_bytes(dist_dir)
    assert total > 0
    assert len(breakdown) == 1

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(
        sys, "argv", ["check_bundle_budget.py", "--dist", str(dist_dir), "--max-bytes", "1"]
    )
    try:
        assert check_bundle_budget.main() == 1
    finally:
        monkeypatch.undo()


def test_post_deploy_smoke_passes_against_local_wsgi_and_firebase_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    html = '<!doctype html><html><body><div id="root"></div></body></html>'
    (dist_dir / "index.html").write_text(html, encoding="utf-8")

    app = create_app({"TESTING": True})
    monkeypatch.setattr(api_app_mod, "check_firestore_ready", lambda timeout_seconds=2.0: True)
    api_srv = make_server("127.0.0.1", 0, app)
    api_thread = threading.Thread(target=api_srv.serve_forever, daemon=True)
    api_thread.start()

    header_blocks, spa_rewrite = load_hosting_rules()
    static_handler = functools.partial(
        _HostingStaticHandler,
        dist_dir=dist_dir,
        header_blocks=header_blocks,
        spa_rewrite=spa_rewrite,
    )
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


def test_deploy_firebase_workflow_enforces_gates_and_fail_closed_defaults() -> None:
    wf_text = Path(".github/workflows/deploy-firebase.yml").read_text(encoding="utf-8")
    assert "cyberscout-prod" not in wf_text

    wf = yaml.safe_load(wf_text)
    jobs = wf["jobs"]

    dev_job = jobs["deploy-dev"]
    assert "vars.FIREBASE_DEPLOY_ENABLED == 'true'" in dev_job["if"]
    assert "github.event.workflow_run.conclusion == 'success'" in dev_job["if"]
    assert "github.event.inputs.target == 'dev'" in dev_job["if"]

    prod_job = jobs["deploy-prod"]
    assert prod_job["environment"] == "production"
    assert "github.event_name == 'workflow_dispatch'" in prod_job["if"]
    assert "github.event.inputs.target == 'prod'" in prod_job["if"]
    assert "github.event.inputs.confirm == 'prod'" in prod_job["if"]


def test_headless_cdp_launcher_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    with monkeypatch.context() as mp:
        mp.delenv("CI", raising=False)
        dev_cmd = build_headless_browser_command(
            "/usr/bin/google-chrome",
            headless_flag="--headless=new",
            debug_port=45123,
            profile_dir=tmp_path / "prof",
        )
        assert "--no-sandbox" not in dev_cmd
        assert "--disable-setuid-sandbox" not in dev_cmd
        assert "--disable-gpu-sandbox" not in dev_cmd
        assert "--remote-allow-origins=*" not in dev_cmd
        assert "--remote-allow-origins=http://127.0.0.1:45123" in dev_cmd

        mp.setenv("CI", "true")
        ci_cmd = build_headless_browser_command(
            "/usr/bin/google-chrome",
            headless_flag="--headless=new",
            debug_port=45123,
            profile_dir=tmp_path / "prof",
        )
        assert "--no-sandbox" in ci_cmd
        assert "--disable-setuid-sandbox" in ci_cmd
        assert "--disable-gpu-sandbox" in ci_cmd
        assert "--remote-allow-origins=http://127.0.0.1:45123" in ci_cmd

    created_dirs: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def _spy_mkdtemp(*args: object, **kwargs: object) -> str:
        path_str = str(real_mkdtemp(*args, **kwargs))  # type: ignore[arg-type]
        created_dirs.append(Path(path_str))
        return path_str

    monkeypatch.setattr(tempfile, "mkdtemp", _spy_mkdtemp)
    with open_headless_cdp_browser() as (debug_port, _target_id, cdp):
        assert created_dirs and created_dirs[-1].is_dir()
        assert _port_is_open(debug_port)
        res = cdp.call("Runtime.evaluate", {"expression": "1 + 1", "returnByValue": True})
        assert res["result"]["value"] == 2

    assert created_dirs and not created_dirs[-1].exists()
    assert not _port_is_open(debug_port)
