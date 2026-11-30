"""Live Chromium CSP & Firebase Auth flow verifier (manual + post-deploy smoke, not PR CI)."""

from __future__ import annotations

import argparse
import contextlib
import functools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.check_static_csp import (  # noqa: E402
    DIST_DIR,
    FIREBASE_JSON,
    _find_browser_binary,
    _free_port,
    _HostingStaticHandler,
    _ReusableThreadingHTTPServer,
    _SimpleCdpClient,
    load_hosting_rules,
)

DEFAULT_LIVE_URL = "https://cyberscout-dev.web.app"


def _eval_json(cdp: _SimpleCdpClient, expression: str, events: list[dict[str, Any]]) -> Any:
    res = cdp.call(
        "Runtime.evaluate",
        {"expression": f"JSON.stringify({expression})", "returnByValue": True},
        events=events,
    )
    val = res.get("result", {}).get("value")
    return json.loads(val) if isinstance(val, str) else None


def _click_element(
    cdp: _SimpleCdpClient,
    selector: str,
    events: list[dict[str, Any]],
    *,
    text_match: str | None = None,
    timeout_s: float = 15.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        matcher = (
            f"Array.from(document.querySelectorAll({json.dumps(selector)}))"
            f".find((b) => b.textContent?.trim() === {json.dumps(text_match)})"
            if text_match is not None
            else f"document.querySelector({json.dumps(selector)})"
        )
        coords = _eval_json(
            cdp,
            (
                "(() => {"
                f"  const btn = {matcher};"
                "  if (!btn) return null;"
                "  btn.scrollIntoView({block: 'center'});"
                "  const r = btn.getBoundingClientRect();"
                "  return {x: r.left + r.width / 2, y: r.top + r.height / 2};"
                "})()"
            ),
            events,
        )
        if coords:
            for evt_type in ("mouseMoved", "mousePressed", "mouseReleased"):
                cdp.call(
                    "Input.dispatchMouseEvent",
                    {
                        "type": evt_type,
                        "x": coords["x"],
                        "y": coords["y"],
                        "button": "left",
                        "clickCount": 1,
                    },
                    events=events,
                )
            return
        cdp.drain_events(events, duration_s=0.25)
    raise RuntimeError(
        f"Element {selector!r} (text={text_match!r}) did not appear within {timeout_s}s"
    )


def _wait_for_condition(
    cdp: _SimpleCdpClient, expression: str, events: list[dict[str, Any]], timeout_s: float
) -> Any:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        val = _eval_json(cdp, expression, events)
        if val:
            return val
        cdp.drain_events(events, duration_s=0.3)
    return None


def _list_page_targets(debug_port: int) -> list[dict[str, Any]]:
    with urllib.request.urlopen(f"http://127.0.0.1:{debug_port}/json/list", timeout=3) as resp:  # noqa: S310
        targets: list[dict[str, Any]] = json.loads(resp.read().decode("utf-8"))
    return [t for t in targets if t.get("type") == "page"]


def _filter_console_errors(events: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    hard_errors: list[str] = []
    expected_notes: list[str] = []
    for evt in events:
        method = evt.get("method")
        params = evt.get("params", {})
        if method == "Runtime.exceptionThrown":
            hard_errors.append(f"Runtime.exceptionThrown: {params}")
        elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
            text = " ".join(
                str(a.get("value") or a.get("description") or "")
                for a in params.get("args", [])
            )
            hard_errors.append(f"console.error: {text}")
        elif method == "Log.entryAdded" and params.get("entry", {}).get("level") == "error":
            entry = params["entry"]
            url = str(entry.get("url", ""))
            text = str(entry.get("text", ""))
            source = str(entry.get("source", ""))
            if (
                source == "network"
                and "identitytoolkit.googleapis.com" in url
                and "400" in text
            ):
                safe_url = url.split("?", 1)[0]
                expected_notes.append(f"Expected fake-credential HTTP 400: {safe_url}")
            else:
                hard_errors.append(f"Log.error [{source}] {url}: {text}")
    return hard_errors, expected_notes


def run_live_csp_check(
    target_url: str,
    *,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Run headless Chromium against a live URL and verify Auth flows trigger zero CSP errors."""
    browser_bin = _find_browser_binary()
    if not browser_bin:
        raise RuntimeError("No Chrome/Chromium/Edge binary found for live CSP check.")

    debug_port = _free_port()
    with tempfile.TemporaryDirectory(
        prefix="cyberscout-live-csp-", ignore_cleanup_errors=True
    ) as prof:
        proc = subprocess.Popen(  # noqa: S603
            [
                browser_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-popup-blocking",
                f"--remote-debugging-port={debug_port}",
                f"--user-data-dir={prof}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ws_url = ""
            initial_id = ""
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                with contextlib.suppress(Exception):
                    pages = _list_page_targets(debug_port)
                    if pages:
                        ws_url = str(pages[0]["webSocketDebuggerUrl"])
                        initial_id = str(pages[0]["id"])
                        break
                time.sleep(0.2)
            if not ws_url:
                raise RuntimeError("Headless browser failed to expose CDP page target.")

            cdp = _SimpleCdpClient(ws_url)
            events: list[dict[str, Any]] = []
            try:
                cdp.call("Page.enable", events=events)
                cdp.call("Runtime.enable", events=events)
                cdp.call("Log.enable", events=events)
                cdp.call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {
                        "source": (
                            "window.__cspViolations = [];"
                            "window.addEventListener('securitypolicyviolation', (e) => {"
                            "  window.__cspViolations.push({"
                            "    directive: e.violatedDirective,"
                            "    effectiveDirective: e.effectiveDirective,"
                            "    blockedURI: e.blockedURI,"
                            "    sourceFile: e.sourceFile"
                            "  });"
                            "});"
                        )
                    },
                    events=events,
                )

                cdp.call("Page.navigate", {"url": target_url}, events=events)
                if not _wait_for_condition(
                    cdp, "Boolean(document.querySelector('h1'))", events, timeout_s
                ):
                    raise RuntimeError(f"Page heading did not render at {target_url}")

                _click_element(
                    cdp,
                    "nav button",
                    events,
                    text_match="Account & Preferences",
                    timeout_s=timeout_s,
                )
                if not _wait_for_condition(
                    cdp,
                    "Boolean(document.querySelector('input[type=\"email\"]'))",
                    events,
                    timeout_s,
                ):
                    raise RuntimeError("Account & Preferences sign-in form did not render")

                # 1. Exercise fake email sign-in
                _eval_json(
                    cdp,
                    (
                        "(() => {"
                        "  const setter = Object.getOwnPropertyDescriptor("
                        "    window.HTMLInputElement.prototype, 'value').set;"
                        "  const emailEl = document.querySelector('input[type=\"email\"]');"
                        "  const passEl = document.querySelector('input[type=\"password\"]');"
                        "  setter.call(emailEl, 'csp-probe@example.invalid');"
                        "  emailEl.dispatchEvent(new Event('input', {bubbles: true}));"
                        "  setter.call(passEl, 'InvalidProbePass999');"
                        "  passEl.dispatchEvent(new Event('input', {bubbles: true}));"
                        "  return true;"
                        "})()"
                    ),
                    events,
                )
                _click_element(cdp, 'form button[type="submit"]', events, timeout_s=timeout_s)
                email_alert = _wait_for_condition(
                    cdp,
                    "document.querySelector('[role=\"alert\"]')?.textContent || null",
                    events,
                    timeout_s,
                )
                if not email_alert:
                    raise RuntimeError("Fake email sign-in produced no alert message")
                if "Firebase:" in str(email_alert) or "auth/" in str(email_alert):
                    raise AssertionError(f"Raw Firebase SDK error shown in UI: {email_alert!r}")

                # Clear alert before triggering Google popup
                _click_element(
                    cdp, "button", events, text_match="Reset Password", timeout_s=timeout_s
                )
                _click_element(cdp, "button", events, text_match="Sign In", timeout_s=timeout_s)

                # 2. Exercise Google sign-in popup and stop at Google account chooser
                cdp.call("Page.bringToFront", events=events)
                _click_element(
                    cdp, "button", events, text_match="Continue with Google", timeout_s=timeout_s
                )

                popup_url = ""
                popup_alert = ""
                popup_deadline = time.monotonic() + timeout_s
                while time.monotonic() < popup_deadline:
                    cdp.drain_events(events, duration_s=0.3)
                    pages = _list_page_targets(debug_port)
                    popups = [
                        p
                        for p in pages
                        if str(p.get("id")) != initial_id
                        and not str(p.get("url", "")).startswith(("edge://", "chrome://"))
                    ]
                    for popup in popups:
                        candidate_url = str(popup.get("url", ""))
                        if candidate_url:
                            popup_url = candidate_url
                        if "accounts.google.com" in candidate_url:
                            with contextlib.suppress(Exception):
                                urllib.request.urlopen(  # noqa: S310
                                    f"http://127.0.0.1:{debug_port}/json/close/{popup['id']}",
                                    timeout=2,
                                )
                            break
                    if "accounts.google.com" in popup_url:
                        break
                    popup_alert = str(
                        _eval_json(
                            cdp,
                            "document.querySelector('[role=\"alert\"]')?.textContent || ''",
                            events,
                        )
                        or ""
                    )
                    if popup_alert:
                        break

                cdp.drain_events(events, duration_s=0.8)
                violations = _eval_json(cdp, "window.__cspViolations || []", events) or []
                console_errors, notes = _filter_console_errors(events)

                if violations:
                    raise AssertionError(f"CSP violations detected: {violations}")
                if console_errors:
                    raise AssertionError(
                        f"Browser console/runtime errors detected: {console_errors}"
                    )
                if popup_alert:
                    raise AssertionError(
                        "Google sign-in triggered alert before account chooser: "
                        f"{popup_alert!r}"
                    )
                if "accounts.google.com" not in popup_url:
                    raise AssertionError(
                        "Google sign-in popup did not reach accounts.google.com "
                        f"(last URL: {popup_url!r})"
                    )

                return {
                    "url": target_url,
                    "emailAlert": str(email_alert),
                    "googlePopupReached": popup_url.split("?", 1)[0],
                    "cspViolations": 0,
                    "unexpectedConsoleErrors": 0,
                    "notes": notes,
                }
            finally:
                with contextlib.suppress(Exception):
                    cdp.call("Browser.close")
                cdp.close()
        finally:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


@contextlib.contextmanager
def _local_hosting_server(
    dist_dir: Path = DIST_DIR, firebase_json_path: Path = FIREBASE_JSON
) -> Any:
    header_blocks, spa_rewrite = load_hosting_rules(firebase_json_path)
    handler_cls = functools.partial(
        _HostingStaticHandler,
        dist_dir=dist_dir,
        header_blocks=header_blocks,
        spa_rewrite=spa_rewrite,
    )
    server = _ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://localhost:{port}"
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify live site CSP against Firebase Auth flows."
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("FIREBASE_WEB_URL", DEFAULT_LIVE_URL),
        help="Live deployed URL to verify.",
    )
    parser.add_argument(
        "--serve-dist",
        action="store_true",
        help="Serve local apps/web/dist with firebase.json headers at localhost instead of --url.",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    try:
        if args.serve_dist:
            with _local_hosting_server() as local_url:
                result = run_live_csp_check(local_url, timeout_s=args.timeout)
        else:
            result = run_live_csp_check(args.url.rstrip("/"), timeout_s=args.timeout)
    except Exception as exc:
        print(f"LIVE CSP CHECK FAILED: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
