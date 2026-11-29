"""Serve apps/web/dist with render.yaml headers and verify zero CSP/console errors in Chromium."""

from __future__ import annotations

import base64
import contextlib
import functools
import http.server
import json
import mimetypes
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "apps" / "web" / "dist"
RENDER_YAML = REPO_ROOT / "render.yaml"


def load_static_service_rules(
    blueprint_path: Path = RENDER_YAML,
) -> tuple[list[dict[str, str]], bool]:
    """Load header rules and SPA rewrite flag for cyberscout-web from render.yaml."""
    data = yaml.safe_load(blueprint_path.read_text(encoding="utf-8"))
    for svc in data.get("services", []):
        if svc.get("name") == "cyberscout-web":
            headers: list[dict[str, str]] = list(svc.get("headers", []))
            has_spa_rewrite = any(
                r.get("type") == "rewrite"
                and r.get("source") == "/*"
                and r.get("destination") == "/index.html"
                for r in svc.get("routes", [])
            )
            return headers, has_spa_rewrite
    raise RuntimeError("cyberscout-web service not found in render.yaml")


def _path_matches(pattern: str, req_path: str) -> bool:
    if pattern == "/*":
        return True
    if pattern.endswith("/*"):
        prefix = pattern[:-1]
        return req_path.startswith(prefix)
    return req_path == pattern


def resolve_headers_for_path(header_rules: list[dict[str, str]], req_path: str) -> dict[str, str]:
    """Resolve effective response headers matching render.yaml rules for a request path."""
    resolved: dict[str, str] = {}
    for rule in header_rules:
        if _path_matches(rule["path"], req_path):
            resolved[rule["name"]] = rule["value"]
    return resolved


class _RenderStaticHandler(http.server.BaseHTTPRequestHandler):
    def __init__(
        self,
        *args: Any,
        dist_dir: Path,
        header_rules: list[dict[str, str]],
        spa_rewrite: bool,
        **kwargs: Any,
    ) -> None:
        self.dist_dir = dist_dir
        self.header_rules = header_rules
        self.spa_rewrite = spa_rewrite
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def do_GET(self) -> None:  # noqa: N802
        req_path = self.path.split("?", 1)[0]
        rel = req_path.lstrip("/")
        candidate = (self.dist_dir / rel).resolve()
        dist_resolved = self.dist_dir.resolve()

        if not str(candidate).startswith(str(dist_resolved)):
            self.send_error(403)
            return

        if candidate.is_dir():
            candidate = candidate / "index.html"

        effective_path = req_path
        if not candidate.is_file():
            if self.spa_rewrite:
                candidate = dist_resolved / "index.html"
                effective_path = "/index.html"
            else:
                self.send_error(404)
                return

        body = candidate.read_bytes()
        ctype, _ = mimetypes.guess_type(str(candidate))
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        for name, value in resolve_headers_for_path(self.header_rules, effective_path).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


class _ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _find_browser_binary() -> str | None:
    env_bin = os.environ.get("CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    for win_path in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if Path(win_path).is_file():
            return win_path
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _SimpleCdpClient:
    """Minimal stdlib RFC6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str) -> None:
        assert ws_url.startswith("ws://")
        host_port, path = ws_url[5:].split("/", 1)
        host, port_s = host_port.split(":", 1)
        self.sock = socket.create_connection((host, int(port_s)), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake closed unexpectedly")
            buf += chunk
        header_end = buf.index(b"\r\n\r\n") + 4
        self._rx = bytearray(buf[header_end:])
        self._msg_id = 0

    def _read_exact(self, n: int) -> bytes:
        while len(self._rx) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("CDP socket closed")
            self._rx.extend(chunk)
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def _send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> dict[str, Any]:
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if (b2 & 0x80) else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed")
            if opcode == 0x9:
                # Ignore ping or close; CDP server pings rarely on localhost.
                continue
            if opcode == 0x1:
                msg: dict[str, Any] = json.loads(payload.decode("utf-8"))
                return msg

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        events: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self._msg_id += 1
        target_id = self._msg_id
        self._send_text(json.dumps({"id": target_id, "method": method, "params": params or {}}))
        while True:
            msg = self._recv_message()
            if msg.get("id") == target_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                res: dict[str, Any] = msg.get("result", {})
                return res
            if events is not None:
                events.append(msg)

    def drain_events(self, events: list[dict[str, Any]], duration_s: float = 0.8) -> None:
        deadline = time.monotonic() + duration_s
        self.sock.settimeout(0.1)
        try:
            while time.monotonic() < deadline:
                try:
                    events.append(self._recv_message())
                except TimeoutError:
                    continue
        finally:
            self.sock.settimeout(10)

    def close(self) -> None:
        self.sock.close()


def _verify_http_headers(base_url: str, dist_dir: Path) -> None:
    asset_files = list((dist_dir / "assets").glob("*.js"))
    if not asset_files:
        raise RuntimeError("No built JS assets found under apps/web/dist/assets/")
    asset_name = asset_files[0].name

    checks = [
        ("/", "no-cache"),
        ("/index.html", "no-cache"),
        ("/opportunities/test-spa-route", "no-cache"),
        (f"/assets/{asset_name}", "public, max-age=31536000, immutable"),
    ]
    for path, expected_cc in checks:
        req = urllib.request.Request(f"{base_url}{path}")  # noqa: S310
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            assert resp.status == 200, f"Unexpected status {resp.status} for {path}"
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            assert hdrs.get("cache-control") == expected_cc, (
                f"{path} Cache-Control mismatch: {hdrs.get('cache-control')!r} != {expected_cc!r}"
            )
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert hdrs.get("strict-transport-security") == "max-age=31536000; includeSubDomains"
            assert hdrs.get("referrer-policy") == "strict-origin-when-cross-origin"
            assert hdrs.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"
            csp = hdrs.get("content-security-policy", "")
            assert "default-src 'self'" in csp
            assert "unsafe-inline" not in csp
            assert "unsafe-eval" not in csp


def run_check(dist_dir: Path = DIST_DIR, blueprint_path: Path = RENDER_YAML) -> None:
    """Serve dist with render.yaml headers and verify zero CSP/console errors in Chromium."""
    if not (dist_dir / "index.html").is_file():
        raise RuntimeError(f"Built static bundle not found at {dist_dir}. Run npm run build first.")

    header_rules, spa_rewrite = load_static_service_rules(blueprint_path)
    handler_cls = functools.partial(
        _RenderStaticHandler,
        dist_dir=dist_dir,
        header_rules=header_rules,
        spa_rewrite=spa_rewrite,
    )
    server = _ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        _verify_http_headers(base_url, dist_dir)
        browser_bin = _find_browser_binary()
        if not browser_bin:
            raise RuntimeError("No Chrome/Chromium/Edge binary found for headless CSP check.")

        debug_port = _free_port()
        with tempfile.TemporaryDirectory(
            prefix="cyberscout-cdp-", ignore_cleanup_errors=True
        ) as profile_dir:
            proc = subprocess.Popen(  # noqa: S603
                [
                    browser_bin,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-sandbox",
                    f"--remote-debugging-port={debug_port}",
                    f"--user-data-dir={profile_dir}",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                ws_url = ""
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(  # noqa: S310
                            f"http://127.0.0.1:{debug_port}/json/list", timeout=2
                        ) as resp:
                            targets = json.loads(resp.read().decode("utf-8"))
                        pages = [t for t in targets if t.get("type") == "page"]
                        if pages:
                            ws_url = str(pages[0]["webSocketDebuggerUrl"])
                            break
                    except Exception:
                        time.sleep(0.2)
                if not ws_url:
                    raise RuntimeError("Headless browser failed to expose CDP target.")

                cdp = _SimpleCdpClient(ws_url)
                try:
                    events: list[dict[str, Any]] = []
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
                                "    blockedURI: e.blockedURI,"
                                "    sourceFile: e.sourceFile"
                                "  });"
                                "});"
                            )
                        },
                        events=events,
                    )

                    for route in ("/", "/opportunities/test-spa-route"):
                        cdp.call("Page.navigate", {"url": f"{base_url}{route}"}, events=events)
                        cdp.drain_events(events, duration_s=1.0)
                        eval_res = cdp.call(
                            "Runtime.evaluate",
                            {
                                "expression": (
                                    "JSON.stringify({"
                                    "  heading: document.querySelector('h1')?.textContent || '',"
                                    "  violations: window.__cspViolations || []"
                                    "})"
                                ),
                                "returnByValue": True,
                            },
                            events=events,
                        )
                        payload = json.loads(eval_res["result"]["value"])
                        assert payload["heading"] == "CyberScout AI v2 Foundation", (
                            f"App failed to render on {route}: {payload}"
                        )
                        assert payload["violations"] == [], (
                            f"CSP violations detected on {route}: {payload['violations']}"
                        )

                    for evt in events:
                        method = evt.get("method")
                        params = evt.get("params", {})
                        if method == "Runtime.exceptionThrown":
                            raise AssertionError(f"Runtime exception in browser: {params}")
                        if method == "Runtime.consoleAPICalled" and params.get("type") == "error":
                            raise AssertionError(f"Console error in browser: {params}")
                        if (
                            method == "Log.entryAdded"
                            and params.get("entry", {}).get("level") == "error"
                        ):
                            raise AssertionError(f"Browser log error: {params}")

                    with contextlib.suppress(Exception):
                        cdp.call("Browser.close")
                finally:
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
    finally:
        server.shutdown()
        server.server_close()

    print("Static headers and headless Chromium CSP check passed with 0 violations.")


if __name__ == "__main__":
    run_check()
