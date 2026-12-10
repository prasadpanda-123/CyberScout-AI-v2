"""Serve apps/web/dist with firebase.json headers and check zero CSP violations in Chromium."""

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
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "apps" / "web" / "dist"
FIREBASE_JSON = REPO_ROOT / "firebase.json"


def load_hosting_rules(
    firebase_json_path: Path = FIREBASE_JSON,
) -> tuple[list[dict[str, Any]], bool]:
    """Load header rules and SPA rewrite flag from firebase.json hosting config."""
    data = json.loads(firebase_json_path.read_text(encoding="utf-8"))
    hosting = data.get("hosting", {})
    headers: list[dict[str, Any]] = list(hosting.get("headers", []))
    has_spa_rewrite = any(
        r.get("source") == "**" and r.get("destination") == "/index.html"
        for r in hosting.get("rewrites", [])
    )
    return headers, has_spa_rewrite


def _glob_matches(pattern: str, req_path: str) -> bool:
    if pattern in {"**", "/**"}:
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-2]
        return req_path.startswith(prefix)
    if pattern.endswith("/*"):
        prefix = pattern[:-1]
        return req_path.startswith(prefix) and "/" not in req_path[len(prefix) :]
    return req_path == pattern


def resolve_headers_for_path(
    header_blocks: list[dict[str, Any]], req_path: str
) -> dict[str, str]:
    """Resolve effective response headers matching firebase.json rules for a path."""
    resolved: dict[str, str] = {}
    for block in header_blocks:
        source = str(block.get("source", ""))
        if _glob_matches(source, req_path):
            for hdr in block.get("headers", []):
                resolved[str(hdr["key"])] = str(hdr["value"])
    return resolved


class _HostingStaticHandler(http.server.BaseHTTPRequestHandler):
    def __init__(
        self,
        *args: Any,
        dist_dir: Path,
        header_blocks: list[dict[str, Any]],
        spa_rewrite: bool,
        **kwargs: Any,
    ) -> None:
        self.dist_dir = dist_dir
        self.header_blocks = header_blocks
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
        for name, value in resolve_headers_for_path(self.header_blocks, effective_path).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


class _ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _find_browser_candidates() -> list[str]:
    candidates: list[str] = []
    env_bin = os.environ.get("CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        candidates.append(env_bin)
    # Prefer native Chrome/Edge .deb installs before generic names or snap wrappers on Linux CI.
    for linux_path in (
        "/opt/google/chrome/chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/microsoft-edge",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if Path(linux_path).is_file() and linux_path not in candidates:
            candidates.append(linux_path)
    for name in (
        "google-chrome",
        "google-chrome-stable",
        "microsoft-edge",
        "chromium",
        "chromium-browser",
        "chrome",
        "msedge",
    ):
        found = shutil.which(name)
        if found and found not in candidates:
            candidates.append(found)
    pw_cache = Path.home() / ".cache" / "ms-playwright"
    if pw_cache.is_dir():
        for candidate in sorted(pw_cache.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            c_str = str(candidate)
            if candidate.is_file() and c_str not in candidates:
                candidates.append(c_str)
    for win_path in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if Path(win_path).is_file() and win_path not in candidates:
            candidates.append(win_path)
    return candidates


def _find_browser_binary() -> str | None:
    candidates = _find_browser_candidates()
    return candidates[0] if candidates else None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _read_devtools_port(profile_dir: Path, default_port: int) -> int:
    active_file = profile_dir / "DevToolsActivePort"
    if active_file.is_file():
        with contextlib.suppress(OSError, ValueError):
            first_line = active_file.read_text(encoding="utf-8").splitlines()[0].strip()
            if first_line.isdigit():
                return int(first_line)
    return default_port


def _open_or_find_page_target(port: int) -> tuple[str, str]:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as resp:  # noqa: S310
        targets: list[dict[str, Any]] = json.loads(resp.read().decode("utf-8"))
    pages = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
    if pages:
        return str(pages[0]["id"]), str(pages[0]["webSocketDebuggerUrl"])

    req = urllib.request.Request(  # noqa: S310
        f"http://127.0.0.1:{port}/json/new?about:blank",
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=2) as resp:  # noqa: S310
        created: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
    ws = str(created.get("webSocketDebuggerUrl") or "")
    target_id = str(created.get("id") or "")
    if ws:
        return target_id, ws
    raise RuntimeError("No page target available in /json/list or /json/new")


def _is_ci_env() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


def _port_is_open(port: int) -> bool:
    with contextlib.suppress(OSError):
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    return False


def _cleanup_profile_dir(prof_dir: Path) -> None:
    """Remove temporary browser profile directory and fail if artifacts remain."""
    for _ in range(10):
        if not prof_dir.exists():
            return
        with contextlib.suppress(OSError):
            shutil.rmtree(prof_dir)
        if not prof_dir.exists():
            return
        time.sleep(0.1)
    shutil.rmtree(prof_dir)
    if prof_dir.exists():
        raise RuntimeError(f"Failed to delete temporary profile dir: {prof_dir}")


def build_headless_browser_command(
    browser_bin: str,
    *,
    headless_flag: str,
    debug_port: int,
    profile_dir: Path,
    extra_flags: tuple[str, ...] = (),
    ci_mode: bool | None = None,
) -> list[str]:
    """Build Chromium/Edge CLI flags with CI-only sandbox disable and exact CDP origin."""
    use_ci_sandbox = _is_ci_env() if ci_mode is None else ci_mode
    cmd = [
        browser_bin,
        headless_flag,
        "--disable-gpu",
    ]
    if use_ci_sandbox:
        cmd.extend(["--no-sandbox", "--disable-setuid-sandbox", "--disable-gpu-sandbox"])
    cmd.extend(
        [
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-extensions",
            "--disable-sync",
            "--mute-audio",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debug_port}",
            f"--remote-allow-origins=http://127.0.0.1:{debug_port}",
            f"--user-data-dir={profile_dir}",
            *extra_flags,
            "about:blank",
        ]
    )
    return cmd


@contextlib.contextmanager
def open_headless_cdp_browser(
    *,
    extra_flags: tuple[str, ...] = (),
    timeout_s: float = 30.0,
) -> Iterator[tuple[int, str, _SimpleCdpClient]]:
    """Launch headless Chromium/Edge and yield (debug_port, target_id, cdp)."""
    candidates = _find_browser_candidates()
    if not candidates:
        raise RuntimeError("No Chrome/Chromium/Edge binary found for headless CSP check.")

    diagnostics: list[str] = []
    for browser_bin in candidates:
        for headless_flag in ("--headless=new", "--headless"):
            debug_port = _free_port()
            prof_dir = Path(tempfile.mkdtemp(prefix="cyberscout-cdp-"))
            stderr_path = prof_dir / "browser-stderr.log"
            cmd = build_headless_browser_command(
                browser_bin,
                headless_flag=headless_flag,
                debug_port=debug_port,
                profile_dir=prof_dir,
                extra_flags=extra_flags,
            )
            stderr_fh = stderr_path.open("w+", encoding="utf-8", errors="replace")
            proc = subprocess.Popen(  # noqa: S603
                cmd, stdout=stderr_fh, stderr=subprocess.STDOUT
            )
            ws_url = ""
            target_id = ""
            active_port = debug_port
            poll_err = ""
            try:
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        poll_err = f"exited immediately with code {proc.returncode}"
                        break
                    active_port = _read_devtools_port(prof_dir, debug_port)
                    try:
                        target_id, ws_url = _open_or_find_page_target(active_port)
                        break
                    except Exception as exc:
                        poll_err = f"{type(exc).__name__}: {exc}"
                        time.sleep(0.25)

                if not ws_url:
                    stderr_fh.flush()
                    tail = ""
                    with contextlib.suppress(OSError):
                        log_text = stderr_path.read_text(encoding="utf-8", errors="replace")
                        tail = " | ".join(log_text.splitlines()[-15:])
                    diagnostics.append(
                        f"bin={browser_bin} flag={headless_flag} port={active_port} "
                        f"rc={proc.poll()} err={poll_err} stderr={tail}"
                    )
                    continue

                cdp = _SimpleCdpClient(ws_url)
                try:
                    yield active_port, target_id, cdp
                    return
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
                stderr_fh.close()
                close_deadline = time.monotonic() + 3.0
                while time.monotonic() < close_deadline and _port_is_open(active_port):
                    time.sleep(0.1)
                if _port_is_open(active_port):
                    raise RuntimeError(
                        f"CDP debug port {active_port} stayed open after browser shutdown."
                    )
                _cleanup_profile_dir(prof_dir)

    detail = " ;; ".join(diagnostics)
    raise RuntimeError(f"Headless browser failed to expose CDP target ({detail}).")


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
            f"Origin: http://{host_port}\r\n"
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


def run_check(dist_dir: Path = DIST_DIR, firebase_json_path: Path = FIREBASE_JSON) -> None:
    """Serve dist with firebase.json headers and assert zero CSP/console errors in Chromium."""
    if not (dist_dir / "index.html").is_file():
        raise RuntimeError(f"Built static bundle not found at {dist_dir}. Run npm run build first.")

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
    base_url = f"http://127.0.0.1:{port}"

    try:
        _verify_http_headers(base_url, dist_dir)
        with open_headless_cdp_browser() as (_port, _target_id, cdp):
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
                assert payload["heading"] == "CyberScout AI v2", (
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
    finally:
        server.shutdown()
        server.server_close()

    print("Firebase Hosting headers and headless Chromium CSP check passed with 0 violations.")


if __name__ == "__main__":
    run_check()
