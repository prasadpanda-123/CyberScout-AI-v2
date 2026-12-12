"""Single SSRF-guarded outbound HTTP client with IP pinning, robots.txt, and conditionals."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

USER_AGENT = "CyberScoutAI-Bot/2.0 (+https://github.com/prasadpanda-123/CyberScout-AI-v2)"
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap
BLOCKED_DOMAINS = ("linkedin.com", "lnkd.in")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class UnsafeUrlError(ValueError):
    """Raised when a URL violates scheme, ToS exclusion, or SSRF IP policies."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response body exceeds MAX_RESPONSE_BYTES."""


@dataclass(frozen=True)
class HttpResponse:
    """Bounded HTTP response from an SSRF-validated origin."""

    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None


@dataclass(frozen=True)
class LinkCheckResult:
    """Link health probe outcome."""

    ok: bool
    http_status: int | None
    method_used: str


class HttpTransport(Protocol):
    """Transport abstraction enabling offline recorded-fixture testing."""

    def request(
        self,
        *,
        method: str,
        url: str,
        pinned_ip: str,
        headers: Mapping[str, str],
        timeout: float,
        max_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse: ...


def is_blocked_domain(hostname: str) -> bool:
    lowered = hostname.rstrip(".").lower()
    return any(lowered == dom or lowered.endswith(f".{dom}") for dom in BLOCKED_DOMAINS)


def _validate_ip_address(raw_ip: str) -> str:
    cleaned = raw_ip.split("%", 1)[0]
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        raise UnsafeUrlError(f"Blocked non-public IP destination: {addr}")
    return str(addr)


def validate_public_url(
    raw_url: str,
    *,
    resolver: Callable[..., list[tuple[Any, ...]]] | None = None,
) -> tuple[str, str]:
    """Validate URL scheme/ToS/IP safety and return (normalized_url, pinned_public_ip)."""
    active_resolver = resolver or socket.getaddrinfo
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeUrlError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("URLs containing embedded credentials are forbidden.")
    hostname = (parsed.hostname or "").strip().rstrip(".")
    if not hostname:
        raise UnsafeUrlError("URL hostname is missing.")
    lowered_host = hostname.lower()
    if lowered_host == "localhost" or lowered_host.endswith(".localhost"):
        raise UnsafeUrlError(f"Blocked localhost destination: {hostname}")
    # Fail closed on non-global literal IPs before invoking DNS resolution.
    try:
        ipaddress.ip_address(lowered_host.strip("[]"))
    except ValueError:
        pass
    else:
        _validate_ip_address(lowered_host.strip("[]"))
    if is_blocked_domain(hostname):
        raise UnsafeUrlError(f"ToS-excluded domain: {hostname}")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_infos = active_resolver(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeUrlError(f"DNS resolution failed for {hostname}") from exc
    if not addr_infos:
        raise UnsafeUrlError(f"No DNS addresses returned for {hostname}")

    pinned_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        pinned_ips.append(_validate_ip_address(str(sockaddr[0])))

    if not pinned_ips:
        raise UnsafeUrlError(f"No valid public IP found for {hostname}")

    return cleaned, pinned_ips[0]


class _PinnedHttpConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float) -> None:
        ssl_ctx = ssl.create_default_context()
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            context=ssl_ctx,
        )
        self._pinned_ip = pinned_ip
        self._ssl_ctx = ssl_ctx

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self.host)


class PinnedHttpTransport:
    """Production HTTP(S) transport pinning the validated DNS IP per hop."""

    def request(
        self,
        *,
        method: str,
        url: str,
        pinned_ip: str,
        headers: Mapping[str, str],
        timeout: float,
        max_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHttpsConnection(hostname, port, pinned_ip=pinned_ip, timeout=timeout)
        else:
            conn = _PinnedHttpConnection(hostname, port, pinned_ip=pinned_ip, timeout=timeout)

        try:
            if body is not None:
                conn.request(method, path, body=body, headers=dict(headers))
            else:
                conn.request(method, path, headers=dict(headers))
            resp = conn.getresponse()
            hdr_map = {k.lower(): v for k, v in resp.getheaders()}
            chunks: list[bytes] = []
            total = 0
            if method.upper() != "HEAD":
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ResponseTooLargeError(
                            f"Response exceeded max cap of {max_bytes} bytes for {url}"
                        )
                    chunks.append(chunk)
            body = b"".join(chunks)
            return HttpResponse(
                status=int(resp.status),
                headers=hdr_map,
                body=body,
                final_url=url,
                not_modified=int(resp.status) == 304,
                etag=hdr_map.get("etag"),
                last_modified=hdr_map.get("last-modified"),
            )
        finally:
            conn.close()


from typing import Any  # noqa: E402


def safe_fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    transport: HttpTransport | None = None,
    resolver: Callable[..., list[tuple[Any, ...]]] | None = None,
) -> HttpResponse:
    """Fetch a public URL with SSRF DNS+IP pinning, redirect re-checks, and no cookies."""
    active_transport: Any = transport or PinnedHttpTransport()
    current_url = url
    current_method = method.upper()
    active_headers = dict(extra_headers or {})

    for hop in range(max_redirects + 1):
        validated_url, pinned_ip = validate_public_url(current_url, resolver=resolver)
        parsed = urlparse(validated_url)
        headers: dict[str, str] = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        for k, v in active_headers.items():
            if k.lower() == "cookie":
                continue
            headers[k] = v
        if hop == 0 and current_method == "GET":
            if etag:
                headers["If-None-Match"] = etag
            if last_modified:
                headers["If-Modified-Since"] = last_modified

        req_kwargs: dict[str, Any] = {
            "method": current_method,
            "url": validated_url,
            "pinned_ip": pinned_ip,
            "headers": headers,
            "timeout": timeout,
            "max_bytes": max_bytes,
        }
        if body is not None:
            req_kwargs["body"] = body

        resp: HttpResponse = active_transport.request(**req_kwargs)
        if resp.status in _REDIRECT_STATUSES:
            if current_method in {"POST", "PUT", "PATCH", "DELETE"}:
                raise UnsafeUrlError(
                    f"Redirect refused for write/API method {current_method} from {validated_url}"
                )
            location = resp.headers.get("location", "").strip()
            if not location:
                raise UnsafeUrlError(f"Redirect without Location header from {validated_url}")
            if hop >= max_redirects:
                raise UnsafeUrlError(f"Exceeded max redirects ({max_redirects}) from {url}")
            next_url = urljoin(validated_url, location)
            next_parsed = urlparse(next_url)
            if next_parsed.netloc != parsed.netloc:
                active_headers = {
                    k: v
                    for k, v in active_headers.items()
                    if k.lower() not in {"authorization", "x-api-key", "x-goog-api-key"}
                }
            if resp.status in {301, 302, 303} and current_method not in {"GET", "HEAD"}:
                current_method = "GET"
            current_url = next_url
            continue
        return resp

    raise UnsafeUrlError(f"Exceeded max redirects ({max_redirects}) from {url}")


def check_robots_allowed(
    target_url: str,
    *,
    user_agent: str = USER_AGENT,
    transport: HttpTransport | None = None,
    resolver: Callable[..., list[tuple[Any, ...]]] | None = None,
) -> bool:
    """Verify robots.txt permits crawling target_url for our User-Agent."""
    validated_url, _ = validate_public_url(target_url, resolver=resolver)
    parsed = urlparse(validated_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    try:
        resp = safe_fetch(
            robots_url,
            method="GET",
            max_bytes=256 * 1024,
            transport=transport,
            resolver=resolver,
        )
    except UnsafeUrlError:
        return False
    except Exception:
        return False

    if resp.status in {404, 410}:
        return True
    if resp.status in {401, 403}:
        return False
    if resp.status >= 500 or resp.status >= 400:
        return False

    parser = RobotFileParser()
    parser.parse(resp.body.decode("utf-8", errors="replace").splitlines())
    return parser.can_fetch(user_agent, validated_url)


def check_link_health(
    url: str,
    *,
    transport: HttpTransport | None = None,
    resolver: Callable[..., list[tuple[Any, ...]]] | None = None,
) -> LinkCheckResult:
    """Check link liveness with HEAD, falling back to ranged GET if rejected."""
    head_err: Exception | None = None
    try:
        head_resp = safe_fetch(
            url,
            method="HEAD",
            timeout=8.0,
            max_bytes=4096,
            transport=transport,
            resolver=resolver,
        )
        if 200 <= head_resp.status < 400:
            return LinkCheckResult(ok=True, http_status=head_resp.status, method_used="HEAD")
        if head_resp.status not in {403, 405, 501}:
            return LinkCheckResult(ok=False, http_status=head_resp.status, method_used="HEAD")
    except UnsafeUrlError:
        return LinkCheckResult(ok=False, http_status=None, method_used="HEAD")
    except Exception as head_exc:
        # Some origins reset connections on HEAD; fall through to ranged GET probe.
        head_err = head_exc
    del head_err

    try:
        get_resp = safe_fetch(
            url,
            method="GET",
            extra_headers={"Range": "bytes=0-4095"},
            timeout=8.0,
            max_bytes=65536,
            transport=transport,
            resolver=resolver,
        )
        return LinkCheckResult(
            ok=200 <= get_resp.status < 400,
            http_status=get_resp.status,
            method_used="GET_RANGE",
        )
    except Exception:
        return LinkCheckResult(ok=False, http_status=None, method_used="GET_RANGE")
