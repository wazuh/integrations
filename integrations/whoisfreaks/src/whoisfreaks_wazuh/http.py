"""Small HTTP client on top of http.client (standard library only).

Why not urllib or requests: Wazuh runs integrations with its bundled Python,
and a feed sync makes hundreds of large streamed requests. http.client keeps
one TLS connection open across pages and lets the caller read a response line
by line instead of loading millions of rows into memory.

The API key only ever travels in the X-API-KEY header. It is never put in a
URL, a log line or an exception message.
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import os
import random
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import quote, unquote, urlencode, urlsplit

from .constants import USER_AGENT
from .errors import ConfigError, ResponseFormatError, TransientError, classify_http_error
from .log import register_secret

LOG = logging.getLogger("whoisfreaks.http")

NETWORK_ERRORS = (OSError, http.client.HTTPException, socket.timeout, ssl.SSLError)
MAX_ERROR_BODY = 65536
# Largest JSON answer read into memory. The biggest lookup answers (DNS or
# WHOIS history, bulk lookups) stay far below this.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
TUNNEL_STATUS_RE = re.compile(r"Tunnel connection failed: (\d{3})")


class _NotSent(Exception):
    """A network error before the server could have processed the request."""

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause


@dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    body: bytes = b""

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except RecursionError:
            # A hostile or broken answer nested thousands of levels deep.
            raise ValueError("JSON nested too deeply") from None


@dataclass
class RetryPolicy:
    max_retries: int = 4
    backoff_base: float = 2.0
    backoff_max: float = 120.0
    sleep: Callable[[float], None] = field(default=time.sleep, repr=False)

    def delay(self, attempt: int, retry_after: Optional[float] = None) -> float:
        if retry_after is not None and retry_after >= 0:
            return min(retry_after, self.backoff_max)
        ceiling = min(self.backoff_max, self.backoff_base * (2**attempt))
        # Full jitter keeps many managers from retrying in lockstep.
        return random.uniform(ceiling / 2, ceiling)


# CA bundles of the common Linux families, in the order they are tried.
SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",  # RHEL, Rocky, Alma, Amazon Linux, Fedora
    "/etc/ssl/ca-bundle.pem",  # SUSE
    "/etc/ssl/cert.pem",  # others
)


def _fallback_ca_bundle() -> Optional[str]:
    for path in SYSTEM_CA_BUNDLES:
        if os.path.isfile(path):
            return path
    try:
        import certifi  # shipped with the Python bundled in Wazuh

        return certifi.where()
    except ImportError:
        return None


def _has_default_cas() -> bool:
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.isfile(paths.cafile):
        return True
    return bool(paths.capath and os.path.isdir(paths.capath) and os.listdir(paths.capath))


def tls_context(ca_bundle: Optional[str] = None, verify: bool = True) -> ssl.SSLContext:
    """TLS context that verifies certificates, even on Wazuh's bundled Python.

    The Python that ships with Wazuh looks for CA certificates under
    /usr/local/ssl, which does not exist on most hosts, so every HTTPS call
    would fail verification. When the default locations are empty, the
    system CA bundle is loaded instead (it includes any corporate CA added
    to the host), and certifi as a last resort. ca_bundle overrides both.
    """
    if ca_bundle:
        try:
            ctx = ssl.create_default_context(cafile=ca_bundle)
        except (OSError, ssl.SSLError) as exc:
            reason = getattr(exc, "strerror", None) or getattr(exc, "reason", None) or exc
            raise ConfigError(f"cannot load the CA bundle {ca_bundle}: {reason}") from None
    else:
        ctx = ssl.create_default_context()
        if not _has_default_cas():
            fallback = _fallback_ca_bundle()
            if fallback:
                ctx.load_verify_locations(cafile=fallback)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def encode_query(params: Optional[Mapping[str, Any]]) -> str:
    if not params:
        return ""
    clean = []
    for key, value in params.items():
        if value is None or value == "":
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        clean.append((key, str(value)))
    return urlencode(clean)


READ_CHUNK = 65536


def read_at_most(resp: Any, limit: int) -> bytes:
    """Read the body up to limit bytes, a piece at a time.

    resp.read(limit) would allocate the whole limit at once on Python 3.10
    when the answer has no Content-Length (chunked): 32 MB for every lookup.
    """
    parts: List[bytes] = []
    total = 0
    while total < limit:
        piece = resp.read(min(READ_CHUNK, limit - total))
        if not piece:
            break
        parts.append(piece)
        total += len(piece)
    return b"".join(parts)


def retry_after_seconds(headers: Mapping[str, str]) -> Optional[float]:
    """Seconds to wait from Retry-After or WhoisFreaks rate-limit headers.

    X-RateLimit-Remaining-Time is in nanoseconds (documented in the API spec).
    """
    value = headers.get("retry-after")
    if value:
        try:
            return max(0.0, float(value))
        except ValueError:
            pass
    value = headers.get("x-ratelimit-remaining-time")
    if value:
        try:
            return max(0.0, float(value) / 1e9)
        except ValueError:
            pass
    return None


class HttpClient:
    """One persistent connection to one base URL, with retries."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: Optional[str],
        timeout: float = 30.0,
        retry: Optional[RetryPolicy] = None,
        proxy: Optional[str] = None,
        ca_bundle: Optional[str] = None,
        verify_tls: bool = True,
        user_agent: str = USER_AGENT,
        retry_sent_gets: bool = True,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        """retry_sent_gets=False: a GET that went out and got no answer is not
        sent again. Lookups are charged per request, and a timeout does not
        say whether the server counted it.
        """
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"invalid base URL: {base_url!r}")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.base_path = parts.path.rstrip("/")
        self.timeout = timeout
        self.retry = retry or RetryPolicy()
        self.user_agent = user_agent
        self._api_key = api_key or ""
        self.retry_sent_gets = retry_sent_gets
        self.max_response_bytes = max_response_bytes
        self.deadline: Optional[float] = None  # time.monotonic() value; see set_deadline
        self._proxy = urlsplit(proxy) if proxy else None
        if self._proxy is not None:
            if self._proxy.scheme != "http":
                raise ConfigError(
                    "[api] proxy: only http:// proxy URLs are supported. HTTPS traffic to "
                    "WhoisFreaks still goes through the proxy encrypted (CONNECT)."
                )
            # Both spellings: p%40ss in the URL, p@ss on the wire.
            register_secret(self._proxy.password)
            register_secret(self._proxy.password and unquote(self._proxy.password))
        self._ssl = None
        if self.scheme == "https":
            self._ssl = tls_context(ca_bundle, verify_tls)
            if not verify_tls:
                LOG.warning(
                    "TLS certificate checks are off for %s (verify_tls = no); the API key "
                    "could be read by anyone who can intercept this connection",
                    self.host,
                )
        self._conn: Optional[http.client.HTTPConnection] = None

    def set_deadline(self, deadline: Optional[float]) -> None:
        """No request or retry wait goes past this time.monotonic() value."""
        self.deadline = deadline

    def _remaining(self) -> Optional[float]:
        return None if self.deadline is None else self.deadline - time.monotonic()

    # connection handling -------------------------------------------------

    def _new_connection(self) -> http.client.HTTPConnection:
        if self._proxy is not None:
            p_host = self._proxy.hostname or ""
            p_port = self._proxy.port or 80
            if self.scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    p_host, p_port, timeout=self.timeout, context=self._ssl
                )
            else:
                conn = http.client.HTTPConnection(p_host, p_port, timeout=self.timeout)
            headers = {}
            if self._proxy.username:
                # Percent-encoded in the URL (p%40ss for p@ss), plain on the wire.
                user = unquote(self._proxy.username)
                token = f"{user}:{unquote(self._proxy.password or '')}".encode()
                headers["Proxy-Authorization"] = "Basic " + base64.b64encode(token).decode()
            conn.set_tunnel(self.host, self.port, headers=headers)
            return conn
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=self._ssl
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _connection(self) -> http.client.HTTPConnection:
        if self._conn is None:
            self._conn = self._new_connection()
        return self._conn

    def reset(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001 - closing a broken socket
                pass
        self._conn = None

    close = reset

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.reset()

    # requests ------------------------------------------------------------

    def _target(self, path: str, params: Optional[Mapping[str, Any]]) -> str:
        target = self.base_path + quote(path, safe="/-_.~")
        query = encode_query(params)
        return f"{target}?{query}" if query else target

    def _headers(self, extra: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        headers = {"User-Agent": self.user_agent, "Accept-Encoding": "identity"}
        if self._api_key:
            headers["X-API-KEY"] = self._api_key
        if extra:
            headers.update(extra)
        return headers

    def _send(self, method: str, target: str, body: Optional[bytes], headers: Dict[str, str]):
        reused = self._conn is not None
        conn = self._connection()
        remaining = self._remaining()
        timeout = self.timeout if remaining is None else max(0.5, min(self.timeout, remaining))
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
        try:
            conn.request(method, target, body=body, headers=headers)
        except NETWORK_ERRORS as exc:
            match = TUNNEL_STATUS_RE.search(str(exc))
            if match and match.group(1) in ("403", "407"):
                # The proxy said no: retrying will not change its mind.
                self.reset()
                raise ConfigError(
                    f"the proxy refused the connection (HTTP {match.group(1)}"
                    + (
                        ": check the user and password in [api] proxy)"
                        if match.group(1) == "407"
                        else ")"
                    )
                ) from None
            raise _NotSent(exc) from None
        try:
            return conn.getresponse()
        except (http.client.RemoteDisconnected, ConnectionResetError) as exc:
            if reused:
                # The server closed an idle keep-alive connection before
                # reading the request: nothing was processed.
                raise _NotSent(exc) from None
            raise

    def open(
        self,
        method: str,
        path: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        json_body: Any = None,
        accept: str = "*/*",
    ) -> http.client.HTTPResponse:
        """Send one request and return the unread response (no retries).

        The caller must read the response to the end, or call reset(), before
        the next request. Network errors are raised as TransientError.
        """
        body = None
        extra = {"Accept": accept}
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            extra["Content-Type"] = "application/json"
        target = self._target(path, params)
        started = time.monotonic()
        try:
            resp = self._send(method, target, body, self._headers(extra))
        except _NotSent as exc:
            self.reset()
            raise TransientError(
                f"{method} {path}: network error ({type(exc.cause).__name__})"
            ) from None
        except NETWORK_ERRORS as exc:
            # The request went out but no response came back. A POST may
            # already have been processed (and charged), so say so.
            self.reset()
            err = TransientError(f"{method} {path}: network error ({type(exc).__name__})")
            err.request_sent = True  # type: ignore[attr-defined]
            raise err from None
        LOG.debug("%s %s -> %s in %.2fs", method, path, resp.status, time.monotonic() - started)
        return resp

    def request(
        self,
        method: str,
        path: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        json_body: Any = None,
        accept: str = "application/json",
        ok_statuses: frozenset = frozenset({200}),
        context: str = "",
    ) -> HttpResponse:
        """Request with retries. Returns the response or raises a typed error.

        POST requests (the bulk lookups) are retried only when the server
        cannot have processed them: an error before the request was sent, or
        a 429 rate-limit answer. Anything else may already have used credits.
        """
        attempt = 0
        label = context or f"{method} {path}"
        while True:
            sent = False
            remaining = self._remaining()
            if remaining is not None and remaining <= 0:
                raise TransientError(f"{label}: time budget used up before the request")
            try:
                resp = self.open(method, path, params, json_body=json_body, accept=accept)
                sent = True
                ok = resp.status in ok_statuses
                limit = self.max_response_bytes if ok else MAX_ERROR_BODY
                raw = read_at_most(resp, limit + 1)
                headers = {k.lower(): v for k, v in resp.getheaders()}
                if len(raw) > limit:
                    # The rest is unread: this connection cannot be reused.
                    self.reset()
                    if ok:
                        raise ResponseFormatError(
                            f"{label}: answer larger than {limit // (1024 * 1024)} MB; not read",
                            http_status=resp.status,
                        )
                    raw = raw[:limit]
                elif resp.will_close:
                    self.reset()
                if ok:
                    return HttpResponse(resp.status, headers, raw)
                # 408, 429 and 5xx come back as TransientError and are retried
                # below; everything else is final.
                raise classify_http_error(
                    resp.status,
                    raw[:MAX_ERROR_BODY],
                    retry_after=retry_after_seconds(headers),
                    context=label,
                )
            except TransientError as err:
                sent = sent or getattr(err, "request_sent", False)
                if method != "GET" and sent and err.http_status != 429:
                    raise
                if sent and err.http_status is None and not self.retry_sent_gets:
                    raise
                if attempt >= self.retry.max_retries:
                    raise
                wait = self.retry.delay(attempt, getattr(err, "retry_after", None))
                remaining = self._remaining()
                if remaining is not None and wait >= remaining:
                    raise
                LOG.warning(
                    "%s; retry %d/%d in %.1fs", err, attempt + 1, self.retry.max_retries, wait
                )
                self.retry.sleep(wait)
                attempt += 1
            except NETWORK_ERRORS as exc:
                # Read errors after the request was sent (IncompleteRead etc).
                self.reset()
                wait = self.retry.delay(attempt)
                remaining = self._remaining()
                if (
                    method != "GET"
                    or not self.retry_sent_gets
                    or attempt >= self.retry.max_retries
                    or (remaining is not None and wait >= remaining)
                ):
                    raise TransientError(f"{label}: network error ({type(exc).__name__})") from None
                LOG.warning(
                    "%s: network error %s; retry %d/%d in %.1fs",
                    label,
                    type(exc).__name__,
                    attempt + 1,
                    self.retry.max_retries,
                    wait,
                )
                self.retry.sleep(wait)
                attempt += 1
