"""Typed errors and the mapping from WhoisFreaks responses to them.

Every error carries a short machine code (used in Wazuh events and rules) and
an operator message that says what to do next.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

SUPPORT = "support@whoisfreaks.com"
# Text from the API goes into logs and Wazuh events: no control characters
# (a newline could forge a log line) and a bounded length.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
MAX_API_MESSAGE = 300


def clean_text(value: str, limit: int = MAX_API_MESSAGE) -> str:
    return _CONTROL_RE.sub(" ", value).strip()[:limit]


class WhoisFreaksError(Exception):
    code = "error"

    def __init__(
        self,
        message: str,
        *,
        http_status: Optional[int] = None,
        api_message: str = "",
        code: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.api_message = api_message
        if code:
            self.code = code

    @property
    def message(self) -> str:
        return str(self)


class ConfigError(WhoisFreaksError):
    code = "config_error"


class ValidationError(ConfigError):
    """A lookup parameter failed validation before any request was sent."""

    code = "invalid_parameter"


class TransientError(WhoisFreaksError):
    """Network trouble, timeouts, 408, 429 and 5xx. Safe to retry."""

    code = "transient"

    def __init__(self, message: str, *, retry_after: Optional[float] = None, **kw) -> None:
        super().__init__(message, **kw)
        self.retry_after = retry_after


class RateLimitError(TransientError):
    code = "rate_limited"


class AuthError(WhoisFreaksError):
    """Missing or invalid API key. Every later call would fail the same way."""

    code = "invalid_api_key"


class PlanError(WhoisFreaksError):
    """The plan does not cover the endpoint, feed or date, or credits ran out."""

    code = "plan_not_covered"


class AccessDeniedError(WhoisFreaksError):
    code = "access_denied"


class NotFoundError(WhoisFreaksError):
    code = "not_found"


class RecordNotFoundError(WhoisFreaksError):
    """401 "Api record not found": on a feed, the offset is past the data."""

    code = "record_not_found"


class RequestError(WhoisFreaksError):
    code = "bad_request"


class ResponseFormatError(WhoisFreaksError):
    code = "bad_response"


class LocalWriteError(Exception):
    """A local file (day file, archive) could not be written.

    Deliberately not an OSError: the feed reader treats OSError as a lost
    connection and retries, while a full or read-only disk needs the operator.
    """

    def __init__(self, path: str, cause: OSError) -> None:
        super().__init__(f"cannot write {path}: {cause.strerror or cause}")
        self.path = path
        self.cause = cause


class AlreadyRunning(WhoisFreaksError):
    code = "already_running"


def _parse_error_body(body: bytes) -> dict:
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def api_message_from(body: bytes) -> str:
    data = _parse_error_body(body)
    for key in ("message", "error", "detail", "title"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return clean_text(value)
    return ""


def classify_http_error(
    status: int,
    body: bytes,
    *,
    retry_after: Optional[float] = None,
    context: str = "request",
) -> WhoisFreaksError:
    """Turn an error response (or a JSON body on a stream call) into an error.

    The rules follow the documented WhoisFreaks errors:

    * 400 "Please pass valid apiKey param value": invalid or missing key.
    * 400 "Please provide the date parameter": missing date.
    * 401 "Api record not found": offset past the data on a feed.
    * 403: endpoint or feed not in the subscription (or TLD not supported).
    * 412: plan limit reached and the subscription is cancelled.
    * 413 "Please upgrade your plans": plan does not cover the feed or date.
      On lookups, 413 also means the credits are used up.
    """
    data = _parse_error_body(body)
    message = api_message_from(body)
    lowered = message.lower()
    where = f"{context}: " if context else ""
    kw: Dict[str, Any] = {"http_status": status, "api_message": message}

    edge = data.get("cloudflare_error") or data.get("error_name") == "browser_signature_banned"
    if not edge and status == 403 and not data:
        head = body[:4096].lower()
        edge = b"cloudflare" in head or b"error code: 10" in head
    if edge:
        return AccessDeniedError(
            f"{where}the request was blocked before it reached WhoisFreaks "
            f"(HTTP {status}, {data.get('error_name') or 'edge block'}). "
            "Check proxies or TLS inspection that change request headers.",
            code="edge_blocked",
            **kw,
        )
    if status == 400 and ("apikey" in lowered or "api key" in lowered):
        return AuthError(
            f"{where}WhoisFreaks rejected the API key (HTTP 400: {message}). "
            "Check the key in the api_key file.",
            **kw,
        )
    if status == 400 and "date" in lowered:
        return RequestError(f"{where}{message or 'missing or invalid date'}", code="bad_date", **kw)
    if status == 400:
        return RequestError(f"{where}invalid request (HTTP 400: {message or 'no message'})", **kw)
    if status == 401 and "record not found" in lowered:
        return RecordNotFoundError(f"{where}no records at this position ({message})", **kw)
    if status == 401:
        return AuthError(
            f"{where}WhoisFreaks rejected the API key (HTTP 401: {message or 'unauthorized'}).",
            **kw,
        )
    if status == 403:
        return AccessDeniedError(
            f"{where}access denied (HTTP 403: {message or 'forbidden'}). The subscription "
            "does not include this endpoint or feed, or the input is not supported.",
            **kw,
        )
    if status == 404:
        return NotFoundError(f"{where}no data found (HTTP 404: {message or 'not found'})", **kw)
    if status == 412:
        return PlanError(
            f"{where}plan limit reached (HTTP 412: {message or 'precondition failed'}).",
            code="plan_limit",
            **kw,
        )
    if status == 413 and any(w in lowered for w in ("credit", "surcharge", "quota")):
        return PlanError(
            f"{where}WhoisFreaks credits are used up (HTTP 413: {message}). Add credits "
            f"or contact {SUPPORT}.",
            code="credits_exhausted",
            **kw,
        )
    if status == 413:
        return PlanError(
            f"{where}the WhoisFreaks plan does not cover this request (HTTP 413: "
            f"{message or 'upgrade required'}). Disable it or contact {SUPPORT}.",
            **kw,
        )
    if status == 423:
        return RequestError(
            f"{where}private, reserved or bogon IP address (HTTP 423)", code="private_ip", **kw
        )
    if status == 429:
        return RateLimitError(
            f"{where}rate limit reached (HTTP 429)", retry_after=retry_after, **kw
        )
    if status == 408 or status >= 500:
        return TransientError(
            f"{where}temporary server error (HTTP {status}: {message or 'no message'})",
            retry_after=retry_after,
            **kw,
        )
    return WhoisFreaksError(f"{where}unexpected HTTP {status}: {message or 'no message'}", **kw)
