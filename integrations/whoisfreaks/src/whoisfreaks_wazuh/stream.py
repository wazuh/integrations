"""WhoisFreaks stream feeds: status windows, date planning and page reading.

Contract (files.whoisfreaks.com):

* GET /v3.4/status gives each feed an [available_from, last_update] window.
  "Not Available" means the feed has no data.
* Every stream call needs date=YYYY-MM-DD and the key in X-API-KEY.
* Pages are limit/offset. CSV feeds repeat the header on every page. Past the
  end, a CSV feed returns only the header, the plain NRD list returns an
  empty body (or, per the spec, repeats its last line), and some deployments
  answer 401 "Api record not found". All of these mean "no more rows".
* A JSON body from a stream endpoint is always an error, whatever the status.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from .constants import FEED_STATUS_PATH, KIND_NRD, NOT_AVAILABLE, FeedSpec
from .errors import (
    RecordNotFoundError,
    ResponseFormatError,
    TransientError,
    classify_http_error,
)
from .http import NETWORK_ERRORS, HttpClient, retry_after_seconds

csv.field_size_limit(16 * 1024 * 1024)
# Longest line accepted from the plain NRD list (a domain name is at most 253).
MAX_PLAIN_LINE = 4096

Row = Dict[str, str]


@dataclass(frozen=True)
class FeedWindow:
    available_from: Optional[date]
    last_update: Optional[date]

    @property
    def available(self) -> bool:
        return self.available_from is not None and self.last_update is not None

    def contains(self, day: date) -> bool:
        return self.available and self.available_from <= day <= self.last_update  # type: ignore


def fetch_status(http: HttpClient) -> Dict[str, Any]:
    resp = http.request("GET", FEED_STATUS_PATH, context="feed status")
    try:
        data = resp.json()
    except ValueError:
        raise ResponseFormatError("feed status: response is not JSON") from None
    if not isinstance(data, dict):
        raise ResponseFormatError("feed status: unexpected response shape")
    return data


def _day(value: Any) -> Optional[date]:
    if not isinstance(value, str) or value.strip() == NOT_AVAILABLE:
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def feed_window(status: Mapping[str, Any], spec: FeedSpec) -> FeedWindow:
    node: Any = status
    for key in spec.status_pointer:
        node = node.get(key) if isinstance(node, dict) else None
    if not isinstance(node, dict):
        return FeedWindow(None, None)
    first, last = _day(node.get("available_from")), _day(node.get("last_update"))
    if first and last and first > last:
        return FeedWindow(None, None)
    return FeedWindow(first, last)


@dataclass
class DayPlan:
    days: List[date]
    notes: List[str]
    requested_handled: Optional[str] = None  # requested date that this plan consumes
    anchor: Optional[date] = None  # requested day the list should show on this run


def plan_days(
    spec: FeedSpec,
    window: FeedWindow,
    *,
    last_completed: Optional[date],
    completed: List[date],
    requested: Optional[date],
    requested_done: Optional[str],
    keep_days: int,
    skipped: Sequence[date] = (),
) -> DayPlan:
    """Decide which feed days to download on this run.

    * A requested date (config or --date) is used once if it lies inside the
      window; outside the window the run falls back to the latest day.
    * Without a pending requested date, the first run takes the latest day.
      Later runs move forward: NRD feeds (daily deltas) download every day
      after the last completed one, bounded by keep_days; threat feeds
      (daily snapshots) jump straight to the newest day.
    * NRD days skipped on an earlier run because they were not published
      are tried again while they are inside keep_days.
    """
    notes: List[str] = []
    if not window.available:
        return DayPlan([], ["feed reports Not Available"])
    latest = window.last_update
    done = set(completed)

    pending = requested is not None and requested.isoformat() != requested_done
    if pending and requested is not None:
        if window.contains(requested):
            days = [] if requested in done else [requested]
            if not days:
                notes.append(f"requested date {requested} already downloaded")
            return DayPlan(days, notes, requested.isoformat(), anchor=requested)
        notes.append(
            f"requested date {requested} is outside the available window "
            f"{window.available_from} to {latest}; using the latest day {latest}"
        )
        days = [] if latest in done else [latest]  # type: ignore
        return DayPlan(days, notes, requested.isoformat())

    first = window.available_from
    if latest is None or first is None:  # never: available() checked both
        return DayPlan([], notes)
    if last_completed is not None and latest < last_completed:
        # The status endpoint moved back (a republished or delayed day).
        # Downloading the older day again on every run would only be thrown
        # away by retention; keep the current list until status moves on.
        notes.append(
            f"the newest day reported ({latest}) is older than the last day downloaded "
            f"({last_completed}); keeping the current list"
        )
        return DayPlan([], notes)
    if spec.kind != KIND_NRD or last_completed is None:
        return DayPlan([] if latest in done else [latest], notes)

    start = max(
        last_completed + timedelta(days=1),
        latest - timedelta(days=keep_days - 1),
        first,
    )
    floor = max(latest - timedelta(days=keep_days - 1), first)
    days = sorted({d for d in skipped if floor <= d < start and d not in done})
    day = start
    while day <= latest:
        if day not in done:
            days.append(day)
        day += timedelta(days=1)
    return DayPlan(days, notes)


@dataclass
class PageResult:
    rows: int
    header: Optional[List[str]]
    first_value: Optional[str]
    last_value: Optional[str]
    # True when the page is empty because the API answered 401 "record not
    # found" rather than with a header-only or empty body.
    not_found: bool = False


class FeedReader:
    """Reads one page of a feed and hands every row to a callback."""

    def __init__(self, http: HttpClient, spec: FeedSpec, *, whois: bool = False) -> None:
        self.http = http
        self.spec = spec
        self.whois = whois if spec.supports_whois else False
        self.csv = spec.is_csv(self.whois)
        self._line_done = True

    def params(self, day: date, offset: int, limit: int) -> Dict[str, Any]:
        params: Dict[str, Any] = {"date": day.isoformat(), "limit": limit, "offset": offset}
        if self.spec.supports_whois:
            params["whois"] = self.whois
        return params

    def read_page(
        self,
        day: date,
        offset: int,
        limit: int,
        on_row: Callable[[Row], None],
    ) -> PageResult:
        """Read one page. Raises typed errors; network errors are TransientError.

        RecordNotFoundError at offset > 0 is turned into an empty page marked
        not_found: usually the offset is past the end of the data, but the API
        gives the same answer for an unknown key, so the caller decides.
        """
        label = f"{self.spec.name} {day} offset {offset}"
        resp = self.http.open(
            "GET",
            self.spec.path,
            self.params(day, offset, limit),
            accept="text/csv, text/plain, */*",
        )
        try:
            if resp.status != 200:
                headers = {k.lower(): v for k, v in resp.getheaders()}
                body = resp.read(65536)
                self.http.reset()
                raise classify_http_error(
                    resp.status, body, retry_after=retry_after_seconds(headers), context=label
                )
            ctype = (resp.getheader("Content-Type") or "").lower()
            if "html" in ctype:
                # A proxy, captive portal or error page, never feed data.
                raise ResponseFormatError(
                    f"{label}: the server sent an HTML page instead of feed data "
                    "(a proxy or captive portal in between?)"
                )
            first = resp.readline(MAX_PLAIN_LINE)
            while first and not first.strip():
                # Blank lines before the header or the first domain carry
                # nothing; an all-blank body ends as an empty page below.
                first = resp.readline(MAX_PLAIN_LINE)
            if first.lstrip()[:1] in (b"{", b"["):
                body = first + resp.read(65536)
                self.http.reset()
                raise classify_http_error(_json_status(body), body, context=label)
            result = self._parse(resp, first, on_row)
            self._check_complete(resp, label)
            self._finish(resp)
            return result
        except RecordNotFoundError:
            if offset > 0:
                return PageResult(0, None, None, None, not_found=True)
            raise
        except NETWORK_ERRORS as exc:
            self.http.reset()
            raise TransientError(
                f"{label}: connection lost while reading " f"({type(exc).__name__})"
            ) from None
        except Exception:
            # Typed API errors, a bad CSV header or a local write error: the
            # rest of the body is unread, so the connection cannot be reused.
            self.http.reset()
            raise

    def _check_complete(self, resp: Any, label: str) -> None:
        """Refuse a page whose body was cut off.

        http.client does not raise when a body with a Content-Length ends
        early, or when a body without one is closed mid-line: the reads just
        come back short. A cut row would become a wrong list entry (roblox.com
        from roblox.com.bn), so the page is downloaded again instead. The
        WhoisFreaks API sends chunked pages, where a cut raises on its own;
        this guards against proxies that change the framing.
        """
        remaining = getattr(resp, "length", None)
        if isinstance(remaining, int) and remaining > 0:
            raise TransientError(
                f"{label}: the page ended {remaining} bytes early; downloading it again"
            )
        if remaining is None and not getattr(resp, "chunked", False) and not self._line_done:
            raise TransientError(
                f"{label}: the page ended in the middle of a line; downloading it again"
            )

    def _finish(self, resp: Any) -> None:
        """Close the fully read response so the connection can be reused.

        Python 3.10 (the one inside Wazuh 4.x) does not mark a response with
        a Content-Length as closed when the last byte was read with
        readline(); the next request on the connection then fails with
        ResponseNotReady. read() at the end closes it on every version.
        """
        if resp.read(1):
            # More data after what the parser took: never reuse this stream.
            self.http.reset()
            return
        resp.close()
        if resp.will_close:
            self.http.reset()

    def _parse(self, resp, first: bytes, on_row: Callable[[Row], None]) -> PageResult:
        self._line_done = True  # an empty body has no cut line
        if not first:
            if self.csv:
                # Past the end a CSV feed still sends its header line.
                raise TransientError(f"{self.spec.name}: empty response where CSV was expected")
            # Empty body: plain NRD list past the end.
            return PageResult(0, None, None, None)
        key = self.spec.domain_column()
        rows = 0
        first_value = last_value = None
        # Whether the last line read ended with a newline (see _check_complete).
        self._line_done = first.endswith(b"\n")
        if self.csv:
            header = next(csv.reader([first.decode("utf-8", "replace")]), [])
            header = [h.strip() for h in header]
            if key not in header:
                raise ResponseFormatError(
                    f"{self.spec.name}: first line is not the expected CSV header "
                    f"(no {key!r} column)"
                )
            text = io.TextIOWrapper(resp, encoding="utf-8", errors="replace", newline="")

            def lines():
                for line in text:
                    self._line_done = line.endswith(("\n", "\r"))
                    yield line

            try:
                for record in csv.reader(lines()):
                    if not record or not any(field.strip() for field in record):
                        continue
                    if record == header:
                        continue
                    row = dict(zip(header, record, strict=False))
                    if len(record) > len(header):
                        row["_extra"] = ",".join(record[len(header) :])
                    on_row(row)
                    rows += 1
                    value = row.get(key, "")
                    if first_value is None:
                        first_value = value
                    last_value = value
            finally:
                text.detach()
            return PageResult(rows, header, first_value, last_value)
        line = first
        while line:
            if len(line) >= MAX_PLAIN_LINE and not line.endswith(b"\n"):
                raise ResponseFormatError(
                    f"{self.spec.name}: a line longer than {MAX_PLAIN_LINE} bytes; "
                    "the response is not a domain list"
                )
            value = line.decode("utf-8", "replace").strip()
            if value:
                on_row({key: value})
                rows += 1
                if first_value is None:
                    first_value = value
                last_value = value
            self._line_done = line.endswith(b"\n")
            line = resp.readline(MAX_PLAIN_LINE)
        return PageResult(rows, None, first_value, last_value)


def _json_status(body: bytes) -> int:
    """HTTP status to use for a JSON error that arrived with HTTP 200."""
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return 400
    status = data.get("status") if isinstance(data, dict) else None
    if isinstance(status, int) and not isinstance(status, bool) and status >= 400:
        return status
    message = (
        str(data.get("message") or data.get("error") or "").lower()
        if isinstance(data, dict)
        else ""
    )
    if "upgrade" in message or "plan" in message:
        return 413
    if "apikey" in message or "api key" in message:
        return 400
    if "record not found" in message:
        return 401
    return 400
