"""Alert enrichment: the logic behind the custom-whoisfreaks integration.

For every alert integratord hands over:

1. Skip alerts this connector produced itself (no enrichment loops).
2. Pull domains, URLs and IPs out of the configured alert fields, normalize
   them, drop private IPs, internal names and allowlisted domains, and keep
   at most max_indicators_per_alert of them.
3. For domains, check the local WhoisFreaks feed lists first (free, on disk,
   including parent domains such as evil.com for login.evil.com).
4. Run the configured lookups through the cache and the per-minute credit
   budget, within a total time budget. integratord runs one script at a
   time, so a slow alert would hold up every alert behind it.
5. Send one event per indicator back to analysisd. The rules in
   whoisfreaks_rules.xml raise alerts from these events.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import date
from typing import Any, Dict, Iterable, List, Optional, Union
from urllib.parse import urlsplit

from .cache import LookupCache
from .config import Config
from .constants import FEED_ORDER, FEEDS, INTEGRATION_TAG, KIND_THREAT
from .errors import (
    AccessDeniedError,
    AuthError,
    NotFoundError,
    PlanError,
    RequestError,
    ResponseFormatError,
    TransientError,
    WhoisFreaksError,
)
from .exclude import SHARED_PLATFORM_DOMAINS
from .lookups import LookupClient, get_operation, target_params
from .storage import candidate_names, normalize_domain, registrable_domain, search_list
from .summaries import Thresholds, refresh, summarize
from .wazuh import EventSender

LOG = logging.getLogger("whoisfreaks.integration")

PLAN_ERROR_TTL = 3600.0
# An answer the connector could not read: the credit is spent, so the error
# is cached, but only for an hour so a fixed connector reads it again soon.
SUMMARY_ERROR_TTL = 3600.0
# Answers that come back the same for the same input (400, 403, 423, an
# answer that is not JSON): asked again after an hour, not on every alert.
REPEATABLE_ERROR_TTL = 3600.0
# After the key is rejected or the credits run out, no process sends a
# lookup for this long; the reason shows in every skipped result.
PAUSE_SECONDS = 600.0
PAUSE_CODES = ("credits_exhausted", "plan_limit")
# When the API cannot be reached (network errors, timeouts, 5xx after the
# retries) OUTAGE_FAILURES times within OUTAGE_WINDOW seconds, lookups stop
# for OUTAGE_PAUSE_SECONDS in every process. integratord runs one alert at a
# time, so without this an outage makes every alert wait its whole time
# budget and holds up every other integration on the manager.
OUTAGE_FAILURES = 3
OUTAGE_WINDOW = 300.0
OUTAGE_PAUSE_SECONDS = 90.0

# Lookups about the registered domain, not the host name: whois for
# login.example.co.uk is a whois for example.co.uk. Reputation is not one of
# them: it rates the exact host, and evil.vercel.app is not vercel.app.
REGISTRABLE_OPS = frozenset(("whois", "whois_history", "domain_availability", "subdomains"))
# Statuses that are a result, not a failure.
DONE_STATUSES = ("ok", "partial", "not_found", "not_applicable")

# 64:ff9b::/96 and 64:ff9b:1::/48 carry IPv4 addresses for NAT64 gateways.
NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
HOST_PORT_RE = re.compile(r"^([^:\[\]]+):(\d{1,5})$")
BRACKET_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:.%a-zA-Z]+)\](?::\d{1,5})?$")
# Fields of a status-false answer that still say nothing about the target.
EMPTY_ANSWER_KEYS = frozenset(("status", "message", "error", "timestamp", "query_time"))


def public_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """True for an address worth a lookup: global unicast, not NAT64."""
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    return not (ip.version == 6 and any(ip in net for net in NAT64_NETS))


def strip_port(text: str) -> str:
    """host:port and [v6]:port without the port; anything else unchanged."""
    match = BRACKET_PORT_RE.match(text)
    if match:
        return match.group(1)
    match = HOST_PORT_RE.match(text)
    return match.group(1) if match else text


def empty_answer(data: Any) -> Optional[str]:
    """Why an HTTP 200 answer holds no result, or None when it has one."""
    if data is None or data == {} or data == [] or data == "":
        return "empty answer"
    if not isinstance(data, (dict, list)):
        return "answer is not a JSON object"
    if isinstance(data, dict) and data.get("status") is False and not set(data) - EMPTY_ANSWER_KEYS:
        message = data.get("message") or data.get("error") or "no data"
        return f"status false ({str(message)[:200]})"
    return None


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    field: str


def values_at(obj: Any, path: str) -> List[Any]:
    """All values at a dotted path; lists along the way are expanded."""
    nodes = [obj]
    for key in path.split("."):
        nxt: List[Any] = []
        for node in nodes:
            if isinstance(node, dict) and key in node:
                value = node[key]
                nxt.extend(value if isinstance(value, list) else [value])
        nodes = nxt
        if not nodes:
            return []
    return [n for n in nodes if isinstance(n, (str, int, float)) and str(n).strip()]


def _url_host(url: str) -> Optional[str]:
    """Host part of a URL, or None when the URL cannot be parsed.

    Alert fields come from monitored traffic, so a crafted value such as
    "http://[x/" must not stop the enrichment of the whole alert.
    """
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _suffix_match(name: str, suffixes: Iterable[str]) -> bool:
    return any(name == s or name.endswith("." + s) for s in suffixes if s)


# Required parameters that enrichment fills in when [lookup.<op>] does not.
ENRICH_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "dns": {"type": "all"},
    "dns_history": {"type": "all"},
}


class Enricher:
    def __init__(
        self,
        cfg: Config,
        client: Optional[LookupClient],
        cache: Optional[LookupCache],
        sender: EventSender,
        *,
        today: Optional[date] = None,
        monotonic=time.monotonic,
        key_error: str = "",
    ) -> None:
        self.cfg = cfg
        self.s = cfg.integration
        self.client = client
        self.cache = cache
        self.sender = sender
        self.monotonic = monotonic
        self.key_error = key_error
        self.thresholds = Thresholds(
            self.s.newly_registered_days,
            self.s.ip_high_risk_score,
            self.s.ip_medium_risk_score,
            today,
        )
        self.auth_failed = False

    # indicators ------------------------------------------------------------

    def _domain(self, raw: Any) -> Optional[str]:
        text = str(raw).strip()
        if "://" in text:
            text = _url_host(text) or ""
        name = normalize_domain(strip_port(text))
        if not name or "." not in name:
            return None
        try:
            ipaddress.ip_address(name)
            return None
        except ValueError:
            pass
        if _suffix_match(name, self.s.ignore_suffixes) or _suffix_match(name, self.s.allowlist):
            return None
        return name

    def _ip(self, raw: Any) -> Optional[str]:
        text = strip_port(str(raw).strip()).strip("[]")
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return None
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped  # ::ffff:203.0.113.5 is 203.0.113.5
        if self.s.skip_private_ips and not public_ip(ip):
            return None
        return str(ip)

    def extract(self, alert: Dict[str, Any]) -> List[Indicator]:
        found: List[Indicator] = []
        seen = set()

        def add(kind: str, value: Optional[str], field: str) -> None:
            if value and (kind, value) not in seen:
                seen.add((kind, value))
                found.append(Indicator(kind, value, field))

        for f in self.s.domain_fields:
            for v in values_at(alert, f):
                ip = self._ip(v)
                add("ip", ip, f) if ip else add("domain", self._domain(v), f)
        for f in self.s.url_fields:
            for v in values_at(alert, f):
                host = _url_host(str(v)) if "://" in str(v) else None
                if not host:
                    continue
                ip = self._ip(host)
                add("ip", ip, f) if ip else add("domain", self._domain(host), f)
        for f in self.s.ip_fields:
            for v in values_at(alert, f):
                add("ip", self._ip(v), f)
        if len(found) > self.s.max_indicators_per_alert:
            LOG.info(
                "alert has %d indicators; enriching the first %d",
                len(found),
                self.s.max_indicators_per_alert,
            )
        return found[: self.s.max_indicators_per_alert]

    # local feeds -------------------------------------------------------------

    def feed_matches(self, domain: str) -> Dict[str, Dict[str, str]]:
        matches: Dict[str, Dict[str, str]] = {}
        names = candidate_names(domain, self.s.parent_domain_match)
        for feed in FEED_ORDER:
            path = os.path.join(self.cfg.wazuh.lists_dir, feed)
            for name, how in names:
                value = search_list(path, name)
                if value is None:
                    continue
                info = {"match": how, "matched_name": name}
                if FEEDS[feed].kind == KIND_THREAT:
                    if value:
                        info["confidence"] = value
                elif value:
                    info["listed_on"] = value
                matches[feed] = info
                break
        return matches

    # lookups -----------------------------------------------------------------

    def _lookup(self, op_name: str, ind: Indicator, deadline: float) -> Dict[str, Any]:
        op = get_operation(op_name)
        params: Dict[str, Any] = dict(ENRICH_DEFAULTS.get(op_name, {}))
        params.update(self.cfg.params_for(op_name))
        target = ind.value
        if ind.type == "domain" and op_name in REGISTRABLE_OPS:
            target = registrable_domain(ind.value)
            if target != ind.value and target in SHARED_PLATFORM_DOMAINS:
                return {
                    "status": "not_applicable",
                    "reason": f"a site hosted on {target}; its {op_name} would describe "
                    "the hosting provider, not this site",
                }
        params.update(target_params(op, ind.type, target))
        payload = self._lookup_params(op_name, op.cost_for(params), params, deadline)
        if target != ind.value:
            payload["queried"] = target
        return payload

    def _lookup_params(
        self, op_name: str, cost: int, params: Dict[str, Any], deadline: float
    ) -> Dict[str, Any]:
        op = get_operation(op_name)
        if "format" in params or any(p.name == "format" for p in op.params):
            params["format"] = "json"
        if self.cache is not None:
            try:
                hit = self.cache.get(op_name, params)
            except sqlite3.Error as exc:
                LOG.warning("lookup cache unavailable, treated as a miss: %s", exc)
                hit = None
            if hit is not None:
                hit = refresh(op_name, hit, self.thresholds)
                hit["cache"] = "hit"
                return hit
        if self.client is None:
            return {"status": "skipped", "reason": self.key_error or "no API key"}
        if self.auth_failed:
            return {"status": "skipped", "reason": "API key rejected earlier in this run"}
        if self.monotonic() >= deadline:
            return {"status": "skipped", "reason": "time budget for this alert used up"}
        budget = self.s.max_credits_per_minute
        if self.cache is None:
            if budget > 0:
                # Without the shared counter the budget cannot be enforced,
                # so no credits are spent.
                return {
                    "status": "skipped",
                    "reason": "lookup cache unavailable, so the credit budget cannot be "
                    "enforced",
                }
        else:
            try:
                paused = self.cache.pause()
                if paused:
                    until = time.strftime("%H:%M:%S", time.gmtime(paused[0]))
                    return {
                        "status": "skipped",
                        "reason": f"lookups paused until {until} UTC: {paused[1]}",
                    }
                allowed = self.cache.take_credits(cost, budget)
            except sqlite3.Error as exc:
                LOG.warning("lookup budget unavailable: %s", exc)
                return {"status": "skipped", "reason": "lookup budget unavailable (cache busy)"}
            if not allowed:
                return {"status": "skipped", "reason": "max_credits_per_minute reached"}
        self.client.http.set_deadline(deadline)
        try:
            result = self.client.call(op_name, params)
        except NotFoundError as exc:
            self._api_answered()
            payload = {"status": "not_found", "http_status": exc.http_status}
            self._store(op_name, params, payload)
            return payload
        except PlanError as exc:
            self._api_answered()
            if exc.code in PAUSE_CODES:
                self._pause(f"{exc.code}: {exc.api_message or exc}")
                return {
                    "status": exc.code,
                    "http_status": exc.http_status,
                    "reason": exc.api_message or str(exc),
                }
            payload = {
                "status": "plan_not_covered",
                "http_status": exc.http_status,
                "reason": exc.api_message or str(exc),
            }
            self._store(op_name, params, payload, PLAN_ERROR_TTL)
            return payload
        except AuthError as exc:
            self.auth_failed = True
            self._pause("WhoisFreaks rejected the API key")
            return {
                "status": "invalid_api_key",
                "http_status": exc.http_status,
                "reason": "WhoisFreaks rejected the API key",
            }
        except (RequestError, AccessDeniedError, ResponseFormatError) as exc:
            self._api_answered()
            payload = {
                "status": exc.code,
                "http_status": exc.http_status,
                "reason": exc.api_message or str(exc)[:300],
            }
            self._store(op_name, params, payload, REPEATABLE_ERROR_TTL)
            return payload
        except WhoisFreaksError as exc:
            if isinstance(exc, TransientError):
                self._count_outage(exc)
            return {
                "status": "error",
                "error_code": exc.code,
                "http_status": exc.http_status,
                "reason": str(exc)[:300],
            }
        finally:
            self.client.http.set_deadline(None)
        self._api_answered()
        why_empty = empty_answer(result.data)
        if why_empty:
            payload = {"status": "error", "error_code": "empty_answer", "reason": why_empty}
            self._store(op_name, params, payload, REPEATABLE_ERROR_TTL)
            payload["cache"] = "miss"
            return payload
        try:
            payload = summarize(op_name, result.data, self.thresholds)
        except Exception as exc:  # noqa: BLE001 - one odd answer must not stop the alert
            LOG.warning("cannot summarize the %s answer: %s", op_name, exc)
            payload = {
                "status": "error",
                "error_code": "summary_error",
                "reason": f"cannot read the answer ({type(exc).__name__}); see integration.log",
            }
            self._store(op_name, params, payload, SUMMARY_ERROR_TTL)
            payload["cache"] = "miss"
            return payload
        payload["status"] = "partial" if result.partial else "ok"
        if result.status == 210:
            # WhoisFreaks answered from its own copy: the live WHOIS server
            # did not reply. Kept for an hour only, then asked again.
            payload["api_cached"] = "true"
            self._store(op_name, params, payload, REPEATABLE_ERROR_TTL)
        else:
            self._store(op_name, params, payload)
        payload["cache"] = "miss"
        return payload

    def _pause(self, reason: str, seconds: float = PAUSE_SECONDS) -> None:
        if self.cache is None:
            return
        try:
            self.cache.set_pause(seconds, reason)
        except sqlite3.Error as exc:
            LOG.warning("cannot pause lookups (%s): %s", reason, exc)
            return
        LOG.error("lookups paused for %d seconds: %s", seconds, reason)

    def _count_outage(self, exc: WhoisFreaksError) -> None:
        if self.cache is None:
            return
        try:
            failures = self.cache.count_failure(OUTAGE_WINDOW)
        except sqlite3.Error as err:
            LOG.warning("cannot count API failures: %s", err)
            return
        if failures >= OUTAGE_FAILURES:
            self._pause(f"the WhoisFreaks API is not answering ({exc})", OUTAGE_PAUSE_SECONDS)
            try:
                self.cache.clear_failures()
            except sqlite3.Error:
                pass

    def _api_answered(self) -> None:
        if self.cache is None:
            return
        try:
            self.cache.clear_failures()
        except sqlite3.Error:
            pass

    def _store(
        self, op: str, params: Dict[str, Any], payload: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        if self.cache is not None:
            try:
                self.cache.put(op, params, payload, ttl)
            except sqlite3.Error as exc:
                LOG.warning("lookup result not cached: %s", exc)

    # events ------------------------------------------------------------------

    @staticmethod
    def source_alert(alert: Dict[str, Any], ind: Indicator) -> Dict[str, Any]:
        rule = alert.get("rule") or {}
        agent = alert.get("agent") or {}
        groups = rule.get("groups") or []
        return {
            k: v
            for k, v in {
                "id": alert.get("id"),
                "timestamp": alert.get("timestamp"),
                "rule_id": str(rule.get("id", "")),
                "rule_level": rule.get("level"),
                "rule_description": rule.get("description"),
                "rule_groups": ", ".join(groups) if isinstance(groups, list) else str(groups),
                "agent_id": agent.get("id"),
                "agent_name": agent.get("name"),
                "field": ind.field,
            }.items()
            if v not in (None, "")
        }

    def enrich(self, alert: Dict[str, Any], ind: Indicator, deadline: float) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "event": "enrichment",
            "indicator": {"type": ind.type, "value": ind.value},
            "source_alert": self.source_alert(alert, ind),
        }
        if ind.type == "domain" and self.s.check_local_feeds:
            matches = self.feed_matches(ind.value)
            if matches:
                body["feed_match"] = ", ".join(matches)
                body["feeds"] = matches
        ops = self.s.domain_lookups if ind.type == "domain" else self.s.ip_lookups
        errors = []
        failed = set()
        for op in ops:
            result = self._lookup(op, ind, deadline)
            body[op] = result
            if result.get("status") not in DONE_STATUSES:
                failed.add(str(result.get("status")))
                errors.append(
                    f"{op}: {result.get('status')}"
                    + (f" ({result['reason']})" if result.get("reason") else "")
                )
        if errors:
            body["lookup_errors"] = "; ".join(errors)[:1000]
            # Rules match this field, never the free text above, which can
            # quote API messages.
            body["lookup_status"] = ",".join(sorted(failed))
        ok = [op for op in ops if body[op].get("status") in DONE_STATUSES]
        body["status"] = "ok" if not errors else ("partial" if ok else "error")
        if not ops:
            body["status"] = "ok"
        return body

    def run(self, alert: Dict[str, Any]) -> List[Dict[str, Any]]:
        data = alert.get("data") or {}
        if isinstance(data, dict) and data.get("integration") == INTEGRATION_TAG:
            LOG.debug("skipping alert %s: produced by this integration", alert.get("id"))
            return []
        indicators = self.extract(alert)
        if not indicators:
            LOG.debug("alert %s: no domain or IP to enrich", alert.get("id"))
            return []
        deadline = self.monotonic() + self.s.max_runtime_seconds
        events = []
        for ind in indicators:
            body = self.enrich(alert, ind, deadline)
            self.sender.send(body, alert.get("agent"))
            events.append(body)
            LOG.info(
                "alert %s rule %s: %s %s -> %s%s",
                alert.get("id"),
                (alert.get("rule") or {}).get("id") or "?",
                ind.type,
                ind.value,
                body["status"],
                f", feeds: {body['feed_match']}" if body.get("feed_match") else "",
            )
        return events
