# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Wazuh integration: look up the source address of an alert in the whatoblock IP Intelligence API.

integratord runs it as: custom-whatoblock <alert file> <api key> <hook url> [debug] [<options file>]
<timeout> <retries>. The result goes back to analysisd as a new event,
{"integration": "whatoblock", "whatoblock": {...}}, and whatoblock_rules.xml turns it into an alert.
A failed lookup is sent as lookup "failed" without a verdict, so an outage never makes an address
look clean.

integratord runs one integration at a time and waits for it, so every alert behind a slow lookup
waits too. A run takes DEADLINE_SECONDS at most, waits and retries included, and after a failure
that the next alerts would meet as well the API is left alone for a while (see PAUSE_SECONDS).
"""

import contextlib
import ipaddress
import json
import os
import signal
import sqlite3
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from socket import AF_UNIX, SOCK_DGRAM, socket

import requests
import urllib3

VERSION = "1.1.2"
WAZUH_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f"{WAZUH_PATH}/logs/integrations.log"
SOCKET_ADDR = f"{WAZUH_PATH}/queue/sockets/queue"
# Integrations run as the wazuh user, which can write to tmp/ but not to var/.
CACHE_FILE = f"{WAZUH_PATH}/tmp/whatoblock-cache.db"

API_URL = "https://api.whatoblock.com"
FIELDS = ["data.srcip"]
CACHE_SECONDS = 3600
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
# A lookup, its retry and any wait for Retry-After end within this time.
DEADLINE_SECONDS = 20
# A Retry-After longer than this is not waited for: the alert is sent as not checked.
MAX_RETRY_AFTER = 3
# After these failures, alerts are sent as not checked without calling the API for this long, or
# for the Retry-After of the answer when it is longer (quota_exhausted: until the reset).
PAUSE_SECONDS = {
    "unauthorized": 60,
    "forbidden": 60,
    "quota_exhausted": 300,
    "rate_limited": 10,
    "unavailable": 30,
    "timeout": 30,
    "connection_failed": 30,
    "bad_response": 30,
}
MAX_PAUSE_SECONDS = 86400
# An answer longer than this is refused as bad_response.
MAX_ANSWER_BYTES = 1048576
# The longest address the API takes.
MAX_ADDRESS_LENGTH = 45

# Globally routable as the API judges it, so an address the API would answer not_globally_routable
# never leaves the network: the IANA special purpose blocks that are not globally reachable,
# multicast, and for IPv6 everything outside global unicast 2000::/3 but the NAT64 prefix
# 64:ff9b::/96. The most specific block holding an address decides, so the globally reachable
# entries inside a larger block stay routable.
SPECIAL_BLOCKS = [
    ("0.0.0.0/8", False),  # this network
    ("10.0.0.0/8", False),  # private use
    ("100.64.0.0/10", False),  # shared address space
    ("127.0.0.0/8", False),  # loopback
    ("169.254.0.0/16", False),  # link local
    ("172.16.0.0/12", False),  # private use
    ("192.0.0.0/24", False),  # IETF protocol assignments
    ("192.0.0.9/32", True),  # port control protocol anycast
    ("192.0.0.10/32", True),  # TURN anycast
    ("192.0.2.0/24", False),  # documentation
    ("192.168.0.0/16", False),  # private use
    ("198.18.0.0/15", False),  # benchmarking
    ("198.51.100.0/24", False),  # documentation
    ("203.0.113.0/24", False),  # documentation
    ("224.0.0.0/4", False),  # multicast
    ("240.0.0.0/4", False),  # reserved
    ("255.255.255.255/32", False),  # limited broadcast
    ("::/0", False),  # outside global unicast, such as loopback, unique local and link local
    ("64:ff9b::/96", True),  # NAT64, looked up as the IPv4 address it carries
    ("2000::/3", True),  # global unicast
    ("2001::/23", False),  # IETF protocol assignments
    ("2001::/32", True),  # Teredo, looked up as the IPv4 address it carries
    ("2001:1::1/128", True),  # port control protocol anycast
    ("2001:1::2/128", True),  # TURN anycast
    ("2001:1::3/128", True),  # DNS SD service registration protocol anycast
    ("2001:2::/48", False),  # benchmarking
    ("2001:3::/32", True),  # AMT
    ("2001:4:112::/48", True),  # AS112
    ("2001:10::/28", False),  # deprecated ORCHID
    ("2001:20::/28", True),  # ORCHIDv2
    ("2001:30::/28", True),  # drone remote ID
    ("2001:db8::/32", False),  # documentation
    ("3fff::/20", False),  # documentation
]
SPECIAL_BLOCKS = sorted(
    ((ipaddress.ip_network(block), routable) for block, routable in SPECIAL_BLOCKS),
    key=lambda rule: -rule[0].prefixlen,
)
NAT64 = ipaddress.ip_network("64:ff9b::/96")

ALERT_INDEX = 1
APIKEY_INDEX = 2
HOOK_URL_INDEX = 3
TIMEOUT_INDEX = 6

debug_enabled = False


class DeadlinePassed(BaseException):
    """The run reached DEADLINE_SECONDS while it waited for the API."""


class LookupFailed(Exception):
    def __init__(self, code, retry_after=None, status=None):
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after
        self.status = status


class Cache:
    """Answers kept for an hour, so a burst of alerts from one address costs one lookup."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS answers (key TEXT PRIMARY KEY, expires REAL, result TEXT)"
        )

    def get(self, key, now):
        row = self.db.execute(
            "SELECT result FROM answers WHERE key = ? AND expires > ?", (key, now)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key, result, expires):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO answers VALUES (?, ?, ?)",
                (key, expires, json.dumps(result)),
            )


def main(args):
    global debug_enabled
    if len(args) < 4:
        log(f"# Error: wrong arguments, {len(args) - 1} given")
        sys.exit(2)
    debug_enabled = len(args) > 4 and args[4] == "debug"
    options = read_options(args)
    timeout = int(args[TIMEOUT_INDEX]) if len(args) > TIMEOUT_INDEX else 10

    with open(args[ALERT_INDEX]) as f:
        try:
            alert = json.load(f)
        except (ValueError, RecursionError):
            log("# Error: the alert file is not JSON that can be read")
            return
    try:
        cache = Cache(CACHE_FILE)
    except sqlite3.Error as e:
        log(f"# Error: cache unavailable, looking up without it: {e}")
        cache = None

    try:
        api_key = read_api_key(args[APIKEY_INDEX])
    except OSError as e:
        # Sent as not checked, so a key file the wazuh user cannot read shows up as alerts.
        log(f"# Error: cannot read the API key: {e}")
        api_key = None
    event = enrich(
        alert,
        api_key=api_key,
        url=(args[HOOK_URL_INDEX] or API_URL).rstrip("/"),
        fields=options.get("fields") or FIELDS,
        timeout=timeout,
        cache=cache,
    )
    if event:
        send_event(event, alert.get("agent"))


def read_options(args):
    for arg in args[4:]:
        if arg.endswith("options"):
            with open(arg) as f:
                return json.load(f)
    return {}


def read_api_key(value):
    # <api_key>file:/var/ossec/etc/whatoblock.key</api_key> keeps the key out of ossec.conf and
    # out of the process list, where integratord puts the api_key value.
    if value.startswith("file:"):
        with open(value[5:]) as f:
            return f.read().strip()
    return value


def enrich(alert, api_key, url, fields, timeout, cache, now=None):
    """The event to send back for this alert, or None when there is nothing to look up."""
    now = now or time.time()
    if (alert.get("data") or {}).get("integration") == "whatoblock":
        return None
    found = find_address(alert, fields)
    if not found:
        debug("# No address in the alert")
        return None
    value, field = found
    address = address_to_ask(value)
    if address is None:
        debug(f"# {value} is not a public address")
        return None

    result = check(address, api_key, url, timeout, cache, now)
    if result["lookup"] == "ok":
        valid_until = result["valid_until"]
        result["expired"] = bool(valid_until) and parse_time(valid_until) <= now
    rule = alert.get("rule") or {}
    result["source"] = {
        "alert_id": alert.get("id"),
        "rule": rule.get("id"),
        "description": rule.get("description"),
        "field": field,
    }
    return {"integration": "whatoblock", "whatoblock": result}


def address_to_ask(value):
    """The address to look up for `value`, or None when it is not looked up.

    As the API reads it: ::ffff:192.0.2.1, as dual stack services log it, is 192.0.2.1, and a NAT64,
    6to4 or Teredo address is the IPv4 address it carries. An address with a zone (fe80::1%eth0) is
    refused, as the API refuses it. Addresses that are not globally routable are not looked up.
    """
    if not isinstance(value, str) or "%" in value or len(value) > MAX_ADDRESS_LENGTH:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version == 6:
        ip = ip.ipv4_mapped or embedded_ipv4(ip) or ip
    return str(ip) if is_public(ip) else None


def embedded_ipv4(ip):
    """The IPv4 address inside a NAT64 (64:ff9b::/96), 6to4 (2002::/16) or Teredo (2001::/32)
    address, or None."""
    if ip in NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour:
        return ip.sixtofour
    return ip.teredo[1] if ip.teredo else None


def is_public(ip):
    """Whether the API looks up `ip`: the most specific special block holding it decides. An
    IPv4 address in none of them is routable (every IPv6 address is in ::/0)."""
    for network, routable in SPECIAL_BLOCKS:
        if ip in network:
            return routable
    return True


def find_address(alert, fields):
    for field in fields:
        value = alert
        for part in field.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str):
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            return value, field
    return None


def check(address, api_key, url, timeout, cache, now):
    if cache:
        hit = cache.get(address, now)
        if hit is not None:
            return dict(hit, cached=True)
        # A failure every alert would meet, such as used up lookups or a wrong key: say so
        # without asking the API again for every alert. "quota_exhausted" is the key of 1.0.0.
        pause = cache.get("pause", now) or cache.get("quota_exhausted", now)
        if pause is not None:
            debug(f"# Not looking up {address}: paused after {pause.get('error')}")
            error = pause.get("error", "quota_exhausted")
            return {"lookup": "failed", "ip": address, "error": error}
    if not api_key:
        return {"lookup": "failed", "ip": address, "error": "no_api_key"}
    if not allowed_url(url):
        log(f"# Error: not looking up {address}: the API address must start with https://")
        return {"lookup": "failed", "ip": address, "error": "insecure_url"}
    try:
        answer = lookup(address, api_key, url, timeout, time.monotonic() + DEADLINE_SECONDS)
    except LookupFailed as e:
        log(f"# Error: lookup of {address} failed: {e.code}")
        failed = {"lookup": "failed", "ip": address, "error": e.code}
        if cache:
            pause = pause_seconds(e)
            if pause:
                cache.put("pause", {"error": e.code}, now + pause)
            if e.code == "bad_response" and e.status == 200:
                # Counted, but not usable: not asked for again for an hour.
                cache.put(address, failed, now + CACHE_SECONDS)
        return failed
    result = summarise(answer)
    if cache:
        expires = now + CACHE_SECONDS
        if result["valid_until"] and parse_time(result["valid_until"]) > now:
            expires = min(expires, parse_time(result["valid_until"]))
        cache.put(address, result, expires)
    return dict(result, cached=False)


def allowed_url(url):
    """https only, so the key never crosses the network in clear text. Plain http is accepted for a
    stand in on this host only."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")


def pause_seconds(failure):
    status = failure.status or 0
    if failure.code in PAUSE_SECONDS:
        pause = PAUSE_SECONDS[failure.code]
    elif status >= 500 or 300 <= status < 400 or failure.code.startswith(("http_5", "http_3")):
        # Any server error, whatever its body: nginx and the CDN answer with their own codes.
        pause = PAUSE_SECONDS["unavailable"]
    elif status == 403:
        pause = PAUSE_SECONDS["forbidden"]
    else:
        return 0  # a refusal of this address only, such as invalid_ip
    return min(max(pause, failure.retry_after or 0), MAX_PAUSE_SECONDS)


def lookup(address, api_key, url, timeout, deadline):
    """The answer for one address, one retry at most, all of it before `deadline` (monotonic)."""
    headers = {
        "X-API-Key": api_key,
        "User-Agent": f"whatoblock-wazuh/{VERSION}",
        "Accept": "application/json",
    }
    failure = LookupFailed("timeout")
    for attempt in range(2):
        left = deadline - time.monotonic()
        if left < 1:
            break
        response = None
        try:
            # The deadline holds for the whole request, the answer read included: the timeout
            # alone bounds each read of the socket, not an answer that trickles in.
            with time_limit(left):
                # Redirects are not followed: the key header would go to the host redirected to.
                response = requests.get(
                    f"{url}/v1/ip/{address}",
                    headers=headers,
                    timeout=min(timeout, left),
                    allow_redirects=False,
                    stream=True,
                )
                body = read_json(response)
        except DeadlinePassed:
            failure = LookupFailed("timeout")
            break
        except requests.RequestException as e:
            failure = LookupFailed("timeout" if timed_out(e) else "connection_failed")
            if response is None and not_sent(e):
                continue
            # The request may have reached the API, which counts a lookup even when its answer
            # never arrives or breaks off while it is read: asking again could count it twice.
            break
        if 300 <= response.status_code < 400:
            failure = LookupFailed(f"http_{response.status_code}", status=response.status_code)
            break
        if response.status_code == 200:
            return valid_answer(body)
        code = error_code(response, body)
        wait = retry_after(response)
        failure = LookupFailed(code, wait, response.status_code)
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code == 503
        )
        if attempt or not retryable or wait is None or wait > MAX_RETRY_AFTER:
            break
        if wait >= deadline - time.monotonic() - 1:
            break
        time.sleep(wait)
    raise failure


@contextlib.contextmanager
def time_limit(seconds):
    """Raise DeadlinePassed when the block runs longer than `seconds`, also in the middle of a
    read. integratord runs the integration as its own process, so SIGALRM is free to use."""
    try:
        previous = signal.signal(signal.SIGALRM, deadline_passed)
    except ValueError:
        # Not the main thread of the process: only the request timeout applies.
        yield
        return
    signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.001))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL if previous is None else previous)


def deadline_passed(signum, frame):
    raise DeadlinePassed


def not_sent(error):
    """Whether a failed request never reached the API (no connection made), so asking again
    cannot count the address twice."""
    if isinstance(error, requests.ConnectTimeout):
        return True
    reason = getattr(error.args[0], "reason", None) if error.args else None
    return isinstance(reason, urllib3.exceptions.NewConnectionError)


def timed_out(error):
    if isinstance(error, requests.Timeout):
        return True
    cause = error.args[0] if error.args else None
    cause = getattr(cause, "reason", cause)
    return isinstance(cause, urllib3.exceptions.ReadTimeoutError)


def read_json(response):
    """The JSON body, or None when it is not JSON or longer than MAX_ANSWER_BYTES."""
    chunks, size = [], 0
    for chunk in response.iter_content(65536):
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            response.close()
            return None
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks))
    except (ValueError, RecursionError):
        # RecursionError: nested deeper than Python parses.
        return None


def valid_answer(answer):
    if not isinstance(answer, dict) or not valid_entry(answer):
        # The API answered and counted the lookup: the address is held for an hour.
        raise LookupFailed("bad_response", status=200)
    return answer


def valid_entry(entry):
    """Whether an answer holds every field the integration reads, in the types the API sends."""

    def text(value):
        return value is None or isinstance(value, str)

    def number(value):
        return value is None or (isinstance(value, int) and not isinstance(value, bool))

    def text_list(value):
        return isinstance(value, list) and all(isinstance(item, str) for item in value)

    if not isinstance(entry.get("ip"), str) or entry.get("verdict") not in VERDICTS:
        return False
    if not text_list(entry.get("reasons")) or not text_list(entry.get("earlier_reasons", [])):
        return False
    if not number(entry.get("score")):
        return False
    if not all(
        text(entry.get(key)) for key in ("first_seen", "last_seen", "country", "evidence_url")
    ):
        return False
    if entry.get("shared_exit") is not None and not isinstance(entry["shared_exit"], bool):
        return False
    asn = entry.get("asn")
    if asn is not None and not (
        isinstance(asn, dict) and number(asn.get("number")) and text(asn.get("name"))
    ):
        return False
    usage = entry.get("usage")
    if usage is not None and not (isinstance(usage, dict) and text(usage.get("type"))):
        return False
    tags = entry.get("tags", [])
    if not isinstance(tags, list) or not all(
        isinstance(tag, dict) and isinstance(tag.get("name"), str) for tag in tags
    ):
        return False
    valid_until = entry.get("valid_until")
    if valid_until is None:
        # A malicious or suspicious answer always says until when it holds.
        return entry["verdict"] not in ("malicious", "suspicious")
    if not isinstance(valid_until, str):
        return False
    try:
        parse_time(valid_until)
    except (TypeError, ValueError):
        return False
    return True


def error_code(response, body):
    """The error code of the answer, a string, or http_<status> when it names none."""
    if isinstance(body, dict):
        for key in ("code", "error"):
            if isinstance(body.get(key), str) and body[key]:
                return body[key]
    return f"http_{response.status_code}"


def retry_after(response):
    """The Retry-After of the answer in seconds, or None when it has none that can be used."""
    try:
        wait = int(response.headers["Retry-After"])
    except (KeyError, ValueError):
        return None
    return wait if wait >= 0 else None


def summarise(answer):
    asn = answer.get("asn") or {}
    usage = answer.get("usage") or {}
    return {
        "lookup": "ok",
        "ip": answer["ip"],
        "verdict": answer["verdict"],
        "score": answer.get("score"),
        "reasons": answer.get("reasons") or [],
        "earlier_reasons": answer.get("earlier_reasons") or [],
        "valid_until": answer.get("valid_until"),
        "first_seen": answer.get("first_seen"),
        "last_seen": answer.get("last_seen"),
        "shared_exit": answer.get("shared_exit"),
        "country": answer.get("country"),
        "asn": asn.get("number"),
        "as_name": asn.get("name"),
        "usage": usage.get("type"),
        "tags": [tag["name"] for tag in answer.get("tags") or []][:10],
        "evidence_url": answer.get("evidence_url"),
    }


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def send_event(event, agent):
    if not agent or agent.get("id") == "000":
        message = f"1:whatoblock:{json.dumps(event)}"
    else:
        location = f"[{agent['id']}] ({agent['name']}) {agent.get('ip', 'any')}"
        location = location.replace("|", "||").replace(":", "|:")
        message = f"1:{location}->whatoblock:{json.dumps(event)}"
    debug(f"# Sending {message}")
    sock = socket(AF_UNIX, SOCK_DGRAM)
    try:
        sock.connect(SOCKET_ADDR)
        sock.send(message.encode())
    finally:
        sock.close()


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now(timezone.utc).isoformat()} custom-whatoblock: {message}\n")


def debug(message):
    if debug_enabled:
        log(message)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as e:
        log(f"# Error: {type(e).__name__}: {e}")
        raise
