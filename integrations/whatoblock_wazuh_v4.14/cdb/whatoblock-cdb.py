#!/var/ossec/framework/python/bin/python3
# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
"""Build the Wazuh CDB list etc/lists/whatoblock from whatoblock IP Intelligence verdicts.

Reads the alerts written since the last run, looks up their source addresses in batches and writes
one line per address: address:malicious, address:suspicious or address:known_service. Run it from
cron on the manager, as root, every hour.

Answers are kept in a state file: an address is looked up again only when it shows up in a new
alert more than an hour after its last lookup. Malicious and suspicious lines stay while their
valid_until lies ahead, known_service lines for a day. Addresses the API could not check are tried
again on the next run and keep the line they had.
"""

import argparse
import fcntl
import gzip
import ipaddress
import json
import os
import sys
import time
import urllib.parse
import uuid
from collections import Counter
from datetime import datetime

import requests
import urllib3

VERSION = "1.1.2"
API_URL = "https://api.whatoblock.com"
WAZUH_API_URL = "https://localhost:55000"
# The smallest plan's addresses per request. Larger plans can raise it with --batch-size.
BATCH_SIZE = 50
# An answer longer than this per address asked for is refused as bad_response.
MAX_BYTES_PER_ADDRESS = 262144
# Wait before retrying a 502 or 504, which come without Retry-After.
BACKOFF_SECONDS = 30
VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
CACHE_SECONDS = 3600
KNOWN_SERVICE_SECONDS = 86400
MAX_RETRY_AFTER = 60
# The API takes about one request a second per account: batches are sent no closer than this.
REQUEST_INTERVAL = 1.1
ATTEMPTS = 3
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
# Wazuh names the dated alerts files with English month abbreviations whatever the locale.
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


class ApiError(Exception):
    def __init__(self, code, message="", status=None):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.status = status


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whatoblock-cdb",
        description="Build the Wazuh CDB list of whatoblock verdicts for the source addresses "
        "of recent alerts.",
        epilog="--reload needs WAZUH_API_USER and WAZUH_API_PASSWORD, a Wazuh server API user "
        "allowed manager:restart. WAZUH_API_URL defaults to " + WAZUH_API_URL + ".",
    )
    parser.add_argument("--alerts", default="/var/ossec/logs/alerts/alerts.json")
    parser.add_argument(
        "--field",
        action="append",
        help="address field of the alerts, repeat for more than one (default: data.srcip)",
    )
    parser.add_argument("--file", help="also look up the addresses in this file, one per line")
    parser.add_argument("--list", default="/var/ossec/etc/lists/whatoblock")
    parser.add_argument("--state", default="/var/ossec/var/whatoblock-cdb.json")
    parser.add_argument("--api-key-file", default="/var/ossec/etc/whatoblock.key")
    parser.add_argument("--api-url", default=API_URL, help="default: %(default)s")
    parser.add_argument(
        "--batch-size",
        type=int,
        default=BATCH_SIZE,
        help="addresses per request, up to your plan's limit (default: %(default)s)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="reload the ruleset through the Wazuh server API when the list changed",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    if not allowed_url(getattr(args, "api_url", API_URL)):
        parser.error("--api-url must start with https:// (http only for localhost)")
    if args.reload and not (
        os.environ.get("WAZUH_API_USER") and os.environ.get("WAZUH_API_PASSWORD")
    ):
        parser.error("--reload needs WAZUH_API_USER and WAZUH_API_PASSWORD")

    # Two runs at once would read the same alerts and overwrite each other's state.
    lock = open(f"{args.state}.lock", "a")  # noqa: SIM115 (held until the process ends)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another whatoblock-cdb run is in progress", file=sys.stderr)
        return 3
    now = time.time()
    state = load_state(args.state)
    try:
        with open(args.api_key_file) as f:
            api_key = f.read().strip()
        addresses, state["alerts"] = addresses_from_alerts(
            args.alerts, state["alerts"], args.field or ["data.srcip"]
        )
        if args.file:
            with open(args.file) as f:
                addresses += [
                    line.strip() for line in f if line.strip() and not line.startswith("#")
                ]
    except OSError as e:
        # A missing or unreadable file: nothing is looked up, the list and state stay as they are.
        print(f"cannot read {e.filename}: {e.strerror}", file=sys.stderr)
        return 4
    # Answers and refusals are kept by the address the API answers for, so every spelling of an
    # address shares one lookup an hour.
    known, refused = by_api_form(state)
    # Addresses whose answer was not what the API sends: the lookup was counted, so it is asked
    # for again after an hour, not at every run.
    for address in [a for a, checked in refused.items() if now - checked >= CACHE_SECONDS]:
        del refused[address]
    found = list(dict.fromkeys(state["pending"] + addresses))
    due = [
        address
        for address in found
        if address_to_ask(address)
        and not checked_lately(known.get(address_to_ask(address)), now)
        and address_to_ask(address) not in refused
    ]

    answers, unchecked, malformed = lookup(due, api_key, args.batch_size, args.api_url.rstrip("/"))
    for address in malformed:
        refused[address_to_ask(address)] = now
    remember(known, answers, now)
    add_spellings(known, found)
    state["pending"] = [address for address in unchecked if address not in malformed]
    for address in [a for a, entry in known.items() if keep_until(entry) <= now]:
        del known[address]

    changed = write_list(args.list, render_list(known, now))
    status = 2 if unchecked else 0
    # A list that changed is loaded by the next reload, also when this one fails.
    if args.reload and (changed or state.get("reload_pending")):
        try:
            reload_ruleset(
                os.environ.get("WAZUH_API_URL", WAZUH_API_URL),
                os.environ["WAZUH_API_USER"],
                os.environ["WAZUH_API_PASSWORD"],
            )
            state["reload_pending"] = False
        except (requests.RequestException, RuntimeError) as e:
            print(f"ruleset reload failed: {e}", file=sys.stderr)
            state["reload_pending"] = True
            status = 1
    save_state(args.state, state)

    print(
        json.dumps(
            {
                "looked_up": len(due),
                "verdicts": Counter(answer["verdict"] for answer in answers.values()),
                "not_checked": len(unchecked),
                "errors": sorted(set(unchecked.values())),
                "listed": sum(
                    len(entry.get("spellings") or [key])
                    for key, entry in known.items()
                    if is_listed(entry, now)
                ),
                "list_changed": changed,
            }
        )
    )
    return status


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"alerts": {}, "addresses": {}, "pending": [], "refused": {}}


def by_api_form(state):
    """The answers and refusals of the state by the address the API answers for. 1.1.1 kept them
    by the address as written, so its state files are read the same way."""
    known = {}
    for address, entry in state["addresses"].items():
        key = address_to_ask(address)
        if key is None:
            continue
        spellings = set(entry.get("spellings", [address]))
        if key in known:
            spellings |= set(known[key]["spellings"])
            if known[key]["checked"] > entry["checked"]:
                entry = known[key]
        known[key] = dict(entry, spellings=sorted(spellings))
    refused = {}
    for address, checked in state.get("refused", {}).items():
        key = address_to_ask(address)
        if key is not None:
            refused[key] = max(checked, refused.get(key, checked))
    state["addresses"], state["refused"] = known, refused
    return known, refused


def remember(known, answers, now):
    """Keep the answers by the address the API answered for, with the spellings found."""
    for address, answer in answers.items():
        key = address_to_ask(address)
        spellings = set((known.get(key) or {}).get("spellings", [])) | {address}
        known[key] = {
            "verdict": answer["verdict"],
            "valid_until": answer.get("valid_until"),
            "checked": now,
            "spellings": sorted(spellings),
        }


def add_spellings(known, addresses):
    """A known address found in another spelling gets its answer without a lookup."""
    for address in addresses:
        entry = known.get(address_to_ask(address))
        if entry is not None and address not in entry["spellings"]:
            entry["spellings"] = sorted({*entry["spellings"], address})


def save_state(path, state):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def addresses_from_alerts(path, position, fields):
    """The addresses in `fields` of the alerts written after `position`, and the new position.

    Wazuh keeps alerts.json as a hard link to the file of the day,
    alerts/<year>/<Mon>/ossec-alerts-<day>.json, and starts a new one at midnight, compressing
    the old one to .json.gz. When the file changed since the last run, the rest of the old day is
    read from its dated file, then the new file from the start.
    """
    stat = os.stat(path)
    dated = dated_file(path, stat.st_ino)
    offset = position.get("offset", 0)
    addresses = []
    new_file = position.get("inode") != stat.st_ino or (
        position.get("dated") and dated and position["dated"] != dated
    )
    if new_file or stat.st_size < offset:
        if new_file and position.get("dated"):
            addresses += read_rest_of_day(position["dated"], offset, fields)
        offset = 0
    with open(path, "rb") as f:
        f.seek(offset)
        offset += read_lines(f, fields, addresses)
    return addresses, {"inode": stat.st_ino, "offset": offset, "dated": dated}


def read_lines(f, fields, addresses):
    """Append the addresses of the complete lines of `f` to `addresses`. The bytes read."""
    read = 0
    for line in f:
        if not line.endswith(b"\n"):
            break  # still being written, read it next time
        read += len(line)
        try:
            alert = json.loads(line)
        except (ValueError, RecursionError):
            continue
        for field in fields:
            value = alert
            for part in field.split("."):
                value = value.get(part) if isinstance(value, dict) else None
            if isinstance(value, str):
                addresses.append(value)
    return read


def read_rest_of_day(dated, offset, fields):
    addresses = []
    for name, opener in ((dated, open), (f"{dated}.gz", gzip.open)):
        try:
            with opener(name, "rb") as f:
                f.seek(offset)
                read_lines(f, fields, addresses)
            return addresses
        except FileNotFoundError:
            continue
        except (OSError, EOFError) as e:
            print(f"could not read the rest of {name}: {e}", file=sys.stderr)
            return addresses
    print(
        f"{dated} is gone, alerts written after the last run that day were not read",
        file=sys.stderr,
    )
    return addresses


def dated_file(path, inode):
    """The dated name of the alerts file, found by its inode, or None."""
    base = os.path.dirname(os.path.abspath(path))
    for days_back in (0, 1):
        day = time.localtime(time.time() - days_back * 86400)
        name = os.path.join(
            base,
            str(day.tm_year),
            MONTHS[day.tm_mon - 1],
            f"ossec-alerts-{day.tm_mday:02d}.json",
        )
        try:
            if os.stat(name).st_ino == inode:
                return name
        except OSError:
            continue
    return None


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


def checked_lately(entry, now):
    return entry is not None and now - entry["checked"] < CACHE_SECONDS


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def is_listed(entry, now):
    if entry["verdict"] == "known_service":
        return True
    if entry["verdict"] in ("malicious", "suspicious"):
        return bool(entry["valid_until"]) and parse_time(entry["valid_until"]) > now
    return False


def keep_until(entry):
    if entry["verdict"] == "known_service":
        return entry["checked"] + KNOWN_SERVICE_SECONDS
    until = entry["checked"] + CACHE_SECONDS
    if entry["valid_until"]:
        until = max(until, parse_time(entry["valid_until"]))
    return until


def render_list(known, now):
    """One line for each spelling the alerts wrote, as a list key matches only the same text."""
    lines = {}
    for key, entry in known.items():
        if is_listed(entry, now):
            for address in entry.get("spellings") or [key]:
                key = f'"{address}"' if ":" in address else address  # IPv6 keys must be quoted
                lines[address] = f"{key}:{entry['verdict']}\n"
    return "".join(line for _, line in sorted(lines.items()))


def write_list(path, content):
    """Replace the list when its content changed, keeping its owner and mode. True if it changed."""
    try:
        with open(path) as f:
            if f.read() == content:
                return False
        stat = os.stat(path)
        mode = stat.st_mode & 0o7777
    except FileNotFoundError:
        # A new list gets the owner of etc/lists, wazuh:wazuh, as the lists Wazuh ships.
        stat = os.stat(os.path.dirname(os.path.abspath(path)))
        mode = 0o660
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    if os.geteuid() == 0:
        os.chown(tmp, stat.st_uid, stat.st_gid)
    os.replace(tmp, path)
    return True


def lookup(addresses, api_key, batch_size, url=API_URL):
    """Answers by the address as written in the alerts, the addresses not checked with the reason,
    and the addresses whose entry in an answered batch was missing or not what the API sends.

    A batch refused as too large is split in half, down to single addresses. After any other
    failed request, or when the allowance runs out, the remaining batches are not sent.
    """
    answers, unchecked, malformed = {}, {}, set()
    # The same address can be written more than one way: answer each spelling.
    spellings = {}
    for address in addresses:
        spellings.setdefault(address_to_ask(address), []).append(address)
    addresses = list(spellings)
    session = requests.Session()
    session.headers.update(
        {
            "X-API-Key": api_key,
            "User-Agent": f"whatoblock-wazuh/{VERSION}",
            "Accept": "application/json",
        }
    )

    def mark(batch, reason):
        for address in batch:
            unchecked.update(dict.fromkeys(spellings[address], reason))

    def hold(batch):
        for address in batch:
            malformed.update(spellings[address])

    pacer = Pacer()
    queue = [
        addresses[start : start + batch_size] for start in range(0, len(addresses), batch_size)
    ]
    while queue:
        batch = queue.pop(0)
        try:
            found = entries_by_address(post_batch(session, url, batch, pacer))
        except ApiError as e:
            if e.status == 413 and len(batch) > 1:
                half = len(batch) // 2
                queue[:0] = [batch[:half], batch[half:]]
                continue
            print(f"lookup failed: {e}", file=sys.stderr)
            if e.status == 413:
                mark(batch, "batch_too_large")
                continue
            if e.code == "bad_response" and e.status == 200:
                # Answered and counted, but not usable: held for an hour like a bad entry.
                hold(batch)
            mark(batch + [address for later in queue for address in later], e.code)
            break
        except (KeyError, TypeError, AttributeError):
            print("lookup failed: bad_response: unexpected answer", file=sys.stderr)
            hold(batch)
            mark(batch + [address for later in queue for address in later], "bad_response")
            break
        for address in batch:
            entry = found.get(address)
            if isinstance(entry, dict):
                answers.update(dict.fromkeys(spellings[address], entry))
            elif entry is None or entry == "bad_response":
                mark([address], "bad_response")
                hold([address])
            else:
                mark([address], entry)
        if "quota_exhausted" in found.values():
            # The allowance ran out partway: the next batches would be refused as a whole.
            mark([address for later in queue for address in later], "quota_exhausted")
            break
    return answers, unchecked, malformed


def entries_by_address(body):
    """The entries of a batch answer by the address as sent: an answer, an error code, or
    "bad_response" for an answer that is not what the API sends."""
    found, by_ip = {}, {}
    for entry in body["results"]:
        if not isinstance(entry, dict):
            continue
        # By input when the answer has one, else by ip: ip is the address as the API writes it.
        sent = entry.get("input") or entry.get("ip")
        if not isinstance(sent, str):
            continue
        if "verdict" not in entry and isinstance(entry.get("error"), str):
            found[sent] = entry["error"]
        else:
            found[sent] = entry if valid_entry(entry) else "bad_response"
        if isinstance(entry.get("ip"), str):
            by_ip.setdefault(entry["ip"], found[sent])
    errors = body.get("errors")
    for entry in errors if isinstance(errors, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("input"), str):
            error = entry.get("error")
            found[entry["input"]] = error if isinstance(error, str) else "bad_response"
    # Another spelling of an address already in the batch is answered in duplicates only.
    duplicates = body.get("duplicates")
    for entry in duplicates if isinstance(duplicates, list) else []:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("input"), str)
            and isinstance(entry.get("ip"), str)
            and entry["ip"] in by_ip
        ):
            found.setdefault(entry["input"], by_ip[entry["ip"]])
    return found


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


class Pacer:
    """Keeps requests REQUEST_INTERVAL apart."""

    def __init__(self):
        self.last = None

    def wait(self):
        if self.last is not None:
            delay = self.last + REQUEST_INTERVAL - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        self.last = time.monotonic()


def post_batch(session, url, ips, pacer):
    # A retry carries the same key, so a batch answered but lost on the way counts once.
    headers = {"Idempotency-Key": uuid.uuid4().hex}
    for attempt in range(ATTEMPTS):
        last = attempt == ATTEMPTS - 1
        pacer.wait()
        try:
            # Redirects are not followed: the key header would go to the host redirected to.
            response = session.post(
                f"{url}/v1/ip",
                json={"ips": ips},
                headers=headers,
                timeout=60,
                allow_redirects=False,
                stream=True,
            )
            body = read_json(response, MAX_BYTES_PER_ADDRESS * len(ips))
        except requests.Timeout as e:
            if not last:
                continue
            raise ApiError("timeout", str(e)) from e
        except requests.RequestException as e:
            if not last:
                continue
            raise ApiError("connection_failed", str(e)) from e
        if 300 <= response.status_code < 400:
            raise ApiError(f"http_{response.status_code}", "redirects are not followed")
        if response.status_code == 200:
            if not isinstance(body, dict) or not isinstance(body.get("results"), list):
                raise ApiError("bad_response", "the answer is not the expected JSON", 200)
            return body
        if not isinstance(body, dict):
            body = {}
        code = error_code(response.status_code, body)
        wait = retry_after(response)
        retryable = (response.status_code == 429 and code == "rate_limited") or (
            response.status_code in (502, 503, 504)
        )
        delay = wait
        if delay is None:
            # A rate limit without Retry-After: one second. nginx sends 502 and 504 without one.
            delay = 1 if response.status_code == 429 else BACKOFF_SECONDS
        if not last and retryable and delay <= MAX_RETRY_AFTER:
            time.sleep(delay)
            pacer.last = None  # Retry-After is the wait the API asks for
            continue
        message = body.get("message")
        raise ApiError(code, message if isinstance(message, str) else "", response.status_code)


def error_code(status, body):
    """The error code of the answer, a string, or http_<status> when it names none."""
    for key in ("code", "error"):
        if isinstance(body.get(key), str) and body[key]:
            return body[key]
    return f"http_{status}"


def retry_after(response):
    """The Retry-After of the answer in seconds, or None when it has none that can be used."""
    try:
        wait = int(response.headers["Retry-After"])
    except (KeyError, ValueError):
        return None
    return wait if wait >= 0 else None


def allowed_url(url):
    """https only, so the key never crosses the network in clear text. Plain http is accepted for a
    stand in on this host only."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")


def read_json(response, limit):
    """The JSON body of an API answer, or None when it is not JSON or longer than limit bytes."""
    chunks, size = [], 0
    for chunk in response.iter_content(65536):
        size += len(chunk)
        if size > limit:
            response.close()
            return None
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks))
    except (ValueError, RecursionError):
        # RecursionError: nested deeper than Python parses.
        return None


def reload_ruleset(url, user, password):
    """Ask analysisd to load the changed list (Wazuh 4.13 and later)."""
    session = requests.Session()
    # The server API uses the self signed certificate made at install time unless WAZUH_API_CA
    # names the authority of the one you put in its place.
    session.verify = os.environ.get("WAZUH_API_CA") or False
    if not session.verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    response = session.post(
        f"{url}/security/user/authenticate",
        params={"raw": "true"},
        auth=(user, password),
        timeout=30,
    )
    response.raise_for_status()
    response = session.put(
        f"{url}/manager/analysisd/reload",
        headers={"Authorization": f"Bearer {response.text}"},
        timeout=60,
    )
    response.raise_for_status()
    try:
        failed = response.json()["data"]["failed_items"]
    except (ValueError, RecursionError, KeyError, TypeError) as e:
        raise RuntimeError("the server API answer is not the expected JSON") from e
    if failed:
        raise RuntimeError(f"ruleset reload failed: {failed}")


if __name__ == "__main__":
    sys.exit(main())
