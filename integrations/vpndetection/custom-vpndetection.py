#!/usr/bin/env python3
"""Wazuh integrator script: says whether an alert's source IP address is a VPN, Tor or a privacy relay.

Reads the alert integratord hands it, asks the VPNDetection API about the address, and sends the answer
back to the manager as an event of its own (data.vpndetection.*), which vpndetection_rules.xml turns into
alerts. Needs only what Wazuh's own Python comes with.
"""

import contextlib
import ipaddress
import json
import os
import socket
import sqlite3
import sys
import time

import requests

API_URL = "https://api.vpndetection.io/"
USER_AGENT = "wazuh-vpndetection/1.0"
HTTP_TIMEOUT = 10

WAZUH_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
QUEUE = os.path.join(WAZUH_DIR, "queue", "sockets", "queue")
CACHE = os.path.join(WAZUH_DIR, "tmp", "vpndetection.db")

# One address can raise thousands of alerts, so an answer is kept for a day. After a refused key or a spent
# quota nothing is asked for an hour, and only the first failure is reported.
CACHE_SECONDS = 24 * 60 * 60
PAUSE_SECONDS = 60 * 60

# Where Wazuh's decoders put the address an alert came from. The first one present is used.
ADDRESS_FIELDS = (
    "srcip",
    "src_ip",
    "client_ip",
    "win.eventdata.ipAddress",
    "aws.sourceIPAddress",
    "aws.source_ip_address",
    "office365.ClientIP",
    "office365.ClientIPAddress",
    "office365.ActorIpAddress",
    "okta.client.ipAddress",
)
FLAGS = ("is_vpn", "is_tor", "is_relay")
# A flag the answer leaves out, which is not a no. Wazuh reads true and false as text too.
UNKNOWN = "unknown"

debug_enabled = False


class LookupFailed(Exception):
    def __init__(self, message, pause=False):
        super().__init__(message)
        self.pause = pause


def main(args):
    global debug_enabled
    if len(args) < 3:
        print("Usage: custom-vpndetection.py <alert file> <api key>", file=sys.stderr)
        return 2
    debug_enabled = "debug" in args[3:]
    with open(args[1], encoding="utf-8") as f:
        alert = json.load(f)

    data = alert.get("data") or {}
    if data.get("integration") == "vpndetection":
        return 0
    address = source_address(data)
    if address is None:
        debug("no public source address in this alert")
        return 0

    result = {"srcip": address}
    try:
        answer = lookup(address, args[2])
        if answer is None:
            debug("lookups are paused")
            return 0
        result.update(answer)
    except LookupFailed as e:
        result["error"] = str(e)
    if data.get("dstuser"):
        result["dstuser"] = data["dstuser"]
    rule = alert.get("rule") or {}
    result["source"] = {
        "alert_id": alert.get("id"),
        "rule": rule.get("id"),
        "description": rule.get("description"),
    }
    send({"integration": "vpndetection", "vpndetection": result}, alert.get("agent"))
    return 0


def source_address(data):
    for name in ADDRESS_FIELDS:
        value = data
        for key in name.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if not value:
            continue
        try:
            address = ipaddress.ip_address(without_port(str(value).strip()))
        except ValueError:
            continue
        address = getattr(address, "ipv4_mapped", None) or address
        return str(address) if address.is_global else None
    return None


def without_port(value):
    """Microsoft 365 writes some addresses as 192.0.2.1:443 or [2001:db8::1]:443."""
    if value.startswith("["):
        return value[1:].split("]")[0]
    return value.split(":")[0] if value.count(":") == 1 else value


def lookup(address, api_key):
    """The answer about an address, from the cache or the API. None while lookups are paused."""
    now = time.time()
    with contextlib.closing(open_cache(now)) as cache:
        row = cache.execute("SELECT body FROM answer WHERE address = ?", (address,)).fetchone()
        if row:
            return json.loads(row[0])
        if cache.execute("SELECT 1 FROM answer WHERE address = 'paused'").fetchone():
            return None
        try:
            answer = ask(address, api_key)
        except LookupFailed as e:
            if e.pause:
                store(cache, "paused", "", now + PAUSE_SECONDS)
            raise
        # An answer without the VPN flag is asked for again sooner, since a key may be set by then.
        keep = PAUSE_SECONDS if answer["is_vpn"] == UNKNOWN else CACHE_SECONDS
        store(cache, address, json.dumps(answer), now + keep)
        return answer


def open_cache(now):
    """The answers kept on disk, or an empty cache in memory when the disk can't be used."""
    try:
        return prepared(sqlite3.connect(CACHE, timeout=5), now)
    except sqlite3.Error as e:
        debug(f"no cache on disk: {e}")
        return prepared(sqlite3.connect(":memory:"), now)


def prepared(cache, now):
    cache.execute("CREATE TABLE IF NOT EXISTS answer (address TEXT PRIMARY KEY, body TEXT, expires REAL)")
    cache.execute("DELETE FROM answer WHERE expires <= ?", (now,))
    cache.commit()
    return cache


def store(cache, address, body, expires):
    cache.execute("INSERT OR REPLACE INTO answer VALUES (?, ?, ?)", (address, body, expires))
    cache.commit()


def ask(address, api_key):
    headers = {"User-Agent": USER_AGENT}
    if api_key and api_key != "none":
        headers["X-Api-Key"] = api_key
    try:
        response = requests.get(API_URL + address, headers=headers, timeout=HTTP_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        raise LookupFailed(f"no answer: {type(e).__name__}") from e
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    if response.status_code != 200:
        message = f"HTTP {response.status_code}: {body.get('error') or response.reason}"
        raise LookupFailed(message, pause=response.status_code in (401, 403, 429))

    if not any(isinstance(body.get(flag), bool) for flag in FLAGS):
        raise LookupFailed("an answer without any flags")
    answer = {flag: body[flag] if isinstance(body.get(flag), bool) else UNKNOWN for flag in FLAGS}
    asn = body.get("asn") or {}
    answer["country"] = (body.get("location") or {}).get("country")
    answer["asn"] = asn.get("asn")
    answer["as_name"] = asn.get("name")
    return {key: value for key, value in answer.items() if key in FLAGS or value}


def send(event, agent):
    location = "vpndetection"
    if agent and agent.get("id") not in (None, "000"):
        source = f"[{agent['id']}] ({agent.get('name', '')}) {agent.get('ip', 'any')}"
        location = source.replace("|", "||").replace(":", "|:") + "->vpndetection"
    message = f"1:{location}:{json.dumps(event)}"
    debug(message)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as queue:
        queue.connect(QUEUE)
        queue.send(message.encode())


def debug(message):
    if debug_enabled:
        print(message, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
