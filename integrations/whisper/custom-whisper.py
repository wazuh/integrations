#!/usr/bin/env python3
"""custom-whisper — Whisper enrichment integration for Wazuh (Pattern A).

Runs on the manager under wazuh-integratord. Extracts indicators (IPv4/IPv6/domain, file hash,
CVE, JA3, and opt-in URL) from the triggering alert, enriches them from the Whisper infrastructure graph, and
writes the result back as a new alert via the analysisd queue socket.

Contracts implemented here (do not drift — the acceptance tests grep for them):
  - argv:            docs/whisper-to-wazuh-mapping.md §2.3 (positional, never argc-based)
  - log vocabulary:  docs/mvp-acceptance-criteria.md §3 (normative grep tokens)
  - IOC extraction:  docs/whisper-to-wazuh-mapping.md §9 — table validated against the
                     live 4.14.5 stack + ruleset source (issue #12 Q1, 2026-07-06)
  - exit codes:      stock Wazuh integration numbering (virustotal.py) where meanings
                     overlap: 2 bad args · 6 alert file not found · 7 invalid JSON

Runtime: the manager's bundled Python (3.10) — stdlib only, no third-party imports.

Pipeline (all stages implemented): extract IOCs (#13) → dedup check (#15) → enrich via
the Whisper graph (#14) → inject a new alert onto the analysisd socket (#16) → record dedup.
"""

import json
import os
import re
import signal
import socket
import sqlite3
import sys
import time
import unicodedata
from datetime import date, datetime, timezone
from urllib.parse import quote, urlsplit

# Shared stdlib HTTP/TLS/auth client — the WAF-safe UA, CA-bundle resolution, retry taxonomy,
# Whisper* exceptions, IOC primitives and config resolvers live here so the connector and the
# analyst CLI (whisper-investigate) can never drift. Installed as a sibling in integrations/.
import whisper_client
from whisper_client import (
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    WhisperAuthError,
    WhisperDeadlineError,
    WhisperError,
    WhisperQueryError,
    WhisperRateLimitError,
    WhisperTransportError,
    classify_domain,
    extract_url_host,
    parse_ip,
    resolve_api_key,
    resolve_api_url,
)
from whisper_client import (
    execute_query as _client_execute_query,
)

# --- integratord argv contract (docs/whisper-to-wazuh-mapping.md §2.3) -----------------
# argv[1] alert tmp file · argv[2] api_key · argv[3] hook_url (ignored, never validated;
# deliberately no constant — this integration never reads it) · argv[4] 'debug'/'' ·
# argv[5] options tmp file/'' · argv[6] timeout · argv[7] retries
# (+ a literal trailing "> /dev/null 2>&1" argument when debug is off — read positionally)
ALERT_INDEX = 1
APIKEY_INDEX = 2
DEBUG_INDEX = 4
OPTIONS_INDEX = 5
TIMEOUT_INDEX = 6
RETRIES_INDEX = 7

# DEFAULT_TIMEOUT / DEFAULT_RETRIES imported from whisper_client.

# Exit codes. 2/6/7 mirror the stock convention exactly (virustotal.py: ERR_BAD_ARGUMENTS,
# ERR_FILE_NOT_FOUND, ERR_INVALID_JSON); 5 is reserved to match ERR_SOCKET_OPERATION for
# #16. 8/10 are whisper-specific and picked from unclaimed numbers.
ERR_BAD_ARGUMENTS = 2
ERR_SOCKET_OPERATION = 5  # reserved — #16
ERR_FILE_NOT_FOUND = 6
ERR_INVALID_JSON = 7
ERR_AUTH = 8  # terminal auth failure (TC-12)

INTEGRATION_NAME = 'custom-whisper'
ENRICHMENT_GROUP = 'whisper_enrichment'  # carried by every alert of whisper_rules.xml

# Wazuh home is one level up from integrations/. realpath (not abspath) so a symlinked
# install still resolves inside /var/ossec — mirrors the stock virustotal.py idiom.
pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f'{pwd}/logs/integrations.log'
SOCKET_ADDR = f'{pwd}/queue/sockets/queue'
DEDUP_DB = f'{pwd}/var/whisper/dedup.db'  # normative path — mapping §7.5
MAX_EVENT_SIZE = 65535  # analysisd DGRAM datagram limit (matches maltiverse.py); errno 90 above it

# --- configuration defaults (resolution: <options> JSON → environment → default) --------
# API_KEY_PLACEHOLDER / DEFAULT_API_URL / KEY_FILE imported from whisper_client.
DEFAULT_DEDUP_TTL = 3600  # seconds — mapping §7.4
# Wall-clock budget for ONE integratord invocation. integratord runs integrations serially, one
# alert at a time, so a slow or blackholed API must cost seconds, not minutes: the deadline is
# checked before every IOC and threaded into every query (timeouts + backoff shrink to what's
# left). <options> "deadline" / WHISPER_DEADLINE, seconds.
DEFAULT_DEADLINE = 20
# The most IOCs enriched from a single alert (each is up to 6 graph queries) — bounds the worst
# case. <options> "max_iocs" / WHISPER_MAX_IOCS.
DEFAULT_MAX_IOCS = 5
DEFAULT_DEDUP_SCOPE = 'endpoint'  # 'endpoint' (key includes agent_id) | 'org' — mapping §7.2
# Opt-in Tier-2 enrichments (#32). Each costs queries or sends more to the API, so all default OFF
# and are enabled individually via <options>.extra_enrichments.
#   tls_fingerprint  the TLS fingerprint an IPv4 answers with, and its malware family (1 query)
#   links            web links to and from a domain (5 queries)
#   variants         registered look-alikes of a domain (1 query)
#   url_lookup       assess the full URL in data.url, not only its host (1 query). Off by default
#                    because a URL path can say more about a user than a host name does.
KNOWN_EXTRA_ENRICHMENTS = frozenset({'tls_fingerprint', 'links', 'variants', 'url_lookup'})

# Names under these can only be internal or unresolvable, so they tell the API about the network they
# come from and can never have an answer. A name under a public suffix is not recognisable as internal:
# that is what the option exclude_domains is for.
INTERNAL_SUFFIXES = frozenset(
    {
        'local',
        'localhost',
        'localdomain',
        'internal',
        'intranet',
        'private',
        'lan',
        'home',
        'corp',
        'arpa',
        'test',
        'example',
        'invalid',
        'onion',
    }
)

# --- IOC extraction table (mapping §9, validated by issue #12 Q1 on 2026-07-06) ---------
# One table, one row per path: (full dotted path from the alert root, hint, status).
# hint drives the normalizer dispatch; status 'inactive' rows are documented-but-not-
# extracted and emit the normative unsupported-type line (TC-22). Order = emission order.
# Evidence classes from Q1: live-observed on the dev stack, template-mapped in
# wazuh-template.json, or ruleset-referenced in the 4.14.5 rules/decoders.
ACTIVE = 'active'
INACTIVE = 'inactive'
FIELD_PATHS: 'tuple[tuple[str, str, str], ...]' = (
    # Generic network decoders (srcip live-observed: sshd 5710/5715, nginx 31101)
    ('data.srcip', 'ip', ACTIVE),
    ('data.dstip', 'ip', ACTIVE),
    ('data.audit.srcip', 'ip', ACTIVE),
    # Appliance decoders — Cisco FTD/ASA, Sophos FW (ruleset-referenced)
    ('data.src_ip', 'ip', ACTIVE),
    ('data.dst_ip', 'ip', ACTIVE),
    # Suricata eve — NB dest_ip, not dst_ip (0999 rules 99915-99918)
    ('data.dest_ip', 'ip', ACTIVE),
    ('data.http.hostname', 'domain', ACTIVE),
    ('data.dns.rrname', 'domain', ACTIVE),
    # Windows / Sysmon — casing verified against 0810/0840/0590 rules
    ('data.win.eventdata.ipAddress', 'ip', ACTIVE),
    ('data.win.eventdata.sourceIp', 'ip', ACTIVE),
    ('data.win.eventdata.destinationIp', 'ip', ACTIVE),
    ('data.win.eventdata.queryName', 'domain', ACTIVE),
    ('data.win.eventdata.destinationHostname', 'domain', ACTIVE),
    # AWS — CloudTrail camelCase AND Macie snake_case both exist; VPC flow; WAF;
    # GuardDuty network/port-probe findings; Security Lake
    ('data.aws.sourceIPAddress', 'ip', ACTIVE),
    ('data.aws.source_ip_address', 'ip', ACTIVE),
    ('data.aws.srcaddr', 'ip', ACTIVE),
    ('data.aws.dstaddr', 'ip', ACTIVE),
    ('data.aws.httpRequest.clientIp', 'ip', ACTIVE),
    ('data.aws.service.action.networkConnectionAction.remoteIpDetails.ipAddressV4', 'ip', ACTIVE),
    ('data.aws.service.action.portProbeAction.portProbeDetails.remoteIpDetails.ipAddressV4', 'ip', ACTIVE),
    ('data.src_endpoint.ip', 'ip', ACTIVE),
    # GCP
    ('data.gcp.jsonPayload.sourceIP', 'ip', ACTIVE),
    ('data.gcp.jsonPayload.queryName', 'domain', ACTIVE),
    # Office 365 / MS Graph — ClientIP frequently carries ip:port (normalizer strips it)
    ('data.office365.ClientIP', 'ip', ACTIVE),
    ('data.ms-graph.actor.ipAddress', 'ip', ACTIVE),
    # Cloudflare WAF (0935 + 0999 rule 99902)
    ('data.ClientIP', 'ip', ACTIVE),
    ('data.OriginIP', 'ip', ACTIVE),
    # macOS screen sharing (0999 rules 99909/99910)
    ('data.ip_address', 'ip', ACTIVE),
    # Web access logs: host component of ABSOLUTE URLs only — nginx/apache values are
    # path-only (Q1 live evidence); squid-style absolute URLs carry a host
    ('data.url', 'url_host', ACTIVE),
    # File integrity, vulnerability and Suricata TLS alerts (#84). They reach this script only when
    # an admin adds their rule group to the <integration> block.
    ('syscheck.sha256_after', 'hash', ACTIVE),
    ('data.vulnerability.cve', 'cve', ACTIVE),
    ('data.tls.ja3.hash', 'ja3', ACTIVE),
    # Documented-but-inactive: a file path is never sent anywhere (mapping §9) — TC-22
    ('syscheck.path', 'path', INACTIVE),
    # NOTE agent.ip is deliberately NOT a trigger (present on every agent alert; the
    # alert is not about the agent's own address). Resolved with #12 Q1.
)

# The opt-in `url_lookup` paths, read only when it is on (extract_urls).
URL_PATHS = ('data.url',)
MAX_URL_LENGTH = 2048

_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_MD5_RE = re.compile(r'^[0-9a-f]{32}$')
_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')

MAX_LIST_VALUES = 10  # bound list-valued fields (some JSON decoders aggregate repeats)
ORIGINAL_LOG_MAX = 512  # source_ref.original_full_log truncation — mapping §4.2


# _DOMAIN_RE and the WhisperError / Auth / Transport / Query taxonomy are imported from
# whisper_client. WhisperSocketError is analysisd-only (the socket write-back, #16), so it
# lives here and subclasses the imported base.
class WhisperSocketError(WhisperError):
    """analysisd socket failures (errno 90 oversize, connect refused) — for #16."""

    log_class = 'socket'


# What reading an answer raises when a field has a type or a nesting this version does not expect.
_SHAPE_ERRORS = (ArithmeticError, AttributeError, LookupError, RecursionError, TypeError, ValueError)


# --- logging (virustotal.py convention + the normative vocabulary) ----------------------
debug_enabled = False


# One wall-clock budget per invocation. integratord runs ONE alert per process, serially, so a
# process-wide deadline is exact here: main() stamps it, and every graph query below reads it
# through the execute_query wrapper, so retries and backoff can never overrun the budget the
# manager is waiting on.
_INVOCATION_DEADLINE: 'float | None' = None


def execute_query(
    api_url, api_key, cypher, params=None, timeout=DEFAULT_TIMEOUT, retries=DEFAULT_RETRIES, advisories=None
):
    """whisper_client.execute_query bound to this invocation's deadline (_INVOCATION_DEADLINE). It
    writes nothing itself: whisper-logs calls it too, and must stay silent on stdout."""
    return _client_execute_query(
        api_url,
        api_key,
        cypher,
        params,
        timeout,
        retries,
        deadline=_INVOCATION_DEADLINE,
        advisories=advisories,
    )


# Hard ceiling. The per-query deadline bounds every request and every retry sleep, but a socket
# timeout is per OPERATION: a server dripping one byte at a time, or a hung resolver, resets it and
# can hold integratord well past the budget. A SIGALRM at the deadline (+1 s grace, so the precise
# per-query path wins whenever it can) guarantees the bound whatever the socket does. integratord
# runs the connector as a fresh main-thread process, which is exactly where an itimer is allowed;
# anywhere else (no SIGALRM, not the main thread) the arm is a no-op and the per-query bound stands.
def _hard_ceiling_handler(signum, frame):
    raise WhisperDeadlineError(
        'hard ceiling: wall-clock budget exhausted inside a stalled socket operation or resolver lookup'
    )


def _arm_hard_ceiling(seconds: float):
    """SIGALRM `seconds` from now. Returns the previous handler for _disarm_hard_ceiling, or None
    when a timer cannot be armed here."""
    if not hasattr(signal, 'setitimer') or not hasattr(signal, 'SIGALRM'):
        return None
    try:
        previous = signal.signal(signal.SIGALRM, _hard_ceiling_handler)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, seconds))
        return previous
    except (ValueError, OSError):  # not the main thread / itimers unavailable
        return None


def _disarm_hard_ceiling(previous) -> None:
    if not hasattr(signal, 'setitimer') or not hasattr(signal, 'SIGALRM'):
        return
    try:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if previous is not None:
            signal.signal(signal.SIGALRM, previous)
    except (ValueError, OSError):
        pass


def log_always(msg: str) -> None:
    """Unconditional log write (bad-argument errors are logged even with debug off). Always one line:
    messages carry alert fields, and a line break in one would forge a record."""
    msg = ''.join(c if c.isprintable() else ' ' for c in msg)
    # never let logging kill the run
    try:
        print(msg)
    except (OSError, UnicodeEncodeError):
        pass
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(msg + '\n')
    except OSError:
        pass


def debug(msg: str) -> None:
    if debug_enabled:
        log_always(msg)


# Normative vocabulary — docs/mvp-acceptance-criteria.md §3. Exact prefixes; tests assert.
def log_invoke(ioc: str, ioc_type: str, key: str) -> None:
    debug(f'whisper: invoke ioc={ioc} type={ioc_type} dedup_key={key}')


def log_skip(reason: str, **kv: str) -> None:
    extra = ''.join(f' {k}={v}' for k, v in kv.items())
    debug(f'whisper: skip reason={reason}{extra}')


def log_api(url: str, ms: int) -> None:
    debug(f'whisper: api url={url} ms={ms}')


# Route execute_query's per-call timing (emitted from whisper_client) through this connector's
# debug log — gated by debug_enabled, so silent unless integratord passes 'debug'.
whisper_client.log_api = log_api


MAX_ERROR_DETAIL = 300
_URL_QUERY_RE = re.compile(r'(\b[a-z][a-z0-9+.-]*://[^\s?#"\'<>]*)[?#][^\s"\'<>]*', re.IGNORECASE)


def _error_line(exc: WhisperError) -> str:
    """Bounded, and without the query string of any URL in it: that part can hold a token."""
    detail = _URL_QUERY_RE.sub(r'\1', str(exc)[:2000])
    return f'whisper: error class={exc.log_class} detail={detail[:MAX_ERROR_DETAIL]}'


def log_error(exc: WhisperError) -> None:
    """One line per failed lookup, written with debug off too: without it the only trace of a failure
    is an exit status in ossec.log."""
    if isinstance(exc, WhisperRateLimitError):
        return  # already on record: log_rate_limit wrote it where it happened
    log_always(_error_line(exc))


_rate_limit_logged = False


def log_rate_limit(exc: WhisperError) -> None:
    """One line per run, written with debug off too."""
    global _rate_limit_logged
    if not _rate_limit_logged:
        _rate_limit_logged = True
        log_always(_error_line(exc))


def log_emit(key: str, payload_bytes: int) -> None:
    debug(f'whisper: emit dedup_key={key} payload_bytes={payload_bytes}')


# --- configuration resolution ------------------------------------------------------------
class OptionsError(Exception):
    """The <options> cannot be used. The run stops: they may name domains that must not be sent."""


def load_options(path: str) -> dict:
    """Read the <options> JSON tmp file (argv[5]); empty or missing → {}, anything unusable raises."""
    if not path:
        return {}
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read().strip()
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise OptionsError('<options> cannot be read') from exc
    if not text:
        return {}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise OptionsError('<options> is not valid JSON') from exc
    if not isinstance(data, dict):
        raise OptionsError('<options> is not a JSON object')
    return data


def resolve_dedup_ttl(options: dict, environ: dict) -> int:
    """<options>.dedup_ttl → WHISPER_DEDUP_TTL → default.

    Non-numeric, negative, and JSON booleans all fall through — int(True) == 1 would
    otherwise turn a well-meant `"dedup_ttl": true` into a 1-second TTL.
    """
    for candidate in (options.get('dedup_ttl'), environ.get('WHISPER_DEDUP_TTL')):
        if candidate is None or isinstance(candidate, bool):
            continue
        try:
            ttl = int(str(candidate).strip())
        except ValueError:
            continue
        if ttl >= 0:
            return ttl
    return DEFAULT_DEDUP_TTL


def resolve_deadline(options: dict, environ: dict) -> int:
    """<options>.deadline → WHISPER_DEADLINE → default: the wall-clock budget (seconds) for one
    integratord invocation. Same parsing rules as dedup_ttl; values below 1 fall through."""
    for candidate in (options.get('deadline'), environ.get('WHISPER_DEADLINE')):
        if candidate is None or isinstance(candidate, bool):
            continue
        try:
            seconds = int(str(candidate).strip())
        except ValueError:
            continue
        if seconds >= 1:
            return seconds
    return DEFAULT_DEADLINE


def resolve_max_iocs(options: dict, environ: dict) -> int:
    """<options>.max_iocs → WHISPER_MAX_IOCS → default: the most IOCs enriched from one alert
    (each is up to 6 graph queries, so this bounds the worst case). Values below 1 fall through."""
    for candidate in (options.get('max_iocs'), environ.get('WHISPER_MAX_IOCS')):
        if candidate is None or isinstance(candidate, bool):
            continue
        try:
            n = int(str(candidate).strip())
        except ValueError:
            continue
        if n >= 1:
            return n
    return DEFAULT_MAX_IOCS


def resolve_dedup_scope(options: dict, environ: dict) -> bool:
    """True = per-endpoint dedup (key includes agent_id); False = org-wide (mapping §7.2).

    <options>.dedup_scope → WHISPER_DEDUP_SCOPE → default 'endpoint'.
    """
    for candidate in (options.get('dedup_scope'), environ.get('WHISPER_DEDUP_SCOPE')):
        if isinstance(candidate, str):
            scope = candidate.strip().lower()
            if scope == 'org':
                return False
            if scope == 'endpoint':
                return True
    return DEFAULT_DEDUP_SCOPE == 'endpoint'


def _resolve_names(options: dict, option: str, environ: dict, variable: str) -> 'list[str]':
    """A list of names: <options> (JSON list, or comma string) → environment (comma-separated) → none.

    A PRESENT option key is authoritative regardless of shape: a valid list/string is parsed, a
    malformed value (dict/int/bool) means "none" — it must NOT silently fall through to the env var
    (that would let a config typo be overridden by a stale environment). Only an ABSENT key falls
    through to the environment.
    """
    if option in options:
        raw = options[option]
        if isinstance(raw, (list, tuple)):
            names = [str(x) for x in raw]
        elif isinstance(raw, str):
            names = raw.split(',')
        else:
            names = []  # present but malformed → none (do not defer to env)
    else:
        names = environ.get(variable, '').split(',')
    return [n.strip() for n in names if n.strip()]


def resolve_extra_enrichments(options: dict, environ: dict) -> 'frozenset[str]':
    """The opt-in Tier-2 enrichments to run, intersected with KNOWN_EXTRA_ENRICHMENTS (#32).

    <options>.extra_enrichments → WHISPER_EXTRA_ENRICHMENTS → default none (_resolve_names). Unknown
    names are ignored — a typo silently disables the feature, never errors the run.
    """
    names = _resolve_names(options, 'extra_enrichments', environ, 'WHISPER_EXTRA_ENRICHMENTS')
    return frozenset(names) & KNOWN_EXTRA_ENRICHMENTS


def resolve_exclude_domains(options: dict, environ: dict) -> 'frozenset[str]':
    """The admin's own domains, which are never sent; each one covers its subdomains too.

    <options>.exclude_domains → WHISPER_EXCLUDE_DOMAINS → default none (_resolve_names). Accepts the
    forms `corp.example.com`, `.corp.example.com` and `*.corp.example.com`, and compares a name with
    accents in the encoded form (xn--...) that alerts carry. Anything else, such as a URL or a name with
    a port, raises: it would match nothing, and the names it was meant to protect would be sent.
    """
    listed = options.get('exclude_domains', '')
    if not isinstance(listed, str) and not (
        isinstance(listed, list) and all(isinstance(name, str) for name in listed)
    ):
        raise OptionsError('exclude_domains in <options> is not a list of names')
    excluded = set()
    for name in _resolve_names(options, 'exclude_domains', environ, 'WHISPER_EXCLUDE_DOMAINS'):
        labels = name.lower().removeprefix('*').strip('.').split('.')
        name = '.'.join(map(_encode_label, labels))
        if not name:
            continue
        if classify_domain(name) is None and not _LABEL_RE.match(name):
            raise OptionsError(
                'exclude_domains (or WHISPER_EXCLUDE_DOMAINS) holds an entry that is not a domain name'
            )
        excluded.add(name)
    return frozenset(excluded)


_LABEL_RE = re.compile(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$')  # a zone of one label, such as `corp`


def _encode_label(label: str) -> str:
    """One label as DNS carries it. Not the 'idna' codec: it follows the rules of 2003, which turn the
    German sharp s into "ss" and so name another domain."""
    if label.isascii():
        return label
    return 'xn--' + unicodedata.normalize('NFC', label).encode('punycode').decode('ascii')


def _argv_int(args: 'list[str]', idx: int, default: int) -> int:
    """Lenient positive-int parse for integratord's timeout/retries argv slots."""
    if len(args) > idx:
        try:
            n = int(args[idx])
        except (TypeError, ValueError):
            return default
        if n > 0:
            return n
    return default


# --- alert handling ----------------------------------------------------------------------
def load_alert(path: str) -> dict:
    """Read the single-alert JSON tmp file integratord hands us (argv[1]). A log line can hold any
    byte, and one that is not UTF-8 must not cost the alert its enrichment."""
    with open(path, encoding='utf-8', errors='replace') as f:
        return json.load(f)


def get_nested(obj: dict, dotted: str):
    """Resolve a dotted path against the alert JSON; None when any hop is missing."""
    cur = obj
    for part in dotted.split('.'):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def is_self_alert(alert: dict) -> bool:
    """Feedback-loop guard #3: never process our own enrichment alerts (mapping §8). Decided by the
    group of the rule that fired: the event's own fields come from whoever wrote the log line."""
    groups = get_nested(alert, 'rule.groups')
    return isinstance(groups, list) and ENRICHMENT_GROUP in groups


def _is_under(domain: str, names: 'frozenset[str]') -> bool:
    """True when `domain` is one of `names` or a subdomain of one."""
    labels = domain.split('.')
    return any('.'.join(labels[i:]) in names for i in range(len(labels)))


# _strip_port / parse_ip / classify_domain / extract_url_host imported from whisper_client.
def _classify(value: str, hint: str) -> 'tuple[str | None, str | None, str | None]':
    """Classify one raw string value per its path hint.

    Returns a tagged tuple — plain data flow, no exceptions as control flow:
      ('ok', ioc, ioc_type)        — a global IP, plausible domain, SHA-256, CVE id or JA3
      ('non-global', display, None) — an IP the public-IP guard rejects
      ('internal-domain', name, None): a name that can only be internal (INTERNAL_SUFFIXES)
      (None, None, None)            — not an IOC of this hint's kind
    """
    v = value.strip()
    if hint == 'hash':
        return ('ok', v.lower(), 'hash') if _SHA256_RE.match(v.lower()) else (None, None, None)
    if hint == 'cve':
        return ('ok', v.upper(), 'cve') if _CVE_RE.match(v.upper()) else (None, None, None)
    if hint == 'ja3':
        # Prefixed, because a bare 32-digit value reads as an MD5 file hash.
        return ('ok', f'ja3:{v.lower()}', 'ja3') if _MD5_RE.match(v.lower()) else (None, None, None)
    if hint == 'url_host':
        host = extract_url_host(v)
        if host is None:
            return (None, None, None)
        v = host  # the host may itself be an IP or a domain — fall through
    ip = parse_ip(v)
    if ip is not None:
        # ipaddress calls multicast, the old site-local range fec0::/10 and the old way to write an
        # IPv4 address as IPv6 (::10.0.0.1, reserved) global.
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, 'is_site_local', False):
            return ('non-global', str(ip), None)
        return ('ok', str(ip), 'ipv4' if ip.version == 4 else 'ipv6')
    if hint in ('domain', 'url_host'):
        domain = classify_domain(v)
        if domain is not None:
            if _is_under(domain, INTERNAL_SUFFIXES):
                return ('internal-domain', domain, None)
            return ('ok', domain, 'domain')
    return (None, None, None)


def extract_iocs(alert: dict) -> 'list[tuple[str, str, str]]':
    """Walk FIELD_PATHS and return [(ioc, type, field_path), ...], deduplicated.

    Emits the normative guard lines (acceptance §3):
      skip reason=non-global        — public-IP guard (TC-04/05)
      skip reason=internal-domain:    a name that can only be internal
      skip reason=unsupported-type  — inactive path rows (TC-22)
      skip reason=cve-solved        — the alert reports the vulnerability as fixed
      skip reason=no-ioc            — NO supported path had any value at all (TC-21);
                                      a path holding a non-IOC value is 'present' and
                                      therefore never a no-ioc case (it gets a debug line)
    """
    candidates: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    any_present = False

    for path, hint, status in FIELD_PATHS:
        value = get_nested(alert, path)
        if value is None or value == '' or value == []:
            continue
        any_present = True  # presence is about the PATH, not the value's type/validity

        if status == INACTIVE:
            log_skip('unsupported-type', field=path)
            continue
        solved = hint == 'cve' and str(get_nested(alert, 'data.vulnerability.status')).lower() == 'solved'

        values = value if isinstance(value, list) else [value]
        for raw in values[:MAX_LIST_VALUES]:
            if not isinstance(raw, str) or not raw.strip():
                debug(f'whisper: ignoring non-string value at {path}')
                continue
            kind, ioc, ioc_type = _classify(raw, hint)
            if kind in ('non-global', 'internal-domain'):
                log_skip(kind, ioc=ioc)
            elif kind == 'ok' and solved:
                log_skip('cve-solved', ioc=ioc)
            elif kind == 'ok':
                if (ioc, ioc_type) not in seen:
                    seen.add((ioc, ioc_type))
                    candidates.append((ioc, ioc_type, path))
            else:
                debug(f'whisper: ignoring value at {path} (not a valid {hint})')

    if not any_present:
        log_skip('no-ioc')
    return candidates


def clean_url(value: str) -> 'str | None':
    """The part of an absolute http(s) URL that is safe to send: scheme, host, port and path. The user
    name and password, path parameters (`;jsessionid=...`), the query string and the fragment are cut
    off, because they carry tokens and personal data. None when it is not such a URL or its host is
    not public."""
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ('http', 'https'):
        return None
    kind, host, host_type = _classify(value, 'url_host')
    if kind != 'ok':
        return None
    netloc = f'[{host}]' if host_type == 'ipv6' else host
    if port is not None:
        netloc += f':{port}'
    path = re.sub(r'(?:;|%3b)[^/]*', '', parts.path, flags=re.IGNORECASE)
    url = f'{parts.scheme.lower()}://{netloc}{path or "/"}'
    return url if len(url) <= MAX_URL_LENGTH else None


def extract_urls(alert: dict) -> 'list[tuple[str, str, str]]':
    """[(url, 'url', field_path)] for the opt-in `url_lookup`, cleaned before anything is sent."""
    found: list[tuple[str, str, str]] = []
    for path in URL_PATHS:
        value = get_nested(alert, path)
        for raw in (value if isinstance(value, list) else [value])[:MAX_LIST_VALUES]:
            url = clean_url(raw) if isinstance(raw, str) else None
            if url and all(url != seen for seen, _, _ in found):
                found.append((url, 'url', path))
    return found


def drop_excluded(
    candidates: 'list[tuple[str, str, str]]', excluded: 'frozenset[str]'
) -> 'list[tuple[str, str, str]]':
    """The candidates without the domains, and the URLs on hosts, that the admin listed."""
    kept = []
    for ioc, ioc_type, path in candidates:
        host = ioc if ioc_type == 'domain' else extract_url_host(ioc)
        if host and _is_under(host, excluded):
            log_skip('excluded-domain', ioc=host)
        else:
            kept.append((ioc, ioc_type, path))
    return kept


def make_dedup_key(ioc_type: str, ioc: str, agent_id: str, include_agent: bool = True) -> str:
    """`{type}|{ioc}|{agent_id}` — agent segment gated by dedup_scope (mapping §7.2)."""
    if include_agent:
        return f'{ioc_type}|{ioc}|{agent_id}'
    return f'{ioc_type}|{ioc}'


def build_source_ref(alert: dict, field_path: str) -> dict:
    """The mapping-§4.2 source_ref linkage block for one extracted IOC."""
    return {
        'rule_id': str(get_nested(alert, 'rule.id') or ''),
        'alert_id': str(alert.get('id') or ''),
        'agent_id': str(get_nested(alert, 'agent.id') or '000'),
        'field_path': field_path,
        'original_full_log': str(alert.get('full_log') or '')[:ORIGINAL_LOG_MAX],
    }


# ==========================================================================================
# #14 — Whisper client, enrichment builders & verdict derivation
# ==========================================================================================


# --- explain() — the authoritative threat verdict (mapping §5/§6) -------------------------
# The procedure is multi-shape: the rich shape below on success, and a degraded shape
# carrying error/retryAfter when the scoring backend is down. `coverage` is a scalar string
# (`known-clean`, `malicious-evidenced`, `no-data`, ...) which lands in coverage.data_coverage;
# coverage.granularity is derived from the IOC type and shared_host stays unavailable at REST
# (None, stripped before send). `verdictScore` is the reconciled number: the older `score` is
# deprecated upstream and reads 7.8 for github.com where the verdict score is 0.0 (#80).
_EXPLAIN_FIELDS = (
    'indicator, type, available, found, verdictScore, level, sources, advisory, coverage, '
    'category, family, label, kind'
)
_EXPLAIN_ERROR_FIELDS = 'indicator, type, available, error, retryAfter, advisory'


def _query(cfg: dict, cypher: str, params: dict, advisories: 'list[dict] | None' = None) -> 'list[dict]':
    """One graph query with this run's connection settings.

    A used-up query limit is written to the log here, debug mode or not: every alert after it goes
    out without enrichment, and an admin with debug off would otherwise never learn why (#81)."""
    args = (cfg['api_url'], cfg['api_key'], cypher, params, cfg['timeout'], cfg['retries'])
    try:
        if advisories is None:
            return execute_query(*args)
        return execute_query(*args, advisories=advisories)
    except WhisperRateLimitError as exc:
        log_rate_limit(exc)
        raise


def call_explain(cfg: dict, ioc: str) -> dict:
    """One explain() row for the IOC; {'available': False, ...} when the backend is degraded."""
    rich = f'CALL explain($ioc) YIELD {_EXPLAIN_FIELDS} RETURN {_EXPLAIN_FIELDS} LIMIT 1'
    try:
        rows = _query(cfg, rich, {'ioc': ioc})
    except WhisperQueryError as rich_err:
        # A query error on the rich shape is usually the degraded backend answering with the
        # error-shaped YIELD — retry that shape to harvest retryAfter. But a genuine 400 (bad
        # YIELD, proxy HTML) fails BOTH shapes; surface the ORIGINAL error, not the fallback's.
        debug(f'whisper: explain rich-shape failed, trying degraded shape ({rich_err})')
        fallback = f'CALL explain($ioc) YIELD {_EXPLAIN_ERROR_FIELDS} RETURN {_EXPLAIN_ERROR_FIELDS} LIMIT 1'
        try:
            rows = _query(cfg, fallback, {'ioc': ioc})
        except WhisperQueryError:
            raise rich_err from None
    return rows[0] if rows else {'available': False, 'found': False}


# --- feed polarity ------------------------------------------------------------------------
# "Listed in N feeds" is never itself bad: polarity comes from the listing. Every explain()
# source carries its own `category`, `isThreat`, `attributionOnly` and `liveness`, so nothing here
# depends on a list of feed names (a frozen copy matched 47 of 426 live feeds by 2026-12, #80).
# These are the graph's CATEGORY slugs that say "confirmed malicious"; tests/contract checks that
# each one still exists.
CONFIRMED_BAD_CATEGORIES = frozenset(
    {
        'c2',
        'malware-distribution',
        'phishing',
        'bruteforce',
        'attacks',
        'exfiltration',
        'malicious-domains',
        'infrastructure',
        'state-actor',
        'ofac-sanctions',
        'sanctions-lists',
        'scam',
        'crypto-scam',
        'consumer-scam',
    }
)


def _is_threat_listing(source: dict) -> bool:
    """A listing that accuses this indicator itself. An attribution-only listing (a shared resolver
    named in a malware report, say) is context, not an accusation."""
    return source.get('isThreat') is True and source.get('attributionOnly') is not True


def _source_name(source: dict) -> str:
    return str(source.get('feedId') or source.get('source') or '')


def _source_categories(sources: 'list[dict]') -> 'set[str]':
    return {s['category'] for s in sources if isinstance(s.get('category'), str) and s['category']}


# --- node threat flags ---------------------------------------------------------------------
THREAT_FLAGS = (
    'isThreat',
    'isC2',
    'isMalware',
    'isPhishing',
    'isBotnet',
    'isBruteforce',
    'isScanner',
    'isSpam',
    'isBlacklist',
    'isDga',
    'isExfilDestination',
    'isOfacSanctioned',
    'isStateActor',
    'isTor',
    'isProxy',
    'isVpn',
    'isAnonymizer',
    'isReputation',
    'isWhitelist',
)
# Flags that count as threat evidence for the verdict (Tor/proxy/VPN/anonymizer are
# context, not maliciousness — mapping §6's Tor example).
BAD_FLAGS = frozenset(
    {
        'isThreat',
        'isC2',
        'isMalware',
        'isPhishing',
        'isBotnet',
        'isBruteforce',
        'isScanner',
        'isSpam',
        'isBlacklist',
        'isDga',
        'isExfilDestination',
        'isOfacSanctioned',
        'isStateActor',
    }
)
# Flags that are confirmed-malicious on their OWN (#30) — the node IS bad infrastructure,
# so the verdict is known_bad regardless of feed category or severity level. Distinct from
# BAD_FLAGS: the generic/aggregate (isThreat), the annoyance (isBruteforce/isScanner), the
# heuristic (isDga), and the merely-listed (isSpam/isBlacklist) stay suspicious-level evidence,
# not known_bad. isOfacSanctioned = legally designated; isStateActor = nation-state attribution.
HARD_BAD_FLAGS = frozenset(
    {
        'isC2',
        'isMalware',
        'isPhishing',
        'isBotnet',
        'isExfilDestination',
        'isOfacSanctioned',
        'isStateActor',
    }
)
TAG_BY_FLAG = {
    'isThreat': 'threat',
    'isC2': 'c2',
    'isMalware': 'malware',
    'isPhishing': 'phishing',
    'isBotnet': 'botnet',
    'isBruteforce': 'bruteforce',
    'isScanner': 'scanner',
    'isSpam': 'spam',
    'isBlacklist': 'blacklist',
    'isDga': 'dga',
    'isExfilDestination': 'exfil',
    'isOfacSanctioned': 'ofac-sanctioned',
    'isStateActor': 'state-actor',
    'isTor': 'tor',
    'isProxy': 'proxy',
    'isVpn': 'vpn',
    'isAnonymizer': 'anonymizer',
}
_NODE_LABELS = {'ipv4': 'IPV4', 'ipv6': 'IPV6', 'domain': 'HOSTNAME'}
# City and country are one hop from the address, so they ride the flags query: one call, and within
# the two-hop limit of a caller without a key. City nodes are NAMED by id (`geoname:5375480`); the
# readable name is displayName (#82). IPv6 has no HAS_COUNTRY edge: its country comes from the ASN.
_GEO_MATCH = {
    'ipv4': ' OPTIONAL MATCH (n)-[:LOCATED_IN]->(city:CITY) OPTIONAL MATCH (n)-[:HAS_COUNTRY]->(c:COUNTRY)',
    'ipv6': ' OPTIONAL MATCH (n)-[:LOCATED_IN]->(city:CITY)',
}
_GEO_RETURN = {
    'ipv4': ', city.displayName AS city, c.name AS country',
    'ipv6': ', city.displayName AS city',
}


def fetch_flags(cfg: dict, ioc: str, ioc_type: str) -> 'dict | None':
    """The node's is* boolean threat flags (plus city/country for an IP), or None when the node is
    ABSENT.

    This is also the authoritative `known` signal: `explain().found` is unreliable for
    domains (it returns true for any well-formed name even with no node — verified
    2026-07-06), so node existence is determined here, by an anchored MATCH.
    """
    label = _NODE_LABELS[ioc_type]
    projection = ', '.join(f'n.{f} AS {f}' for f in THREAT_FLAGS)
    geo_match, geo_return = _GEO_MATCH.get(ioc_type, ''), _GEO_RETURN.get(ioc_type, '')
    rows = _query(
        cfg,
        f'MATCH (n:{label} {{name: $v}}){geo_match} RETURN {projection}{geo_return} LIMIT 1',
        {'v': ioc},
    )
    return rows[0] if rows else None


def _engine_coverage(raw: object, notes: 'list[str]') -> 'str | None':
    """The engine's explain() coverage value as a string, or None when absent.

    A non-string value is not a shape we know: omit it and say so (mapping §8).
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw.strip() or None
    notes.append(f'coverage unmapped ({type(raw).__name__})')
    return None


def _norm(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ''


# --- verdict derivation (mapping §6 — ordered gates, first match wins) ---------------------
_SEVERE = frozenset({'high', 'critical'})
_SCORED = frozenset({'low', 'medium', 'high', 'critical'})


def derive_verdict(explain_row: dict, flags: dict, known: bool = True) -> str:
    """The verdict for an IP or a domain. The graph's own assessment (`coverage`) is read first; the
    level, the listings and the node flags decide how bad an accused indicator is. Never the raw
    score and never the explanation string.

    `known` = the IOC has a real graph node (from fetch_flags, NOT explain().found, which is
    unreliable for domains). Only `known-clean` reaches known_good: a value this code does not know,
    or none at all, is not a clean bill of health.
    """
    level = _norm(explain_row.get('level')) or 'none'
    coverage = _norm(explain_row.get('coverage'))
    listings = [s for s in explain_row.get('sources') or [] if _is_threat_listing(s)]

    # Gate 1 — unknown: no data ≠ benign. `known` is node existence, not explain().found.
    if not explain_row.get('available', False) or not known:
        return 'unknown'

    # Gate 2 — known_good: the graph weighed the evidence and cleared the indicator. A popular host
    # with malicious pages on it (advisory `url-scoped-listing`) lands here: its listings stay in
    # threat_feed as evidence, but they are about those URLs and not about the host.
    if coverage == 'known-clean' and level not in _SEVERE:
        return 'known_good'

    # Gate 3 — known_bad: a confirmed-malicious node flag on its own (#30 — the node IS bad
    # infrastructure: C2/malware/phishing/botnet/exfil/OFAC-sanctioned/state-actor), OR a severe
    # level backed by a confirmed-bad listing.
    if any(flags.get(f) for f in HARD_BAD_FLAGS):
        return 'known_bad'
    if level in _SEVERE and _source_categories(listings) & CONFIRMED_BAD_CATEGORIES:
        return 'known_bad'

    # Gate 4 — suspicious: the graph holds evidence against it, scored it, or a live feed or a
    # weaker flag accuses it. A listing that has stopped leaves its flags behind, so flags alone
    # do not count then.
    if coverage in ('malicious-evidenced', 'ambiguous') or level in _SCORED:
        return 'suspicious'
    if any(_norm(s.get('liveness')) != 'dead' for s in listings):
        return 'suspicious'
    if coverage != 'listing-stopped' and any(flags.get(f) for f in BAD_FLAGS):
        return 'suspicious'

    # Not assessed (no-data / unassessed / listing-stopped), or only neutral evidence.
    return 'unknown'


# --- threat_feed / tags fragments -----------------------------------------------------------
def build_threat_feed(sources: 'list[dict]', flags: dict) -> dict:
    feeds = [_source_name(s) for s in sources]
    # ISO-8601 strings compare lexicographically — min/max are chronological.
    firsts = [s['firstSeen'] for s in sources if isinstance(s.get('firstSeen'), str) and s['firstSeen']]
    lasts = [s['lastSeen'] for s in sources if isinstance(s.get('lastSeen'), str) and s['lastSeen']]
    return {
        'feeds': feeds,
        'categories': sorted(_source_categories(sources)),
        'flags': [f for f in THREAT_FLAGS if flags.get(f)],
        'sources_count': len(feeds),
        'first_seen': min(firsts) if firsts else None,
        'last_seen': max(lasts) if lasts else None,
    }


_TAG_BY_CATEGORY = {
    'phishing': 'phishing',
    'c2': 'c2',
    'malware-distribution': 'malware',
    'bruteforce': 'bruteforce',
    'tor': 'tor',
    'proxies': 'proxy',
    'vpns': 'vpn',
    'spam': 'spam',
    'ofac-sanctions': 'ofac-sanctioned',
}


def build_tags(flags: dict, sources: 'list[dict]', verdict: str) -> 'list[str]':
    """Tags from the node flags, plus the listing categories when the indicator itself is accused.
    github.com is listed for pages it hosts: tagging the host `c2` would contradict known_good."""
    tags = {TAG_BY_FLAG[f] for f in TAG_BY_FLAG if flags.get(f)}
    if verdict in ACCUSED_VERDICTS:
        accused_of = _source_categories([s for s in sources if _is_threat_listing(s)])
        tags.update(_TAG_BY_CATEGORY[c] for c in accused_of if c in _TAG_BY_CATEGORY)
    return sorted(tags)


# --- threat actors & ATT&CK techniques (mapping §5.4) ---------------------------------------
ACCUSED_VERDICTS = frozenset({'suspicious', 'known_bad'})
ACTORS_CAP = 10
TECHNIQUES_CAP = 25
_Q_THREAT_CONTEXT = 'CALL whisper.context($v) YIELD actors, techniques RETURN actors, techniques LIMIT 1'


def build_threat_context(cfg: dict, ioc: str, trunc: 'list[str]') -> 'dict | None':
    """Named actors and their ATT&CK techniques, or None when the graph attributes nothing.

    None does NOT mean "no actor": attribution is sparse. Names and ids go out as parallel flat
    lists because a Wazuh rule can match a list of strings but not a list of objects.
    """
    rows = _query(cfg, _Q_THREAT_CONTEXT, {'v': ioc})
    row = rows[0] if rows else {}
    out: dict = {}
    for source, names_key, ids_key, cap in (
        ('actors', 'actors', 'actor_ids', ACTORS_CAP),
        ('techniques', 'techniques', 'technique_ids', TECHNIQUES_CAP),
    ):
        entries = [e for e in row.get(source) or [] if isinstance(e, dict) and e.get('id')]
        if len(entries) > cap:
            trunc.append(f'threat_context.{names_key}')
        if entries:
            out[names_key] = [str(e.get('name') or e['id']) for e in entries[:cap]]
            out[ids_key] = [str(e['id']) for e in entries[:cap]]
    return out or None


# --- IP enrichment (mapping §5.1/§5.3) -------------------------------------------------------
_ASN_NUM_RE = re.compile(r'^AS(\d+)$')
# IP → announced prefix ← ASN is two hops: the most a caller without a key may walk. The previous
# query walked four and was refused with `query-depth-exceeded`, so every keyless alert lost its
# network, prefix and location (#73). The prefix is the one announced in BGP, with its own threat
# props (#29): a listed /24 under a clean ASN is the signal worth showing. The ASN node carries its
# name, organisation, country and reputation, so no further lookup is needed.
_Q_IP_NETWORK = (
    'MATCH (ip:{label} {{name: $v}})-[:ANNOUNCED_BY]->(p:ANNOUNCED_PREFIX)<-[:ROUTES]-(a:ASN) '
    'RETURN p.name AS prefix, a.name AS asn, coalesce(a.autNumAsName, a.caidaAsName) AS asn_name, '
    'a.orgName AS asn_org, a.caidaOrgCountry AS asn_country, '
    'a.reputationScore AS asn_reputation_score, a.reputationCategory AS asn_reputation_category, '
    'p.threatLevel AS prefix_threat_level, p.threatScore AS prefix_threat_score, '
    'p.isThreat AS prefix_is_threat, p.threatNeighborCount AS prefix_threat_neighbors LIMIT 1'
)


# Threat levels that carry no actionable signal — used to keep benign infra out of the
# envelope (a clean IP must not sprout an empty prefix_threat block).
_QUIET_LEVELS = frozenset({None, 'NONE', 'INFO', 'UNKNOWN'})


def _num(value: 'object') -> 'int | float | None':
    """int/float pass-through (bool excluded — it is an int subclass); anything else → None.
    Whisper returns threat scores as JSON numbers, so this is a type guard, not a parser."""
    if isinstance(value, bool):
        return None
    return value if isinstance(value, (int, float)) else None


def _rounded(value: 'object') -> 'int | float | None':
    """_num with the float noise of a computed score removed (49.99999999999999 → 50.0)."""
    number = _num(value)
    return round(number, 2) if isinstance(number, float) else number


def _prefix_threat(ctx: dict) -> 'dict | None':
    """Announced-prefix threat props (#29). A benign prefix stays out of the envelope."""
    level = ctx.get('prefix_threat_level')
    score = _rounded(ctx.get('prefix_threat_score'))
    is_threat = ctx.get('prefix_is_threat') is True
    if not (is_threat or (score is not None and score > 0) or level not in _QUIET_LEVELS):
        return None
    out: dict = {}
    if level and level not in _QUIET_LEVELS:
        out['level'] = level
    if score is not None:
        out['score'] = score
    if is_threat:
        out['is_threat'] = True
    neighbors = _num(ctx.get('prefix_threat_neighbors'))
    if neighbors is not None:
        out['threat_neighbor_count'] = neighbors
    return out or None


# Opt-in Tier-2 (#32): the TLS fingerprints a server was seen answering with (JA3S/JA4S). `family` is
# the malware family observed behind the same value, or `unknown`. The two hops MUST be split by
# `WITH t`: a single (ip)-[..]->(t)<-[..]-(co) pattern silently returns 0 rows. Emitted only when
# the edge exists: coverage is sparse, so absence is never rendered.
_Q_TLS_FINGERPRINT = (
    'MATCH (ip:IPV4 {name: $v})-[:EMITS_TLS_FINGERPRINT]->(t:TLS_FINGERPRINT) '
    'WITH t '
    'MATCH (t)<-[:EMITS_TLS_FINGERPRINT]-(co:IPV4) '
    'RETURN t.name AS fingerprint, t.kind AS kind, t.family AS family, t.category AS category, '
    'count(DISTINCT co) AS cluster_size ORDER BY cluster_size DESC'
)
UNKNOWN_FAMILY = 'unknown'


def build_tls_fragment(cfg: dict, ioc: str) -> 'dict | None':
    """The TLS fingerprint an IPv4 answers with, or None when the graph has none (#32).

    `cluster_size` = how many IPs share the fingerprint, NOT a count of known-bad hosts: unrelated
    servers can share a TLS setup, so a family is a lead and not proof (rule 100506 is level 7).
    A fingerprint with a named family is shown before a larger cluster of an unknown one.
    """
    rows = _query(cfg, _Q_TLS_FINGERPRINT, {'v': ioc})
    if not rows:
        return None
    top = next((r for r in rows if _norm(r.get('family')) not in ('', UNKNOWN_FAMILY)), rows[0])
    tls = {k: top[k] for k in ('fingerprint', 'kind', 'family', 'category') if top.get(k)}
    if isinstance(top.get('cluster_size'), int):
        tls['cluster_size'] = top['cluster_size']
    if len(rows) > 1:  # IP emits multiple fingerprints — surface one, note the rest
        tls['count'] = len(rows)
    return tls or None


def build_ip_fragments(cfg: dict, ioc: str, ioc_type: str, node: dict) -> dict:
    """asn / prefix / prefix_threat / geo for an IP. `node` is the fetch_flags row (city, country)."""
    rows = _query(cfg, _Q_IP_NETWORK.format(label=_NODE_LABELS[ioc_type]), {'v': ioc})
    ctx = rows[0] if rows else {}
    fragments: dict = {}

    match = _ASN_NUM_RE.match(str(ctx.get('asn') or ''))
    if match:
        reputation = {
            'score': _rounded(ctx.get('asn_reputation_score')),
            'category': ctx.get('asn_reputation_category'),
        }
        fragments['asn'] = {
            'number': int(match.group(1)),
            'name': ctx.get('asn_name'),
            'org': ctx.get('asn_org'),
            'country': ctx.get('asn_country'),
            'reputation': reputation if any(v is not None for v in reputation.values()) else None,
        }
    if ctx.get('prefix'):
        fragments['prefix'] = ctx['prefix']
    prefix_threat = _prefix_threat(ctx)
    if prefix_threat:
        fragments['prefix_threat'] = prefix_threat
    geo = {'country': node.get('country') or ctx.get('asn_country'), 'city': node.get('city')}
    if any(geo.values()):
        fragments['geo'] = geo
    # related.neighbors[] (reverse RESOLVES_TO / co-hosting) is deferred graph-wide — a plain
    # reverse traversal is rejected as an unanchored 2.6B-node scan (mapping §11 Q4). It is a
    # known non-goal, not per-alert unmapped data, so it is NOT noted here (keeps
    # unmapped_summary absent for a clean IP — matching the §4.1 example).
    return fragments


# --- domain enrichment (mapping §5.2 — one typed query per direction) ------------------------
LIST_CAP = 25
WHOIS_CAP = 10
ORG_CAP = 5
# The engine clamps LIMIT to 500 (live CLAMP_LIMIT rewrite, verified 2026-07-06), so a
# bounded count maxes at 500; a total == 500 means "≥500, capped" (mapping §8 truncation).
LINKS_COUNT_CAP = 500
# One query for everything the domain points at and one for its own NS/MX, which point
# neighbour→seed (hence `<-`). `PER TYPE(r)` caps each record type on its own, so 200 SPF entries
# cannot push out the A records; cap+1 rows of a type means there were more.
_RECORD_TYPES = (
    'RESOLVES_TO|ALIAS_OF|HAS_REGISTRAR|PREV_REGISTRAR|'
    'SPF_INCLUDE|SPF_A|SPF_MX|SPF_IP|SPF_EXISTS|SPF_REDIRECT'
)
# Contact data depends on the caller's plan, and the engine answers a query that names one of these
# WITHOUT the right to it with no rows at all: they may only be added for an entitled key.
_CONTACT_TYPES = 'REGISTERED_BY|HAS_EMAIL|HAS_PHONE'
_Q_DOMAIN_OUT = (
    'MATCH (d:HOSTNAME {{name: $v}})-[r:{types}]->(m) '
    'RETURN type(r) AS rel, labels(m)[0] AS label, m.name AS name, m.registrarName AS registrar '
    'LIMIT {cap} PER TYPE(r)'
)
_Q_DOMAIN_IN = (
    'MATCH (d:HOSTNAME {{name: $v}})<-[r:NAMESERVER_FOR|MAIL_FOR]-(m:HOSTNAME) '
    'RETURN type(r) AS rel, m.name AS name LIMIT {cap} PER TYPE(r)'
)
_Q_WHOIS_HISTORY = (
    'CALL whisper.history.whois($v) YIELD queryTime, createDate, registrar '
    'RETURN queryTime, createDate, registrar ORDER BY queryTime DESC LIMIT 1'
)
_WITHHELD_ADVISORIES = frozenset({'contact-data-withheld', 'contact-data-not-entitled'})
_REGISTRAR_ID_RE = re.compile(r'^iana:\d+$')
_SPF_KEYS = {
    'include': 'SPF_INCLUDE',
    'a': 'SPF_A',
    'mx': 'SPF_MX',
    'ip': 'SPF_IP',
    'exists': 'SPF_EXISTS',
}


def _withheld(advisories: 'list[dict]') -> bool:
    return any(a.get('kind') in _WITHHELD_ADVISORIES for a in advisories)


def domain_age(created: 'object', today: 'date | None' = None) -> 'tuple[str | None, int | None]':
    """('YYYY-MM-DD', days since) from a WHOIS create date; (None, None) when there is no usable
    date. A date in the future is a registry or parse error, not a young domain."""
    if not isinstance(created, str):
        return None, None
    try:
        day = date.fromisoformat(created.strip()[:10])
    except ValueError:
        return None, None
    age = ((today or datetime.now(timezone.utc).date()) - day).days
    return (day.isoformat(), age) if age >= 0 else (None, None)


def _registrar(row: 'dict | None') -> 'tuple[str | None, str | None]':
    """(readable name, id) of a REGISTRAR row. The node is NAMED by its IANA id (`iana:292`); the
    name analysts know is registrarName (#82). An id is never passed off as a name."""
    if row is None:
        return None, None
    name = row.get('name')
    is_id = isinstance(name, str) and bool(_REGISTRAR_ID_RE.match(name))
    return row.get('registrar') or (None if is_id else name), name if is_id else None


def build_domain_fragments(cfg: dict, ioc: str, notes: 'list[str]', trunc: 'list[str]') -> dict:
    """dns / whois / spf for a domain, in three queries."""
    # WHOIS first: its answer also says whether this plan includes contact data.
    whois_notes: list[dict] = []
    record: dict = {}
    entitled = False
    try:
        rows = _query(cfg, _Q_WHOIS_HISTORY, {'v': ioc}, whois_notes)
        record = rows[0] if rows else {}
        entitled = bool(cfg['api_key'] and rows) and not _withheld(whois_notes)
    except (WhisperTransportError, WhisperQueryError) as exc:
        notes.append(f'whois history unavailable ({exc.log_class})')

    types = f'{_RECORD_TYPES}|{_CONTACT_TYPES}' if entitled else _RECORD_TYPES
    out_notes: list[dict] = []
    outgoing = _query(cfg, _Q_DOMAIN_OUT.format(types=types, cap=LIST_CAP + 1), {'v': ioc}, out_notes)
    incoming = _query(cfg, _Q_DOMAIN_IN.format(cap=LIST_CAP + 1), {'v': ioc})
    by_rel: dict[str, list[dict]] = {}
    for row in [*outgoing, *incoming]:
        if isinstance(row.get('name'), str):
            by_rel.setdefault(str(row.get('rel')), []).append(row)

    def names(rel: str, field: str, cap: int = LIST_CAP, label: 'str | None' = None) -> 'list[str]':
        found = by_rel.get(rel, [])
        picked = [r['name'] for r in found if label is None or r.get('label') == label]
        # A and AAAA share one edge type and so one per-type limit: at the limit, either is partial, and
        # an empty one may only have been crowded out.
        if len(picked) > cap or (label and len(found) > LIST_CAP):
            trunc.append(field)
        return picked[:cap]

    registrar, registrar_id = _registrar(next(iter(by_rel.get('HAS_REGISTRAR', [])), None))
    # First-writer-wins: when the same registrar is both current and previous, it is current.
    current = {r['name'] for r in by_rel.get('HAS_REGISTRAR', [])}
    earlier = [r for r in by_rel.get('PREV_REGISTRAR', []) if r['name'] not in current]
    previous, previous_id = _registrar(earlier[0] if earlier else None)
    created, age_days = domain_age(record.get('createDate'))
    whois: dict = {
        'registrar': registrar or record.get('registrar') or None,
        'registrar_id': registrar_id,
        'previous_registrar': previous,
        'previous_registrar_id': previous_id,
        'created': created,
        'age_days': age_days,
    }
    if entitled and _withheld(out_notes):
        # The two answers disagree about this plan. No rows here is "withheld", not "no records".
        notes.append('dns, spf and contact data withheld (not in this plan)')
        return {'whois': whois}
    if entitled:
        orgs = names('REGISTERED_BY', 'whois.registered_by', ORG_CAP)
        if len(orgs) > 1:
            notes.append(f'{len(orgs) - 1} additional registrant org(s) not mapped')
        whois['registered_by'] = orgs[0] if orgs else None
        whois['email'] = names('HAS_EMAIL', 'whois.email', WHOIS_CAP)
        whois['phone'] = names('HAS_PHONE', 'whois.phone', WHOIS_CAP)
    elif _withheld(whois_notes):
        # Never an empty list: that would read as "this domain has no contact".
        notes.append('contact data withheld (not in this plan)')

    redirect = names('SPF_REDIRECT', 'spf.redirect', 1)
    return {
        'dns': {
            'a': names('RESOLVES_TO', 'dns.a', label='IPV4'),
            'aaaa': names('RESOLVES_TO', 'dns.aaaa', label='IPV6'),
            'cname': names('ALIAS_OF', 'dns.cname'),
            'ns': names('NAMESERVER_FOR', 'dns.ns'),
            'mx': names('MAIL_FOR', 'dns.mx'),
        },
        'whois': whois,
        'spf': {
            **{key: names(rel, f'spf.{key}') for key, rel in _SPF_KEYS.items()},
            'redirect': redirect[0] if redirect else None,
        },
    }


# --- web links (opt-in `links`: five more queries) -------------------------------------------
_Q_LINKS_OUT = (
    'MATCH (d:HOSTNAME {{name: $v}})-[:LINKS_TO]->(o:HOSTNAME) WITH o LIMIT {cap} RETURN o.name AS name'
)
_Q_LINKS_IN = (
    'MATCH (d:HOSTNAME {{name: $v}})<-[:LINKS_TO]-(o:HOSTNAME) WITH o LIMIT {cap} RETURN o.name AS name'
)
# Exact counts error on hub domains (collect >1M) — bounded count (engine clamps to 500).
_Q_LINKS_OUT_COUNT = (
    'MATCH (d:HOSTNAME {name: $v})-[:LINKS_TO]->(o:HOSTNAME) WITH o LIMIT 500 RETURN count(o) AS c'
)
_Q_LINKS_IN_COUNT = (
    'MATCH (d:HOSTNAME {name: $v})<-[:LINKS_TO]-(o:HOSTNAME) WITH o LIMIT 500 RETURN count(o) AS c'
)
# #30 — of the (bounded) outbound links, how many target a threat-listed domain. Guilt by
# association: a page linking out to known-bad hosts. Verified live 2026-07-11 (google.com → 1).
_Q_LINKS_OUT_SUSPICIOUS_COUNT = (
    'MATCH (d:HOSTNAME {name: $v})-[:LINKS_TO]->(o:HOSTNAME) '
    'WHERE o.isThreat WITH o LIMIT 500 RETURN count(o) AS c'
)


def _capped_names(
    cfg: dict, template: str, ioc: str, cap: int, label: str, trunc: 'list[str]'
) -> 'list[str]':
    """Names from a {cap}-templated query, capped at `cap`. Queries cap+1 to DETECT
    truncation; records the field label in `trunc` and slices to `cap` when there are more."""
    rows = _query(cfg, template.format(cap=cap + 1), {'v': ioc})
    names = [r['name'] for r in rows if isinstance(r.get('name'), str)]
    if len(names) > cap:
        trunc.append(label)
        return names[:cap]
    return names


def _count_capped(cfg: dict, cypher: str, ioc: str) -> 'tuple[int, bool]':
    """(count, at_cap). at_cap True when the engine-clamped count hit LINKS_COUNT_CAP."""
    rows = _query(cfg, cypher, {'v': ioc})
    value = rows[0].get('c') if rows else 0
    count = value if isinstance(value, int) else 0
    return count, count >= LINKS_COUNT_CAP


def build_links_fragment(cfg: dict, ioc: str, trunc: 'list[str]') -> dict:
    out_names = _capped_names(cfg, _Q_LINKS_OUT, ioc, LIST_CAP, 'links.outbound', trunc)
    in_names = _capped_names(cfg, _Q_LINKS_IN, ioc, LIST_CAP, 'links.inbound', trunc)
    out_total, out_capped = _count_capped(cfg, _Q_LINKS_OUT_COUNT, ioc)
    in_total, in_capped = _count_capped(cfg, _Q_LINKS_IN_COUNT, ioc)
    if out_capped:
        trunc.append('links.outbound_total')
    if in_capped:
        trunc.append('links.inbound_total')
    links = {
        'outbound': out_names,
        'outbound_total': out_total,
        'inbound': in_names,
        'inbound_total': in_total,
    }
    # Threat-linked outbound targets (#30) — emitted only when non-zero (a clean domain
    # stays quiet; the vast majority link out to nothing threat-listed).
    suspicious_out, _ = _count_capped(cfg, _Q_LINKS_OUT_SUSPICIOUS_COUNT, ioc)
    if suspicious_out > 0:
        links['suspicious_count'] = suspicious_out
    return links


# --- domain variants (no LOOKALIKE_OF edge — generate in-process, confirm registration) ------
_HOMOGLYPHS = {'o': '0', 'l': '1', 'i': '1', 'e': '3', 'a': '4', 's': '5', 'g': '9', 'b': '8'}
_VARIANT_TLDS = ('com', 'net', 'org', 'info', 'co', 'io', 'xyz', 'top')
MAX_VARIANT_CANDIDATES = 60
VARIANTS_CAP = 25


def registrable_domain(domain: str) -> 'str | None':
    """The registrable apex to squat on: (sld, tld) → 'sld.tld'. Heuristic — the last two
    labels; a full PSL is out of MVP scope, so multi-part suffixes (co.uk) squat the
    second level (documented). Reduces subdomains (www.evil.com → evil.com) so variants
    mutate the real registrable label, not 'www'."""
    parts = [p for p in domain.split('.') if p]
    if len(parts) < 2:
        return None
    return '.'.join(parts[-2:])


def generate_domain_variants(domain: str) -> 'list[tuple[str, str, float]]':
    """Bounded typosquat candidates: [(variant, method, confidence), ...] — opencti's
    generator ported. Operates on the REGISTRABLE domain (not a subdomain label).
    `exists` ≠ malicious; registration is confirmed separately."""
    apex = registrable_domain(domain)
    if apex is None:
        return []
    label, _, rest = apex.partition('.')
    seen: set[str] = {domain, apex}
    out: list[tuple[str, str, float]] = []

    def add(candidate: str, method: str, confidence: float) -> None:
        if candidate not in seen and len(out) < MAX_VARIANT_CANDIDATES:
            seen.add(candidate)
            out.append((candidate, method, confidence))

    for i, ch in enumerate(label):
        if ch in _HOMOGLYPHS:
            add(f'{label[:i]}{_HOMOGLYPHS[ch]}{label[i + 1 :]}.{rest}', 'homoglyph', 0.9)
    if len(label) > 2:
        for i in range(len(label)):
            add(f'{label[:i]}{label[i + 1 :]}.{rest}', 'omission', 0.7)
    for i in range(len(label) - 1):
        swapped = f'{label[:i]}{label[i + 1]}{label[i]}{label[i + 2 :]}'
        add(f'{swapped}.{rest}', 'transposition', 0.7)
    for i, ch in enumerate(label):
        add(f'{label[:i]}{ch}{ch}{label[i + 1 :]}.{rest}', 'repetition', 0.7)
    for tld in _VARIANT_TLDS:
        if rest != tld:
            add(f'{label}.{tld}', 'tld-swap', 0.5)
    for i in range(1, len(label)):
        add(f'{label[:i]}-{label[i:]}.{rest}', 'hyphenation', 0.3)
    return out


def confirm_variants(
    cfg: dict, candidates: 'list[tuple[str, str, float]]', trunc: 'list[str]'
) -> 'list[dict]':
    """One UNWIND existence query; only REGISTERED variants survive."""
    if not candidates:
        return []
    rows = _query(
        cfg,
        'UNWIND $cands AS v MATCH (h:HOSTNAME {name: v}) RETURN h.name AS name',
        {'cands': [c[0] for c in candidates]},
    )
    existing = {r['name'] for r in rows if isinstance(r.get('name'), str)}
    confirmed = [{'variant': v, 'method': m, 'confidence': c} for v, m, c in candidates if v in existing]
    if len(confirmed) > VARIANTS_CAP:
        trunc.append('variants')
    return confirmed[:VARIANTS_CAP]


# --- payload guard (mapping §8) ---------------------------------------------------------------
MAX_PAYLOAD_BYTES = 60 * 1024
FRAMING_MARGIN = 1024  # headroom for the Form-B location prefix + integration wrapper (#16)
# Optional list fields, largest-first, dropped when over budget; core verdict/evidence
# fields are never dropped. spf.* is included (six lists) so a pathological SPF graph can
# still be trimmed.
_DROP_ORDER = (
    ('links', 'outbound'),
    ('links', 'inbound'),
    ('variants', None),
    ('spf', 'include'),
    ('spf', 'ip'),
    ('spf', 'a'),
    ('spf', 'mx'),
    ('spf', 'exists'),
    ('whois', 'email'),
    ('whois', 'phone'),
    ('dns', 'a'),
    ('dns', 'aaaa'),
    ('dns', 'ns'),
    ('dns', 'mx'),
    ('dns', 'cname'),
    ('threat_context', 'techniques'),
    ('threat_context', 'technique_ids'),
    ('threat_feed', 'feeds'),
)
# Never dropped by the last-resort core reduction.
_CORE_KEYS = frozenset(
    {
        'schema_version',
        'ioc',
        'type',
        'known',
        'available',
        'verdict',
        'risk_score',
        'level',
        'advisory',
        'permalink',
        'graph_node_id',
        'source_ref',
        'coverage',
        'dedup_key',
        'tags',
        'threat_feed',
        'cve',
        'url',
        'unmapped_summary',
        'truncated',
    }
)


def _payload_size(payload: dict) -> int:
    return len(json.dumps(payload, separators=(',', ':')).encode('utf-8'))


def _over_budget(payload: dict) -> bool:
    # Budget the WHOLE datagram incl. the {'integration': ...} wrapper + framing headroom.
    return _payload_size(payload) + FRAMING_MARGIN > MAX_PAYLOAD_BYTES


def fit_payload(payload: dict, notes: 'list[str]') -> dict:
    """Enforce the 60 KB budget (mapping §8): drop the largest optional lists first, then —
    as a last resort — reduce to the core verdict/evidence fields. Every drop is recorded;
    never a silent truncation, never a failed send. `payload` is the full injected dict."""
    whisper = payload['whisper']
    for section, key in _DROP_ORDER:
        if not _over_budget(payload):
            break
        container = whisper.get(section)
        if key is None and whisper.get(section):
            whisper[section] = []
            whisper['truncated'] = True
            notes.append(f'{section} dropped (payload budget)')
        elif isinstance(container, dict) and container.get(key):
            container[key] = []
            whisper['truncated'] = True
            notes.append(f'{section}.{key} dropped (payload budget)')

    if _over_budget(payload):
        for k in [k for k in whisper if k not in _CORE_KEYS]:
            whisper.pop(k, None)
        whisper['truncated'] = True
        notes.append('reduced to core (payload budget)')

    if _over_budget(payload):
        notes.append('payload_too_large')
    return payload


# --- file hashes, CVEs, TLS client fingerprints and URLs (mapping §5.5) ----------------------
# One query each, a small envelope, and none of the DNS, WHOIS or routing lookups. Each builder
# returns (row, verdict, fragments): `row` feeds the shared envelope fields.
CONSOLE_URL = 'https://console.whisper.security/investigate'
# explain() reads the severity and the sources; vulnPosture returns the exploitation facts as
# numbers, so nothing is parsed out of explain()'s prose. Both in one statement: one query.
_Q_CVE = (
    'CALL explain($ioc) YIELD available, level, sources, advisory, coverage '
    'CALL whisper.vulnPosture({cves: [$ioc]}) YIELD kevCount, ransomwareCount, maxEpss, maxCvss '
    'RETURN available, level, sources, advisory, coverage, kevCount, ransomwareCount, maxEpss, maxCvss '
    'LIMIT 1'
)
_Q_ASSESS_URL = (
    'CALL whisper.assessUrl($ioc) '
    'YIELD band, path_band, apex_band, path_coverage, apex_coverage '
    'RETURN band, path_band, apex_band, path_coverage, apex_coverage LIMIT 1'
)
_NO_DATA = 'no-data'


def _score_verdict(level: str) -> 'str | None':
    if level in _SEVERE:
        return 'known_bad'
    return 'suspicious' if level in _SCORED else None


def assess_hash(cfg: dict, ioc: str) -> 'tuple[dict, str, dict]':
    row = call_explain(cfg, ioc)
    sources = row.get('sources') or []
    verdict = 'unknown'
    if row.get('available') and _norm(row.get('coverage')) not in ('', _NO_DATA):
        # A file no source has seen is `no-data`, which is never a clean bill of health.
        known_good = any(_norm(s.get('kind')) == 'known-good' for s in sources)
        verdict = _score_verdict(_norm(row.get('level'))) or ('known_good' if known_good else 'unknown')
    return row, verdict, {'threat_feed': build_threat_feed(sources, {})} if sources else {}


def assess_cve(cfg: dict, ioc: str) -> 'tuple[dict, str, dict]':
    rows = _query(cfg, _Q_CVE, {'ioc': ioc})
    row = rows[0] if rows else {'available': False}
    if not row.get('available') or _norm(row.get('coverage')) in ('', _NO_DATA):
        return row, 'unknown', {}
    exploited = (_num(row.get('kevCount')) or 0) > 0
    ransomware = (_num(row.get('ransomwareCount')) or 0) > 0
    # A severity score alone says how bad a flaw could be, not that anyone uses it.
    verdict = 'suspicious' if _norm(row.get('level')) in _SEVERE else 'unknown'
    cve = {
        'known_exploited': exploited,
        'ransomware': ransomware,
        'epss': _num(row.get('maxEpss')),
        'cvss': _num(row.get('maxCvss')),
    }
    tags = [tag for tag, hit in (('known-exploited', exploited), ('ransomware', ransomware)) if hit]
    return row, 'known_bad' if exploited else verdict, {'cve': cve, 'tags': tags}


def assess_ja3(cfg: dict, ioc: str) -> 'tuple[dict, str, dict]':
    row = call_explain(cfg, ioc)
    if not row.get('available') or _norm(row.get('coverage')) in ('', _NO_DATA):
        return row, 'unknown', {}
    malware = _norm(row.get('category')) == 'malware'
    tls = {
        'fingerprint': ioc,
        'kind': row.get('kind'),
        # `family` is what rule 100506 alerts on, so a browser's name must not go there.
        'family': row.get('family') if malware else None,
        'label': row.get('label'),
        'category': row.get('category'),
    }
    # Different programs can share a TLS setup, so a match is a lead: suspicious, never known_bad.
    return row, 'suspicious' if malware else 'unknown', {'tls': tls}


def assess_url(cfg: dict, ioc: str) -> 'tuple[dict, str, dict]':
    rows = _query(cfg, _Q_ASSESS_URL, {'ioc': ioc})
    found = rows[0] if rows else {}
    row = {'available': bool(rows), 'level': found.get('band'), 'coverage': found.get('path_coverage')}
    coverage = _norm(found.get('path_coverage'))
    verdict = _score_verdict(_norm(found.get('band')))
    if verdict is None:
        if coverage in ('malicious-evidenced', 'ambiguous'):
            verdict = 'suspicious'
        else:
            # A clean host says nothing about one page on it: only a clean PATH is known_good.
            verdict = 'known_good' if coverage == 'known-clean' else 'unknown'
    url = {
        'path_level': found.get('path_band'),
        'host_level': found.get('apex_band'),
        'path_coverage': found.get('path_coverage'),
        'host_coverage': found.get('apex_coverage'),
    }
    return row, verdict, {'url': url} if rows else {}


_ASSESSORS = {'hash': assess_hash, 'cve': assess_cve, 'ja3': assess_ja3, 'url': assess_url}


# --- envelope assembly (mapping §4.2) ---------------------------------------------------------
_GRANULARITY = {
    'ipv4': 'ipv4',
    'ipv6': 'ipv6',
    'domain': 'hostname',
    'hash': 'file-hash',
    'cve': 'cve',
    'ja3': 'tls-fingerprint',
    'url': 'url',
}


def _enrich_node(cfg: dict, ioc: str, ioc_type: str, row: dict, whisper: dict, notes, trunc) -> None:
    """Fill the envelope for an IP or a domain. explain() is already in hand; everything here is
    best-effort: a failed query leaves a note and never discards the verdict (auth errors still
    terminate the run)."""
    sources = row.get('sources') or []
    extra = cfg['extra']

    def attempt(what: str, build, failed: str = 'unavailable') -> 'dict | None':
        try:
            return build()
        except WhisperDeadlineError:
            # Running out of the invocation's wall-clock budget here is the intended outage
            # behaviour: the verdict is in hand, the optional context is what gets dropped.
            notes.append(f'{what} skipped (deadline)')
        except (WhisperTransportError, WhisperQueryError) as exc:
            notes.append(f'{what} {failed} ({exc.log_class})')
        return None

    # A feed listing proves the node exists (you can't be listed without one); otherwise
    # node existence is confirmed by fetch_flags.
    before = len(notes)
    node = attempt('flags', lambda: fetch_flags(cfg, ioc, ioc_type))
    flags_failed = len(notes) > before
    assessed = _norm(row.get('coverage')) not in ('', _NO_DATA)
    known = bool(sources) or node is not None or (flags_failed and assessed)
    node = node or {}
    whisper['known'] = known
    whisper['verdict'] = verdict = derive_verdict(row, node, known)
    if not known:
        if flags_failed:
            whisper['known'] = None  # not looked up is not the same as absent
        return
    whisper['graph_node_id'] = f'{whisper["coverage"]["granularity"]}/{ioc}'
    whisper['threat_feed'] = build_threat_feed(sources, node)
    whisper['tags'] = build_tags(node, sources, verdict)
    if ioc_type == 'domain':
        build = lambda: build_domain_fragments(cfg, ioc, notes, trunc)  # noqa: E731
    else:
        build = lambda: build_ip_fragments(cfg, ioc, ioc_type, node)  # noqa: E731
    fragments = attempt('context', build, 'enrichment degraded')
    whisper.update(fragments or {})
    if verdict in ACCUSED_VERDICTS:
        actors = attempt('threat actors', lambda: build_threat_context(cfg, ioc, trunc))
        if actors:
            whisper['threat_context'] = actors
    # Opt-ins last, each on its own, so none of them can cost the default fields.
    if ioc_type == 'ipv4' and 'tls_fingerprint' in extra:
        tls = attempt('tls fingerprint', lambda: build_tls_fragment(cfg, ioc))
        if tls:
            whisper['tls'] = tls
    if ioc_type == 'domain' and 'links' in extra:
        whisper['links'] = attempt('links', lambda: build_links_fragment(cfg, ioc, trunc))
    if ioc_type == 'domain' and 'variants' in extra:
        candidates = generate_domain_variants(ioc)
        whisper['variants'] = attempt('variants', lambda: confirm_variants(cfg, candidates, trunc))


def enrich(
    ioc: str,
    ioc_type: str,
    dedup_key: str,
    source_ref: dict,
    api_url: str,
    api_key: 'str | None',
    timeout: int,
    retries: int,
    extra: 'frozenset[str]' = frozenset(),
) -> dict:
    """Build the full injection payload ({'integration': ..., 'whisper': {...}}) for one IOC.

    The first query is FAIL-HARD: the verdict depends on it. The context around the verdict is
    best-effort and degrades with a note. A default run costs at most 6 queries for a domain, 4
    for an IP and 1 for anything else, so a caller without a key (100 an hour) gets real use out
    of it. The whole datagram respects the 60 KB socket budget.
    """
    cfg = {'api_url': api_url, 'api_key': api_key, 'timeout': timeout, 'retries': retries, 'extra': extra}
    notes: list[str] = []
    trunc: list[str] = []
    is_node = ioc_type in _NODE_LABELS

    verdict, fragments = 'unknown', {}
    if is_node:
        row = call_explain(cfg, ioc)
    else:
        row, verdict, fragments = _ASSESSORS[ioc_type](cfg, ioc)
    available = bool(row.get('available', False))
    if row.get('retryAfter') is not None:
        notes.append(f'scoring degraded (retryAfter={row["retryAfter"]})')
    coverage = _engine_coverage(row.get('coverage'), notes)

    whisper: dict = {
        'schema_version': '1.1',
        'ioc': ioc,
        'type': ioc_type,
        # For an IP or a domain: real node existence, set below (explain().found is unreliable).
        'known': available and not is_node and _norm(coverage) not in ('', _NO_DATA),
        'available': available,
        'verdict': verdict,
        'risk_score': _rounded(row.get('verdictScore')),
        'level': str(row.get('level') or 'NONE'),
        'advisory': row.get('advisory'),
        # The console page for this indicator; people without an account are asked to sign in.
        'permalink': f'{CONSOLE_URL}?q={quote(ioc, safe="")}' if is_node else None,
        'graph_node_id': None,
        'source_ref': source_ref,
        # granularity is derived from the IOC type; data_coverage is the engine's scalar
        # explain().coverage (never the `coverage` object itself: the indexer maps it as an
        # object). shared_host is unavailable at REST. None values are stripped before send
        # (nullable fields are omitted, never JSON null — §2.4).
        'coverage': {
            'granularity': _GRANULARITY[ioc_type],
            'shared_host': None,
            'data_coverage': coverage,
        },
        'dedup_key': dedup_key,
        'unmapped_summary': None,
        'truncated': False,
        **fragments,
    }
    payload = {'integration': INTEGRATION_NAME, 'whisper': whisper}
    if is_node and available:
        _enrich_node(cfg, ioc, ioc_type, row, whisper, notes, trunc)

    if trunc:
        whisper['truncated'] = True
        notes.append(f'lists truncated: {", ".join(sorted(set(trunc)))}')
    if notes:
        whisper['unmapped_summary'] = '; '.join(notes)
    # Strip nulls BEFORE the budget check so fit_payload measures the bytes actually sent
    # (nulls about to be deleted must not trigger spurious trimming at the boundary).
    payload = strip_nulls(payload)
    whisper = payload['whisper']  # strip_nulls returns new dicts — rebind before mutating
    fit_payload(payload, notes)  # may append further drop notes...
    if notes:  # ...so refresh the summary after fitting
        whisper['unmapped_summary'] = '; '.join(notes)
    return payload


def strip_nulls(value):
    """Recursively drop None values from the payload before it is framed.

    analysisd's JSON decoder stringifies every leaf, so a JSON `null` would index as the
    LITERAL keyword string "null" (verified live on 4.14.5 — issue #17). Nullable fields
    (asn.name, advisory, graph_node_id, unmapped_summary, whois.*, spf.redirect, coverage.*)
    are therefore OMITTED when unknown; empty lists are kept (stable structure, and they
    index as no-value, not as a string).
    """
    if isinstance(value, dict):
        return {k: strip_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [strip_nulls(v) for v in value if v is not None]
    return value


# ==========================================================================================
# #15 — persistent dedup cache (SQLite; mapping §7)
# ==========================================================================================
# integratord spawns this script PER matching alert, so an in-process cache never persists
# between alerts (mapping §7.5). The cache is an on-disk SQLite DB at DEDUP_DB, shared across
# invocations. Backend choice = SQLite (#12 Q2): stdlib, atomic commits, a busy_timeout so
# concurrent script processes serialize writes, and flush == delete the file.
#
# HARD CONSTRAINT — DO NOT enable `PRAGMA journal_mode=WAL`. The flush contract (`rm dedup.db*`)
# and per-commit durability both depend on the DEFAULT rollback journal: WAL would create
# persistent -wal/-shm sidecars that a bare flush wouldn't clear, and WAL's default
# synchronous=NORMAL drops the fsync-per-commit that lets the NEXT spawned process see a record.
#
# READ/WRITE split (concurrency): check_dedup is a bare SELECT (shared read lock only) so pure
# reads don't serialize against each other; pruning of expired rows happens in record_dedup,
# which already holds a write lock — keeping the write lock OFF the hot read path.
#
# Fail-OPEN: any cache error makes check_dedup return False (do not suppress) and record_dedup
# a silent no-op — a duplicate enrichment alert is far better than silently losing enrichment.
DEDUP_BUSY_TIMEOUT = 5.0  # seconds a write waits on a concurrent writer before "database is locked"


def _dedup_connect() -> 'sqlite3.Connection | None':
    """Open (creating the dir + schema) the dedup DB, or None when it is unavailable."""
    try:
        os.makedirs(os.path.dirname(DEDUP_DB), exist_ok=True)
        conn = sqlite3.connect(DEDUP_DB, timeout=DEDUP_BUSY_TIMEOUT)
        conn.execute('CREATE TABLE IF NOT EXISTS dedup (key TEXT PRIMARY KEY, ts REAL NOT NULL)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_dedup_ts ON dedup (ts)')  # for the prune
        return conn
    except (sqlite3.Error, OSError) as exc:
        debug(f'whisper: dedup cache unavailable ({exc})')
        return None


def check_dedup(key: str, ttl: int) -> bool:
    """True when `key` was recorded within `ttl` seconds → suppress this enrichment.

    Read-only (no prune) so it takes only a shared lock. `ttl <= 0` disables dedup. Fails OPEN
    (returns False) on any cache error. A future timestamp (`age < 0`, e.g. an NTP step-back) is
    treated as NOT-suppressed so a clock anomaly can never hold back a real enrichment.

    Best-effort, not exactly-once: two processes enriching the SAME IOC can both pass this check
    before either records, and both emit — a rare duplicate under concurrency. The race can only
    ever produce a duplicate, never suppress a legitimate first enrichment.
    """
    if ttl <= 0:
        return False
    conn = _dedup_connect()
    if conn is None:
        return False
    try:
        row = conn.execute('SELECT ts FROM dedup WHERE key = ?', (key,)).fetchone()
    except sqlite3.Error as exc:
        debug(f'whisper: dedup check failed ({exc})')
        return False
    finally:
        conn.close()
    if row is None:
        return False
    age = time.time() - row[0]
    return 0 <= age < ttl


def record_dedup(key: str, ttl: int = DEFAULT_DEDUP_TTL) -> None:
    """Record `key` at the current time (mapping §7.3 step 3) and prune rows older than `ttl`.

    Silent no-op on cache error. Called only AFTER a successful emit so failed enrichments stay
    retryable within the TTL — recording earlier would cache failures (TC-09/TC-12 interaction).
    Re-recording refreshes the timestamp; since duplicates are suppressed *before* emit, this
    only fires on a genuine (first or post-expiry) emit — effectively one emit per TTL window,
    reset at each emit.
    """
    conn = _dedup_connect()
    if conn is None:
        return
    try:
        now = time.time()
        with conn:  # single write transaction: prune (housekeeping) + upsert
            if ttl > 0:
                conn.execute('DELETE FROM dedup WHERE ts < ?', (now - ttl,))
            conn.execute('INSERT OR REPLACE INTO dedup (key, ts) VALUES (?, ?)', (key, now))
    except sqlite3.Error as exc:
        debug(f'whisper: dedup record failed ({exc})')
    finally:
        conn.close()


# ==========================================================================================
# #16 — analysisd socket write-back (mapping §2.3)
# ==========================================================================================
def frame_event(payload: dict, agent: 'dict | None') -> str:
    """Frame the enrichment event for the analysisd queue socket (mapping §2.3).

    Form A (manager/local — agent absent or id '000'):  `1:custom-whisper:<json>`
    Form B (real originating agent — Q3 decision):        `1:<location>-><name>:<json>`
      where location = `[<id>] (<name>) <ip|any>`, then `.replace('|','||').replace(':','|:')`
      so colons/pipes inside it can't collide with the `1:...:` framing delimiters.

    The leading `1` is the analysisd queue message type (a location-prefixed event). Compact
    JSON separators keep the datagram small; no trailing newline.
    """
    body = json.dumps(payload, separators=(',', ':'))
    if not agent or str(agent.get('id')) == '000':
        return f'1:{INTEGRATION_NAME}:{body}'
    location = f'[{agent.get("id")}] ({agent.get("name")}) {agent.get("ip") or "any"}'
    location = location.replace('|', '||').replace(':', '|:')
    return f'1:{location}->{INTEGRATION_NAME}:{body}'


def send_event(payload: dict, alert_agent: 'dict | None') -> int:
    """Frame + send the enrichment event to the analysisd socket; returns bytes sent.

    Stamps the alert onto the originating agent (Form B, #12 Q3). Socket-layer failures
    (missing socket, connect refused, errno 90 oversize) raise WhisperSocketError so
    main()'s error taxonomy handles them uniformly (never an unhandled traceback).
    """
    encoded = frame_event(payload, alert_agent).encode('utf-8')
    # Two independent ceilings: enrich() budgets the JSON body to ~60 KB (MAX_PAYLOAD_BYTES +
    # FRAMING_MARGIN); this guard is the datagram hard limit (65535). fit_payload may still
    # return an over-budget core payload tagged `payload_too_large`, so re-check here.
    if len(encoded) > MAX_EVENT_SIZE:
        raise WhisperSocketError(f'framed event {len(encoded)}B exceeds {MAX_EVENT_SIZE}B (errno 90)')
    try:
        # socket() is inside the try so an fd-exhaustion (EMFILE) OSError at construction is
        # mapped to WhisperSocketError too — never an unhandled traceback.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.connect(SOCKET_ADDR)
            sock.send(encoded)
        finally:
            sock.close()
    except OSError as exc:
        raise WhisperSocketError(f'analysisd socket send failed at {SOCKET_ADDR}: {exc}') from exc
    return len(encoded)


# --- entry point --------------------------------------------------------------------------
def main(args: 'list[str]') -> int:
    global debug_enabled

    if len(args) < 4:
        log_always('# Error: Wrong arguments')
        return ERR_BAD_ARGUMENTS
    debug_enabled = len(args) > DEBUG_INDEX and args[DEBUG_INDEX] == 'debug'

    # Mirror stock get_json_alert(): missing file and corrupt JSON are distinct
    # failures with distinct exit codes (6 vs 7) for standard Wazuh triage.
    try:
        alert = load_alert(args[ALERT_INDEX])
    except FileNotFoundError:
        log_always(f'# Error: Alert file not found: {args[ALERT_INDEX]}')
        return ERR_FILE_NOT_FOUND
    except (ValueError, RecursionError) as exc:
        log_always(f'# Error: Invalid alert JSON: {exc}')
        return ERR_INVALID_JSON

    if is_self_alert(alert):
        # Loop guard #3 (after the integration filter + rule-group separation) — mapping §8.
        log_skip('self-alert')
        return 0

    # Extraction runs before any config I/O so no-IOC alerts exit without touching
    # the options/key files (the common case under broad rule filters).
    candidates = extract_iocs(alert)
    if not candidates:
        return 0

    try:
        options = load_options(args[OPTIONS_INDEX] if len(args) > OPTIONS_INDEX else '')
        excluded = resolve_exclude_domains(options, os.environ)
    except OptionsError as exc:
        # The stock integrations stop with the same code on options they cannot parse.
        log_always(f'# Error: Invalid options: {exc}. Nothing is looked up until this is fixed')
        return ERR_INVALID_JSON
    api_url = resolve_api_url(options, os.environ)
    dedup_ttl = resolve_dedup_ttl(options, os.environ)
    include_agent = resolve_dedup_scope(options, os.environ)
    extra = resolve_extra_enrichments(options, os.environ)
    if 'url_lookup' in extra:
        candidates += extract_urls(alert)
    candidates = drop_excluded(candidates, excluded)
    budget = resolve_deadline(options, os.environ)
    max_iocs = resolve_max_iocs(options, os.environ)
    api_key = resolve_api_key(args[APIKEY_INDEX] if len(args) > APIKEY_INDEX else '', os.environ)
    timeout = _argv_int(args, TIMEOUT_INDEX, DEFAULT_TIMEOUT)
    retries = _argv_int(args, RETRIES_INDEX, DEFAULT_RETRIES)
    agent_id = str(get_nested(alert, 'agent.id') or '000')

    # One wall-clock budget for the whole invocation. integratord runs integrations serially, one
    # alert at a time, so this is what keeps a slow or blackholed API from stalling the manager:
    # stamped once here, read by every graph query (the execute_query wrapper), and checked again
    # before each IOC so a budget already spent skips the rest in microseconds.
    global _INVOCATION_DEADLINE, _rate_limit_logged
    _rate_limit_logged = False
    deadline = time.monotonic() + budget
    _INVOCATION_DEADLINE = deadline
    previous_handler = _arm_hard_ceiling(budget + 1.0)

    emitted = 0
    errors = 0
    out_of_time = 0
    attempted = 0
    try:
        for ioc, ioc_type, field_path in candidates:
            if time.monotonic() >= deadline:
                log_skip('deadline', ioc=ioc)
                errors += 1  # the run was cut short — an all-skipped run exits non-zero (TC-13)
                out_of_time += 1
                continue
            key = make_dedup_key(ioc_type, ioc, agent_id, include_agent)
            log_invoke(ioc, ioc_type, key)
            if check_dedup(key, dedup_ttl):
                log_skip('dedup', dedup_key=key)
                continue
            # The cap bounds real enrichment WORK, not candidates: a dedup hit costs nothing and
            # must not use up a slot that a later, still-unscored indicator needs.
            attempted += 1
            if attempted > max_iocs:
                log_skip('max-iocs', ioc=ioc, limit=str(max_iocs))
                continue
            try:
                payload = enrich(
                    ioc,
                    ioc_type,
                    key,
                    build_source_ref(alert, field_path),
                    api_url,
                    api_key,
                    timeout,
                    retries,
                    extra,
                )
                sent = send_event(payload, alert.get('agent'))
                record_dedup(key, dedup_ttl)  # only after a successful emit — failures stay retryable
                log_emit(key, sent)
                emitted += 1
            except WhisperAuthError as exc:
                # Terminal: the same key fails for every remaining candidate — stop the run.
                log_error(exc)
                return ERR_AUTH
            except WhisperRateLimitError:
                # The limit is per caller, not per indicator: the rest would get the same answer.
                errors += 1
                break
            except WhisperError as exc:
                log_error(exc)
                errors += 1
            except _SHAPE_ERRORS as exc:
                log_error(WhisperQueryError(f'unexpected answer ({type(exc).__name__}: {exc})'))
                errors += 1
        if out_of_time and out_of_time == errors and not emitted:
            # Nothing else in this run says why it is about to end with exit status 1.
            log_error(WhisperDeadlineError(f'no time left to look up {out_of_time} indicator(s)'))
    except WhisperDeadlineError as exc:
        # The hard ceiling fired outside a query (a stalled dedup/socket step): the budget is gone,
        # so stop the whole run rather than start anything else.
        log_error(exc)
        errors += 1
    finally:
        _disarm_hard_ceiling(previous_handler)
        _INVOCATION_DEADLINE = None  # never leak this invocation's budget into a later caller

    # Exit 0 when anything landed (TC-15: a successful emit must not produce an
    # 'Exit status was:' line in ossec.log); non-zero only for all-failure runs (TC-13).
    return 0 if emitted or not errors else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
