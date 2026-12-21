"""Hosts, paths and the feed catalog. Every URL and feed name lives here."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from . import __version__

PRODUCT = "whoisfreaks-wazuh"
USER_AGENT = f"{PRODUCT}/{__version__}"

LOOKUP_BASE_URL = "https://api.whoisfreaks.com"
FEEDS_BASE_URL = "https://files.whoisfreaks.com"
FEED_STATUS_PATH = "/v3.4/status"
NOT_AVAILABLE = "Not Available"

# The published maximum for `limit` is 1000. The API accepted 100000 when this
# connector was tested (2026-12-17) and pages that size are about 15 times
# faster per row. The pagination loop never assumes the server honoured the
# limit: it advances by the rows it actually received and stops on an empty
# page, so a server that clamps the page size only costs more requests.
DOCUMENTED_MAX_PAGE_SIZE = 1000
DEFAULT_PAGE_SIZE = 100000
MAX_PAGE_SIZE = 500000

# The Wazuh directory is /var/ossec unless WAZUH_PATH says otherwise (the
# wrapper scripts export it, worked out from where they are installed).
DEFAULT_WAZUH_PATH = "/var/ossec"
WAZUH_PATH_ENV = "WAZUH_PATH"
CONFIG_RELATIVE_PATH = "etc/whoisfreaks/whoisfreaks.conf"
API_KEY_RELATIVE_PATH = "etc/whoisfreaks/api_key"
CONFIG_ENV = "WHOISFREAKS_CONFIG"
API_KEY_ENV = "WHOISFREAKS_API_KEY"

# Location used for every event this connector writes to the analysisd queue.
# The rules require it (see FEED_JOB_LOCATION and ENRICHMENT_LOCATION in
# scripts/generate_rules.py), so an event from a log file or an agent cannot
# pass for one of the connector's own events.
EVENT_LOCATION = "whoisfreaks"
INTEGRATION_TAG = "whoisfreaks"

# analysisd reads one datagram of at most 65536 bytes (OS_MAXSTR). Keep a
# margin for the "1:<location>:" header and the agent location prefix.
MAX_EVENT_BYTES = 60000

KIND_THREAT = "threat"
KIND_NRD = "nrd"


@dataclass(frozen=True)
class FeedSpec:
    """Static description of one stream feed."""

    name: str
    path: str
    status_pointer: Tuple[str, ...]
    kind: str
    title: str
    default_keep_days: int
    default_rule_level: int

    @property
    def supports_whois(self) -> bool:
        return self.kind == KIND_NRD

    def is_csv(self, whois: bool) -> bool:
        """Threat feeds are always CSV; NRD is CSV only with whois=true."""
        return self.kind == KIND_THREAT or whois

    def domain_column(self) -> str:
        return "domain" if self.kind == KIND_THREAT else "domain_name"


FEEDS = {
    spec.name: spec
    for spec in (
        FeedSpec(
            name="phishing",
            path="/v3.4/stream/threat-feed/phishing",
            status_pointer=("threat_feed", "phishing"),
            kind=KIND_THREAT,
            title="phishing",
            default_keep_days=1,
            default_rule_level=10,
        ),
        FeedSpec(
            name="malware",
            path="/v3.4/stream/threat-feed/malware",
            status_pointer=("threat_feed", "malware"),
            kind=KIND_THREAT,
            title="malware",
            default_keep_days=1,
            default_rule_level=10,
        ),
        FeedSpec(
            name="spam",
            path="/v3.4/stream/threat-feed/spam",
            status_pointer=("threat_feed", "spam"),
            kind=KIND_THREAT,
            title="spam",
            default_keep_days=1,
            default_rule_level=5,
        ),
        FeedSpec(
            name="nrd_gtld",
            path="/v3.3/stream/domainer/gtld",
            status_pointer=("newly", "gtld"),
            kind=KIND_NRD,
            title="newly registered gTLD",
            default_keep_days=7,
            default_rule_level=4,
        ),
        FeedSpec(
            name="nrd_cctld",
            path="/v3.3/stream/domainer/cctld",
            status_pointer=("newly", "cctld"),
            kind=KIND_NRD,
            title="newly registered ccTLD",
            default_keep_days=7,
            default_rule_level=4,
        ),
    )
}

FEED_ORDER = tuple(FEEDS)


def list_relative_path(feed_name: str) -> str:
    """Path of a feed's CDB list as written in ossec.conf and the rules."""
    return f"etc/lists/whoisfreaks/{feed_name}"
