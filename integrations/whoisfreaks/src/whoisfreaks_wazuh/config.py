"""Configuration file (INI) loading and validation.

One file, <wazuh>/etc/whoisfreaks/whoisfreaks.conf, configures both the feed
job and the integration. Everything has a safe default; the only required
input is the API key, which is read from a separate file (or the
WHOISFREAKS_API_KEY environment variable) so it never sits in ossec.conf, a
process list or this file.

Validation happens at load time and fails with a ConfigError that names the
section and key, so a bad value stops the run before any request is made.
"""

from __future__ import annotations

import configparser
import json
import os
import re
from dataclasses import dataclass, field, replace
from datetime import date
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .constants import (
    API_KEY_ENV,
    API_KEY_RELATIVE_PATH,
    CONFIG_ENV,
    CONFIG_RELATIVE_PATH,
    DEFAULT_PAGE_SIZE,
    DEFAULT_WAZUH_PATH,
    WAZUH_PATH_ENV,
    FEED_ORDER,
    FEEDS,
    FEEDS_BASE_URL,
    LOOKUP_BASE_URL,
    MAX_PAGE_SIZE,
)
from .errors import ConfigError, ValidationError
from .lookups import DOMAIN_ENRICHMENT_OPS, IP_ENRICHMENT_OPS, get_operation
from .perms import read_trusted_root_file

RELOAD_MODES = ("auto", "analysisd", "api", "restart", "none")


def default_wazuh_path() -> str:
    """WAZUH_PATH from the environment when it is an absolute path, else /var/ossec."""
    env = os.environ.get(WAZUH_PATH_ENV, "").strip()
    if env and os.path.isabs(env):
        return env.rstrip("/") or "/"
    return DEFAULT_WAZUH_PATH


def default_config_path() -> str:
    return os.path.join(default_wazuh_path(), CONFIG_RELATIVE_PATH)


API_SCOPES = ("manager", "cluster")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")

DEFAULT_DOMAIN_FIELDS = (
    "data.win.eventdata.queryName",
    "data.dns.rrname",
    "data.tls.sni",
    "data.http.hostname",
    "data.whoisfreaks_domain",
)
DEFAULT_URL_FIELDS = ("data.url", "data.http.url_full")
DEFAULT_IP_FIELDS = (
    "data.srcip",
    "data.dstip",
    "data.src_ip",
    "data.dest_ip",
    "data.win.eventdata.destinationIp",
    "data.win.eventdata.sourceIp",
)
DEFAULT_IGNORE_SUFFIXES = (
    "local",
    "localhost",
    "localdomain",
    "lan",
    "internal",
    "intranet",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    # reserved for tests, examples and private use (RFC 2606, 6761, 9476),
    # and two suffixes common on internal networks
    "test",
    "example",
    "invalid",
    "onion",
    "alt",
    "corp",
    "home",
)


@dataclass
class ApiSettings:
    api_key_file: str = field(
        default_factory=lambda: os.path.join(default_wazuh_path(), API_KEY_RELATIVE_PATH)
    )
    lookup_base_url: str = LOOKUP_BASE_URL
    feeds_base_url: str = FEEDS_BASE_URL
    timeout_seconds: float = 30.0
    feed_timeout_seconds: float = 300.0
    max_retries: int = 4
    backoff_base_seconds: float = 2.0
    backoff_max_seconds: float = 120.0
    proxy: str = ""
    ca_bundle: str = ""
    verify_tls: bool = True


@dataclass
class WazuhSettings:
    path: str = field(default_factory=default_wazuh_path)
    state_dir: str = ""
    log_dir: str = ""
    log_level: str = "INFO"
    send_events: bool = True

    @property
    def queue_socket(self) -> str:
        return os.path.join(self.path, "queue", "sockets", "queue")

    @property
    def analysis_socket(self) -> str:
        return os.path.join(self.path, "queue", "sockets", "analysis")

    @property
    def lists_dir(self) -> str:
        return os.path.join(self.path, "etc", "lists", "whoisfreaks")

    @property
    def ossec_conf(self) -> str:
        return os.path.join(self.path, "etc", "ossec.conf")


@dataclass
class ReloadSettings:
    mode: str = "auto"
    restart_command: str = ""
    api_url: str = "https://127.0.0.1:55000"
    api_credentials_file: str = ""
    api_scope: str = "manager"
    api_verify_tls: bool = True
    api_ca_bundle: str = ""
    api_timeout_seconds: float = 60.0


@dataclass
class FeedSettings:
    name: str
    enabled: bool = True
    date: Optional[str] = None
    keep_days: int = 1
    whois: bool = False
    archive: bool = False


@dataclass
class FeedsSettings:
    enabled: bool = True
    page_size: int = DEFAULT_PAGE_SIZE
    min_free_disk_mb: int = 2048
    sort_chunk_lines: int = 1000000
    default_exclusions: bool = True
    exclude_file: str = ""  # empty: <wazuh path>/etc/whoisfreaks/exclude.txt
    feeds: Dict[str, FeedSettings] = field(default_factory=dict)


@dataclass
class IntegrationSettings:
    domain_lookups: Tuple[str, ...] = ("domain_reputation", "whois")
    ip_lookups: Tuple[str, ...] = ("ip_security",)
    domain_fields: Tuple[str, ...] = DEFAULT_DOMAIN_FIELDS
    url_fields: Tuple[str, ...] = DEFAULT_URL_FIELDS
    ip_fields: Tuple[str, ...] = DEFAULT_IP_FIELDS
    check_local_feeds: bool = True
    parent_domain_match: bool = True
    max_indicators_per_alert: int = 3
    skip_private_ips: bool = True
    ignore_suffixes: Tuple[str, ...] = DEFAULT_IGNORE_SUFFIXES
    allowlist: Tuple[str, ...] = ()
    cache_ttl_hours: float = 24.0
    max_credits_per_minute: int = 60
    request_timeout_seconds: float = 10.0
    max_runtime_seconds: float = 15.0
    newly_registered_days: int = 30
    ip_high_risk_score: int = 75
    ip_medium_risk_score: int = 40


@dataclass
class Config:
    path: str = ""
    api: ApiSettings = field(default_factory=ApiSettings)
    wazuh: WazuhSettings = field(default_factory=WazuhSettings)
    reload: ReloadSettings = field(default_factory=ReloadSettings)
    feeds: FeedsSettings = field(default_factory=FeedsSettings)
    integration: IntegrationSettings = field(default_factory=IntegrationSettings)
    lookup_params: Dict[str, Dict[str, str]] = field(default_factory=dict)

    def params_for(self, operation: str) -> Dict[str, str]:
        return dict(self.lookup_params.get(operation, {}))


# parsing helpers -------------------------------------------------------------


def _bool(section: str, key: str, raw: str) -> bool:
    word = raw.strip().lower()
    if word in ("1", "true", "yes", "on"):
        return True
    if word in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"[{section}] {key}: expected yes or no, got {raw!r}")


def _int(section: str, key: str, raw: str, lo: int, hi: int) -> int:
    try:
        value = int(raw.strip())
    except ValueError:
        raise ConfigError(f"[{section}] {key}: expected a whole number, got {raw!r}") from None
    if not lo <= value <= hi:
        raise ConfigError(f"[{section}] {key}: must be between {lo} and {hi}")
    return value


def _float(section: str, key: str, raw: str, lo: float, hi: float) -> float:
    try:
        value = float(raw.strip())
    except ValueError:
        raise ConfigError(f"[{section}] {key}: expected a number, got {raw!r}") from None
    if not lo <= value <= hi:
        raise ConfigError(f"[{section}] {key}: must be between {lo} and {hi}")
    return value


def _list(raw: str) -> Tuple[str, ...]:
    return tuple(v.strip() for v in re.split(r"[,\n]", raw) if v.strip())


DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def strict_date(raw: str) -> date:
    """A YYYY-MM-DD date, the same on every Python version (3.11 would also
    take forms such as 20261216). Raises ValueError otherwise."""
    if not DATE_RE.match(raw):
        raise ValueError(f"not a YYYY-MM-DD date: {raw!r}")
    return date.fromisoformat(raw)


def _date(section: str, key: str, raw: str) -> Optional[str]:
    raw = raw.strip()
    if not raw:
        return None
    try:
        return strict_date(raw).isoformat()
    except ValueError:
        raise ConfigError(f"[{section}] {key}: expected YYYY-MM-DD, got {raw!r}") from None


def _url(section: str, key: str, raw: str) -> str:
    raw = raw.strip().rstrip("/")
    if not re.match(r"^https?://[^\s/]+", raw):
        raise ConfigError(f"[{section}] {key}: expected an http(s) URL")
    try:
        # Parsed here so a broken host or port fails at load time, with the
        # setting's name, and never later inside the HTTP client.
        parts = urlsplit(raw)
        if not parts.hostname:
            raise ValueError("no host name")
        _ = parts.port  # raises ValueError for a port that is not a number 0-65535
    except ValueError as exc:
        raise ConfigError(f"[{section}] {key}: not a valid URL ({exc})") from None
    return raw


def _api_url(section: str, key: str, raw: str) -> str:
    """An API base URL. Plain http is refused except on this host (tests,
    a local relay): the API key would cross the network unencrypted."""
    url = _url(section, key, raw)
    parts = urlsplit(url)
    if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
        raise ConfigError(
            f"[{section}] {key}: use https:// (plain http would send credentials unencrypted)"
        )
    return url


LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


def _file(section: str, key: str, raw: str) -> str:
    """An existing, readable file, so a typo fails at load time with its name."""
    path = raw.strip()
    if not os.path.isfile(path):
        raise ConfigError(f"[{section}] {key}: file not found: {path}")
    if not os.access(path, os.R_OK):
        raise ConfigError(f"[{section}] {key}: file not readable by this user: {path}")
    return path


class _Reader:
    """Typed access to one INI section with unknown-key detection."""

    def __init__(self, parser: configparser.ConfigParser, section: str, known: Tuple[str, ...]):
        self.section = section
        self.values = dict(parser.items(section)) if parser.has_section(section) else {}
        unknown = sorted(set(self.values) - set(known))
        if unknown:
            raise ConfigError(f"[{section}] unknown setting(s): {', '.join(unknown)}")

    def get(self, key: str) -> Optional[str]:
        value = self.values.get(key)
        return None if value is None else value.strip()

    def text(self, key: str) -> str:
        """The value, or "" when the setting is absent."""
        return self.get(key) or ""


# loaders -------------------------------------------------------------------


def _load_api(p: configparser.ConfigParser, wazuh: WazuhSettings) -> ApiSettings:
    known = tuple(ApiSettings.__dataclass_fields__)
    r = _Reader(p, "api", known)
    # Like state_dir and log_dir, the default key file follows [wazuh] path.
    s = ApiSettings(api_key_file=os.path.join(wazuh.path, API_KEY_RELATIVE_PATH))
    sec = "api"
    if r.get("api_key_file") is not None:
        s.api_key_file = r.text("api_key_file") or ""
    if r.text("lookup_base_url"):
        s.lookup_base_url = _api_url(sec, "lookup_base_url", r.text("lookup_base_url"))
    if r.text("feeds_base_url"):
        s.feeds_base_url = _api_url(sec, "feeds_base_url", r.text("feeds_base_url"))
    if r.text("timeout_seconds"):
        s.timeout_seconds = _float(sec, "timeout_seconds", r.text("timeout_seconds"), 1, 600)
    if r.text("feed_timeout_seconds"):
        s.feed_timeout_seconds = _float(
            sec, "feed_timeout_seconds", r.text("feed_timeout_seconds"), 10, 3600
        )
    if r.text("max_retries"):
        s.max_retries = _int(sec, "max_retries", r.text("max_retries"), 0, 20)
    if r.text("backoff_base_seconds"):
        s.backoff_base_seconds = _float(
            sec, "backoff_base_seconds", r.text("backoff_base_seconds"), 0.1, 300
        )
    if r.text("backoff_max_seconds"):
        s.backoff_max_seconds = _float(
            sec, "backoff_max_seconds", r.text("backoff_max_seconds"), 1, 3600
        )
    if r.text("proxy"):
        s.proxy = _url(sec, "proxy", r.text("proxy"))
        if not s.proxy.startswith("http://"):
            raise ConfigError(
                f"[{sec}] proxy: only http:// proxy URLs are supported. HTTPS traffic to "
                "WhoisFreaks stays encrypted through the proxy (CONNECT)."
            )
    if r.text("ca_bundle"):
        s.ca_bundle = _file(sec, "ca_bundle", r.text("ca_bundle"))
    if r.text("verify_tls"):
        s.verify_tls = _bool(sec, "verify_tls", r.text("verify_tls"))
    return s


def _load_wazuh(p: configparser.ConfigParser) -> WazuhSettings:
    r = _Reader(p, "wazuh", tuple(WazuhSettings.__dataclass_fields__))
    s = WazuhSettings()
    if r.text("path"):
        s.path = r.text("path")
    if not os.path.isabs(s.path):
        raise ConfigError("[wazuh] path: must be an absolute path")
    s.state_dir = r.text("state_dir") or os.path.join(s.path, "var", "whoisfreaks")
    s.log_dir = r.text("log_dir") or os.path.join(s.path, "logs", "whoisfreaks")
    if r.text("log_level"):
        level = r.text("log_level").upper()
        if level not in LOG_LEVELS:
            raise ConfigError(f"[wazuh] log_level: must be one of {', '.join(LOG_LEVELS)}")
        s.log_level = level
    if r.text("send_events"):
        s.send_events = _bool("wazuh", "send_events", r.text("send_events"))
    return s


def _load_reload(p: configparser.ConfigParser, wazuh: WazuhSettings) -> ReloadSettings:
    r = _Reader(p, "reload", tuple(ReloadSettings.__dataclass_fields__))
    s = ReloadSettings()
    if r.text("mode"):
        mode = r.text("mode").lower()
        if mode not in RELOAD_MODES:
            raise ConfigError(f"[reload] mode: must be one of {', '.join(RELOAD_MODES)}")
        s.mode = mode
    s.restart_command = (
        r.text("restart_command") or os.path.join(wazuh.path, "bin", "wazuh-control") + " restart"
    )
    if r.text("api_url"):
        s.api_url = _api_url("reload", "api_url", r.text("api_url"))
    s.api_credentials_file = r.text("api_credentials_file") or ""
    if r.text("api_scope"):
        scope = r.text("api_scope").lower()
        if scope not in API_SCOPES:
            raise ConfigError(f"[reload] api_scope: must be one of {', '.join(API_SCOPES)}")
        s.api_scope = scope
    if r.text("api_verify_tls"):
        s.api_verify_tls = _bool("reload", "api_verify_tls", r.text("api_verify_tls"))
    s.api_ca_bundle = (
        _file("reload", "api_ca_bundle", r.text("api_ca_bundle")) if r.text("api_ca_bundle") else ""
    )
    if r.text("api_timeout_seconds"):
        s.api_timeout_seconds = _float(
            "reload", "api_timeout_seconds", r.text("api_timeout_seconds"), 5, 600
        )
    if s.mode == "api" and not s.api_credentials_file:
        raise ConfigError("[reload] mode = api needs api_credentials_file")
    return s


def _load_feeds(p: configparser.ConfigParser) -> FeedsSettings:
    r = _Reader(
        p,
        "feeds",
        (
            "enabled",
            "page_size",
            "min_free_disk_mb",
            "sort_chunk_lines",
            "default_exclusions",
            "exclude_file",
        ),
    )
    s = FeedsSettings()
    if r.text("default_exclusions"):
        s.default_exclusions = _bool("feeds", "default_exclusions", r.text("default_exclusions"))
    if r.text("exclude_file"):
        s.exclude_file = r.text("exclude_file").strip()
    if r.text("enabled"):
        s.enabled = _bool("feeds", "enabled", r.text("enabled"))
    if r.text("page_size"):
        s.page_size = _int("feeds", "page_size", r.text("page_size"), 1, MAX_PAGE_SIZE)
    if r.text("min_free_disk_mb"):
        s.min_free_disk_mb = _int("feeds", "min_free_disk_mb", r.text("min_free_disk_mb"), 0, 10**7)
    if r.text("sort_chunk_lines"):
        s.sort_chunk_lines = _int(
            "feeds", "sort_chunk_lines", r.text("sort_chunk_lines"), 10000, 50000000
        )
    for name in FEED_ORDER:
        spec = FEEDS[name]
        section = f"feed:{name}"
        known = ("enabled", "date", "keep_days", "archive") + (
            ("whois",) if spec.supports_whois else ()
        )
        fr = _Reader(p, section, known)
        fs = FeedSettings(name=name, keep_days=spec.default_keep_days)
        if fr.text("enabled"):
            fs.enabled = _bool(section, "enabled", fr.text("enabled"))
        if fr.get("date") is not None:
            fs.date = _date(section, "date", fr.text("date"))
        if fr.text("keep_days"):
            fs.keep_days = _int(section, "keep_days", fr.text("keep_days"), 1, 90)
        if fr.text("whois"):
            fs.whois = _bool(section, "whois", fr.text("whois"))
        if fr.text("archive"):
            fs.archive = _bool(section, "archive", fr.text("archive"))
        s.feeds[name] = fs
    for section in p.sections():
        if section.startswith("feed:") and section[5:] not in FEEDS:
            raise ConfigError(f"[{section}] unknown feed. Valid feeds: {', '.join(FEED_ORDER)}")
    return s


def _ops(section: str, key: str, raw: str, allowed: Tuple[str, ...]) -> Tuple[str, ...]:
    ops = _list(raw)
    bad = [o for o in ops if o not in allowed]
    if bad:
        raise ConfigError(
            f"[{section}] {key}: {', '.join(bad)} cannot run on this indicator type. "
            f"Allowed: {', '.join(allowed)}"
        )
    return ops


def apply_integration_values(
    s: IntegrationSettings,
    values: Mapping[str, Any],
    section: str = "integration",
    extra: Tuple[str, ...] = (),
) -> IntegrationSettings:
    """Apply settings from the INI section or the integration <options> JSON.

    extra names keys the caller handles itself ("params" in <options>).
    """
    s = replace(s)
    known = set(IntegrationSettings.__dataclass_fields__)
    unknown = sorted(set(values) - known - set(extra))
    if unknown:
        raise ConfigError(f"[{section}] unknown setting(s): {', '.join(unknown)}")

    def text(v: Any) -> str:
        if isinstance(v, (list, tuple)):
            return ",".join(str(x) for x in v)
        if isinstance(v, bool):
            return "yes" if v else "no"
        return str(v)

    for key, raw in values.items():
        if key in extra:
            continue
        v = text(raw)
        if key == "domain_lookups":
            s.domain_lookups = _ops(section, key, v, DOMAIN_ENRICHMENT_OPS)
        elif key == "ip_lookups":
            s.ip_lookups = _ops(section, key, v, IP_ENRICHMENT_OPS)
        elif key in ("domain_fields", "url_fields", "ip_fields", "allowlist"):
            setattr(s, key, _list(v))
        elif key == "ignore_suffixes":
            s.ignore_suffixes = tuple(x.lower().strip(".") for x in _list(v))
        elif key in ("check_local_feeds", "parent_domain_match", "skip_private_ips"):
            setattr(s, key, _bool(section, key, v))
        elif key == "max_indicators_per_alert":
            s.max_indicators_per_alert = _int(section, key, v, 1, 50)
        elif key == "max_credits_per_minute":
            s.max_credits_per_minute = _int(section, key, v, 0, 1000000)
        elif key == "newly_registered_days":
            s.newly_registered_days = _int(section, key, v, 1, 3650)
        elif key in ("ip_high_risk_score", "ip_medium_risk_score"):
            setattr(s, key, _int(section, key, v, 0, 100))
        elif key == "cache_ttl_hours":
            s.cache_ttl_hours = _float(section, key, v, 0, 24 * 90)
        elif key == "request_timeout_seconds":
            s.request_timeout_seconds = _float(section, key, v, 1, 120)
        elif key == "max_runtime_seconds":
            s.max_runtime_seconds = _float(section, key, v, 1, 120)
    s.allowlist = tuple(x.lower().strip(".") for x in s.allowlist)
    return s


def _load_integration(p: configparser.ConfigParser) -> IntegrationSettings:
    values = dict(p.items("integration")) if p.has_section("integration") else {}
    return apply_integration_values(IntegrationSettings(), values)


def validate_lookup_params(operation: str, values: Mapping[str, Any], where: str) -> Dict[str, str]:
    """Check operation and parameter names and values (types, ranges, choices)."""
    try:
        op = get_operation(operation)
    except ValidationError as exc:
        raise ConfigError(f"{where}: {exc}") from None
    clean: Dict[str, Any] = {}
    for key, value in values.items():
        if value is None or str(value).strip() == "":
            continue
        try:
            op.param(key).coerce(value, op.name)
        except ValidationError as exc:
            raise ConfigError(f"{where}: {exc}") from None
        clean[key] = value if isinstance(value, (list, tuple)) else str(value).strip()
    return clean


def _load_lookup_params(p: configparser.ConfigParser) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for section in p.sections():
        if not section.startswith("lookup."):
            continue
        op = section[len("lookup.") :]
        out[op] = validate_lookup_params(op, dict(p.items(section)), f"[{section}]")
    return out


KNOWN_SECTIONS = ("api", "wazuh", "reload", "feeds", "integration")


def parse_config(text: str, path: str = "<string>") -> Config:
    # default_section is set to a name nobody writes, so a [DEFAULT] section
    # is reported as unknown instead of being copied into every section.
    parser = configparser.ConfigParser(
        interpolation=None,
        inline_comment_prefixes=(";", "#"),
        strict=True,
        default_section="whoisfreaks: no default section",
    )
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keep camelCase names
    try:
        parser.read_string(text, source=path)
    except configparser.Error as exc:
        raise ConfigError(f"{path}: {exc}") from None
    for section in parser.sections():
        if section in KNOWN_SECTIONS or section.startswith(("feed:", "lookup.")):
            continue
        raise ConfigError(f"{path}: unknown section [{section}]")
    wazuh = _load_wazuh(parser)
    cfg = Config(
        path=path,
        api=_load_api(parser, wazuh),
        wazuh=wazuh,
        reload=_load_reload(parser, wazuh),
        feeds=_load_feeds(parser),
        integration=_load_integration(parser),
        lookup_params=_load_lookup_params(parser),
    )
    return cfg


def load_config(path: Optional[str] = None, *, required: bool = False) -> Config:
    """Load the config file. A missing file gives the defaults unless required."""
    path = path or os.environ.get(CONFIG_ENV) or default_config_path()
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except UnicodeDecodeError:
        raise ConfigError(f"config file {path} is not UTF-8 text") from None
    except FileNotFoundError:
        if required:
            raise ConfigError(f"config file not found: {path}") from None
        return parse_config("", path)
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from None
    return parse_config(text, path)


def load_trusted_config(path: Optional[str] = None) -> Config:
    """The config as the feed job's root parent reads it (see perms.run_split).

    Root only trusts a file that the wazuh user cannot have written: owned
    by root, writable by nobody else, not a link. A missing file means the
    defaults, as for load_config.
    """
    path = path or os.environ.get(CONFIG_ENV) or default_config_path()
    try:
        text = read_trusted_root_file(path)
    except FileNotFoundError:
        return parse_config("", path)
    except UnicodeDecodeError:
        raise ConfigError(f"config file {path} is not UTF-8 text") from None
    except OSError as exc:
        raise ConfigError(f"root does not trust {path}: {exc.strerror or exc}") from None
    return parse_config(text, path)


KEY_PATTERN = re.compile(r"^[A-Za-z0-9._~+/=-]{8,256}$")


def load_api_key(cfg: Config, override: Optional[str] = None) -> str:
    """API key from the integration argument, the environment, or the key file."""
    for candidate in (override, os.environ.get(API_KEY_ENV)):
        if candidate and candidate.strip():
            return _check_key(candidate.strip(), "argument or environment")
    path = cfg.api.api_key_file
    if not path:
        raise ConfigError("no API key: set api_key_file in [api] or WHOISFREAKS_API_KEY")
    try:
        with open(path, encoding="utf-8") as fh:
            key = fh.read().strip()
    except FileNotFoundError:
        raise ConfigError(f"API key file not found: {path}") from None
    except PermissionError:
        raise ConfigError(f"API key file not readable by this user: {path}") from None
    if not key:
        raise ConfigError(f"API key file is empty: {path}")
    return _check_key(key, path)


def _check_key(key: str, source: str) -> str:
    if not KEY_PATTERN.match(key):
        raise ConfigError(
            f"API key from {source} has an invalid format (unexpected characters "
            "or length). The value is not shown."
        )
    return key


def load_options_file(path: Optional[str]) -> Dict[str, Any]:
    """Read the JSON from an integration <options> block (may be absent)."""
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read().strip()
    except OSError:
        return {}
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        raise ConfigError("integration <options> is not valid JSON") from None
    if not isinstance(data, dict):
        raise ConfigError("integration <options> must be a JSON object")
    return data


def apply_options(cfg: Config, options: Mapping[str, Any]) -> Config:
    """Return a copy of cfg with <options> JSON applied to the integration."""
    if not options:
        return cfg
    new = replace(cfg)
    new.integration = apply_integration_values(
        cfg.integration, options, "options", extra=("params",)
    )
    params = options.get("params") or {}
    if not isinstance(params, dict):
        raise ConfigError("options.params must be an object of {operation: {param: value}}")
    merged = {k: dict(v) for k, v in cfg.lookup_params.items()}
    for op, values in params.items():
        if not isinstance(values, dict):
            raise ConfigError(f"options.params.{op} must be an object")
        merged.setdefault(op, {}).update(validate_lookup_params(op, values, f"options.params.{op}"))
    new.lookup_params = merged
    return new


def enabled_feeds(cfg: Config) -> List[str]:
    if not cfg.feeds.enabled:
        return []
    return [n for n in FEED_ORDER if cfg.feeds.feeds[n].enabled]
