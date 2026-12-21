"""WhoisFreaks lookup API: operation catalog, parameter validation and client.

The catalog follows the WhoisFreaks OpenAPI description (api.whoisfreaks.com)
and lists every required and optional parameter of every lookup, so the
command line tool, the config file and the Wazuh integration can set all of
them. Parameters are validated here before a request is sent, so a typo never
costs credits.

API key rotation (/v1.0/api-key/rotate) is left out on purpose: it replaces
the account's secondary key and has no place in a SIEM integration.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import ResponseFormatError, ValidationError
from .http import HttpClient

TRUE_WORDS = {"1", "true", "yes", "on"}
FALSE_WORDS = {"0", "false", "no", "off"}
DNS_TYPE_PATTERN = r"^(all|[A-Za-z]+(,[A-Za-z]+)*)$"
SUCCESS_STATUSES = frozenset({200, 206, 210})


@dataclass(frozen=True)
class Param:
    name: str
    kind: str = "str"  # str | int | bool | enum | date | list
    required: bool = False
    choices: Tuple[str, ...] = ()
    minimum: Optional[int] = None
    maximum: Optional[int] = None
    pattern: Optional[str] = None
    max_length: Optional[int] = None
    min_length: Optional[int] = None
    location: str = "query"  # query | body
    max_items: Optional[int] = None
    help: str = ""
    # Wildcard patterns (typosquatting): which characters are wildcards, how
    # many are allowed, how many characters besides "*" are needed and how
    # long the longest run without wildcards must be.
    wildcards: str = ""
    max_wildcards: Optional[int] = None
    min_literal: Optional[int] = None
    min_run: Optional[int] = None

    def coerce(self, value: Any, op: str) -> Any:
        where = f"{op}.{self.name}"
        if self.kind == "list":
            if isinstance(value, str):
                items = [v.strip() for v in re.split(r"[,\s]+", value) if v.strip()]
            elif isinstance(value, (list, tuple)):
                items = [str(v).strip() for v in value if str(v).strip()]
            else:
                raise ValidationError(f"{where}: expected a list")
            if not items:
                raise ValidationError(f"{where}: list is empty")
            if self.max_items and len(items) > self.max_items:
                raise ValidationError(
                    f"{where}: {len(items)} items given, the API accepts at most {self.max_items}"
                )
            return items
        if isinstance(value, (list, tuple)):
            raise ValidationError(f"{where}: expected a single value")
        if self.kind == "bool":
            if isinstance(value, bool):
                return value
            word = str(value).strip().lower()
            if word in TRUE_WORDS:
                return True
            if word in FALSE_WORDS:
                return False
            raise ValidationError(f"{where}: expected true or false, got {value!r}")
        if self.kind == "int":
            try:
                number = int(str(value).strip())
            except ValueError:
                raise ValidationError(f"{where}: expected a whole number, got {value!r}") from None
            if self.minimum is not None and number < self.minimum:
                raise ValidationError(f"{where}: must be >= {self.minimum}")
            if self.maximum is not None and number > self.maximum:
                raise ValidationError(f"{where}: must be <= {self.maximum}")
            return number
        text = str(value).strip()
        if not text:
            raise ValidationError(f"{where}: empty value")
        if self.kind == "enum":
            match = [c for c in self.choices if c.lower() == text.lower()]
            if not match:
                raise ValidationError(f"{where}: must be one of {', '.join(self.choices)}")
            return match[0]
        if self.kind == "date":
            try:
                date.fromisoformat(text)
            except ValueError:
                raise ValidationError(f"{where}: expected YYYY-MM-DD, got {text!r}") from None
            return text
        if self.min_length is not None and len(text) < self.min_length:
            raise ValidationError(f"{where}: at least {self.min_length} characters")
        if self.max_length is not None and len(text) > self.max_length:
            raise ValidationError(f"{where}: at most {self.max_length} characters")
        if self.pattern and not re.match(self.pattern, text):
            raise ValidationError(f"{where}: {text!r} has an invalid format")
        if self.wildcards:
            self._check_wildcards(text, where)
        return text

    def _check_wildcards(self, text: str, where: str) -> None:
        used = sum(text.count(c) for c in self.wildcards)
        if self.max_wildcards is not None and used > self.max_wildcards:
            raise ValidationError(
                f"{where}: {used} wildcards given, the API accepts at most {self.max_wildcards}"
            )
        if self.min_literal is not None and len(text.replace("*", "")) < self.min_literal:
            raise ValidationError(
                f"{where}: needs at least {self.min_literal} characters besides *"
            )
        if self.min_run is not None:
            runs = re.split("[" + re.escape(self.wildcards) + "]", text)
            if max(len(r) for r in runs) < self.min_run:
                raise ValidationError(
                    f"{where}: needs {self.min_run} characters in a row without wildcards"
                )


FORMAT = Param("format", "enum", choices=("json", "xml"), help="Response format (default json).")
PAGE = Param("page", "int", minimum=1, help="Page number, starting at 1.")
DOMAIN_NAME = Param("domainName", required=True, max_length=253, help="Domain name.")
IP = Param("ip", required=True, help="Public IPv4 or IPv6 address.")
DNS_TYPE = Param(
    "type",
    required=True,
    pattern=DNS_TYPE_PATTERN,
    help="all, or a comma list of A,AAAA,MX,NS,TXT,SOA,SPF,CNAME (PTR for IP lookups).",
)


@dataclass(frozen=True)
class Operation:
    name: str
    method: str
    path: str
    title: str
    credits: str
    params: Tuple[Param, ...] = ()
    exactly_one_of: Tuple[Tuple[str, ...], ...] = ()
    at_least_one_of: Tuple[Tuple[str, ...], ...] = ()
    body_items_total_max: Optional[int] = None
    domain_param: Optional[str] = None
    ip_param: Optional[str] = None
    extra_rules: Tuple[str, ...] = field(default=())
    # Slow endpoints get at least this many seconds per request.
    min_timeout: float = 0.0

    @property
    def credit_cost(self) -> int:
        """Credits one call costs at least (the leading number of `credits`)."""
        match = re.match(r"\s*(\d+)", self.credits)
        return int(match.group(1)) if match else 1

    def cost_for(self, params: Mapping[str, Any]) -> int:
        """Credits one call is expected to cost with these parameters.

        Two answers cost more than the base price: availability suggestions
        (1 more per 5, count defaults to 5) and the SSL chain (1 more per 2
        certificates; a full chain is usually 3). The budget reserves that
        much up front.
        """

        def on(name: str) -> bool:
            return str(params.get(name, "")).strip().lower() in TRUE_WORDS

        cost = self.credit_cost
        if self.name == "domain_availability" and on("sug"):
            try:
                count = int(params.get("count") or 5)
            except (TypeError, ValueError):
                count = 5
            cost += -(-max(count, 1) // 5)
        elif self.name == "ssl" and on("chain"):
            cost += 2
        return cost

    def param(self, name: str) -> Param:
        for p in self.params:
            if p.name == name:
                return p
        raise ValidationError(
            f"{self.name}: unknown parameter {name!r}. Valid: {', '.join(self.param_names())}"
        )

    def param_names(self) -> List[str]:
        return [p.name for p in self.params]

    def build(self, values: Mapping[str, Any]) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Validate values and split them into query and JSON body."""
        clean: Dict[str, Any] = {}
        for key, value in values.items():
            if value is None or (isinstance(value, str) and not value.strip()):
                continue
            clean[key] = self.param(key).coerce(value, self.name)
        for p in self.params:
            if p.required and p.name not in clean:
                raise ValidationError(f"{self.name}: parameter {p.name!r} is required")
        for group in self.exactly_one_of:
            present = [g for g in group if g in clean]
            if len(present) != 1:
                raise ValidationError(f"{self.name}: send exactly one of {', '.join(group)}")
        for group in self.at_least_one_of:
            if not any(g in clean for g in group):
                raise ValidationError(f"{self.name}: send at least one of {', '.join(group)}")
        if self.body_items_total_max:
            total = sum(len(v) for k, v in clean.items() if self.param(k).location == "body")
            if total > self.body_items_total_max:
                raise ValidationError(
                    f"{self.name}: {total} items in total, the API accepts at most "
                    f"{self.body_items_total_max}"
                )
        if "tld-needs-domain" in self.extra_rules and "tld" in clean and "domain" not in clean:
            raise ValidationError(f"{self.name}: the tld form needs the domain (label) parameter")
        if "domain-only-with-tld" in self.extra_rules and "domain" in clean and "tld" not in clean:
            raise ValidationError(f"{self.name}: domain is only used together with tld")
        query = {k: v for k, v in clean.items() if self.param(k).location == "query"}
        body = {k: v for k, v in clean.items() if self.param(k).location == "body"} or None
        if self.method == "POST" and body is None:
            raise ValidationError(f"{self.name}: request body is empty")
        return query, body


# The typosquatting endpoints search large name sets; answers can take a minute.
TYPOS_TIMEOUT_SECONDS = 120.0


def _op(*args, **kwargs) -> Operation:
    return Operation(*args, **kwargs)


OPERATIONS: Dict[str, Operation] = {
    op.name: op
    for op in (
        _op(
            "whois",
            "GET",
            "/v2.0/whois/live",
            "Live WHOIS",
            "1",
            (DOMAIN_NAME, FORMAT),
            domain_param="domainName",
        ),
        _op(
            "whois_history",
            "GET",
            "/v2.0/whois/history",
            "Historical WHOIS",
            "2",
            (DOMAIN_NAME, FORMAT),
            domain_param="domainName",
        ),
        _op(
            "reverse_whois",
            "GET",
            "/v2.0/whois/reverse",
            "Reverse WHOIS",
            "5 per page",
            (
                Param("keyword", help="Term to match anywhere in the WHOIS record."),
                Param("email", help="Registrant email address."),
                Param("owner", help="Registrant name."),
                Param("company", help="Registrant organization."),
                Param(
                    "mode",
                    "enum",
                    choices=("default", "mini"),
                    help="default: 50 full records per page; mini: 100 compact records.",
                ),
                Param("exact", "bool", help="true for exact match, false for contains."),
                PAGE,
                FORMAT,
            ),
            exactly_one_of=(("keyword", "email", "owner", "company"),),
        ),
        _op(
            "bulk_whois",
            "POST",
            "/v2.0/bulkwhois/live",
            "Bulk live WHOIS",
            "1 per domain",
            (
                Param(
                    "domainNames",
                    "list",
                    required=True,
                    location="body",
                    max_items=100,
                    help="Up to 100 domains.",
                ),
                FORMAT,
            ),
        ),
        _op(
            "dns",
            "GET",
            "/v2.0/dns/live",
            "Live DNS",
            "1",
            (
                Param("domainName", max_length=253, help="Domain to resolve."),
                Param("ipAddress", help="IP address for a reverse (PTR) lookup."),
                DNS_TYPE,
                Param(
                    "cnameDepth", "int", minimum=0, maximum=4, help="CNAME hops to follow (0-4)."
                ),
                Param("relativeRecords", "bool", help="Include records of CNAME targets."),
                FORMAT,
            ),
            at_least_one_of=(("domainName", "ipAddress"),),
            domain_param="domainName",
            ip_param="ipAddress",
        ),
        _op(
            "dns_history",
            "GET",
            "/v2.0/dns/historical",
            "Historical DNS",
            "2 per page",
            (DOMAIN_NAME, DNS_TYPE, PAGE, FORMAT),
            domain_param="domainName",
        ),
        _op(
            "reverse_dns",
            "GET",
            "/v2.1/dns/reverse",
            "Reverse DNS",
            "5 per page",
            (
                Param(
                    "value",
                    required=True,
                    help="Record value to search (IP, CIDR, host name or text).",
                ),
                Param(
                    "type",
                    "enum",
                    required=True,
                    choices=("a", "aaaa", "cname", "mx", "ns", "soa", "txt"),
                    help="Record type that holds value.",
                ),
                Param("exact", "bool", help="false allows * wildcards in value."),
                Param("sort", "enum", choices=("asc", "desc"), help="Order by last seen date."),
                PAGE,
                FORMAT,
            ),
            ip_param="value",
        ),
        _op(
            "bulk_dns",
            "POST",
            "/v2.0/dns/bulk/live",
            "Bulk live DNS",
            "1 per item",
            (
                DNS_TYPE,
                Param("cname_depth", "int", minimum=0, maximum=4, help="CNAME hops (0-4)."),
                FORMAT,
                Param("domainNames", "list", location="body", max_items=100),
                Param("ipAddresses", "list", location="body", max_items=100),
            ),
            at_least_one_of=(("domainNames", "ipAddresses"),),
            body_items_total_max=100,
        ),
        _op(
            "domain_availability",
            "GET",
            "/v2.0/domain/availability",
            "Domain availability",
            "1 (+1 per 5 suggestions)",
            (
                Param("domain", required=True, max_length=253, help="Domain to check."),
                Param("sug", "bool", help="Also return available alternatives."),
                Param(
                    "count", "int", minimum=1, maximum=100, help="Number of suggestions (1-100)."
                ),
                FORMAT,
            ),
            domain_param="domain",
        ),
        _op(
            "bulk_domain_availability",
            "POST",
            "/v2.0/domain/availability",
            "Bulk domain availability",
            "1 per domain",
            (
                Param("domain", help="Label to check across the TLDs in tld (TLD form only)."),
                FORMAT,
                Param("domainNames", "list", location="body", max_items=100),
                Param("tld", "list", location="body", max_items=100),
            ),
            exactly_one_of=(("domainNames", "tld"),),
            extra_rules=("tld-needs-domain", "domain-only-with-tld"),
        ),
        _op(
            "domain_typosquatting",
            "GET",
            "/v3.0/domain/typos",
            "Domain discovery / typosquatting",
            "5 per page",
            (
                Param(
                    "keyword",
                    min_length=3,
                    max_length=63,
                    pattern=r"^[A-Za-z0-9-]+$",
                    help="Brand label without dots, 3-63 characters.",
                ),
                Param(
                    "pattern",
                    max_length=63,
                    pattern=r"^[A-Za-z0-9*-]+$",
                    wildcards="*",
                    max_wildcards=3,
                    min_literal=5,
                    help="Label pattern, * is the only wildcard (up to three), "
                    "at least 5 characters besides *.",
                ),
                Param("pageToken", help="nextPageToken from the previous page."),
                Param("fetch_size", "int", minimum=1, maximum=10000, help="Records per page."),
            ),
            exactly_one_of=(("keyword", "pattern"),),
            min_timeout=TYPOS_TIMEOUT_SECONDS,
        ),
        _op(
            "subdomain_typosquatting",
            "GET",
            "/v3.0/subdomains/typos",
            "Subdomain typosquatting",
            "5 per page",
            (
                Param(
                    "keyword",
                    min_length=3,
                    max_length=63,
                    pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$",
                    help="Brand label without dots, 3-63 characters.",
                ),
                Param(
                    "pattern",
                    max_length=63,
                    pattern=r"^[A-Za-z0-9*?][A-Za-z0-9*?-]*$",
                    wildcards="*?",
                    max_wildcards=2,
                    min_literal=5,
                    min_run=3,
                    help="Pattern with * and ? wildcards (at most two), at least 5 characters "
                    "besides * with 3 in a row, no leading hyphen.",
                ),
                Param("pageToken", help="nextPageToken from the previous page."),
                Param("fetch_size", "int", minimum=1, maximum=10000, help="Records per page."),
            ),
            exactly_one_of=(("keyword", "pattern"),),
            min_timeout=TYPOS_TIMEOUT_SECONDS,
        ),
        _op(
            "domain_reputation",
            "GET",
            "/v1/domain/security",
            "Domain reputation",
            "5",
            (Param("domainName", required=True, max_length=253, help="Domain to assess."),),
            domain_param="domainName",
        ),
        _op(
            "ssl",
            "GET",
            "/v1.0/ssl/live",
            "SSL certificate",
            "1 (+1 per 2 chain certs)",
            (
                DOMAIN_NAME,
                Param("chain", "bool", help="Return the full certificate chain."),
                Param("sslRaw", "bool", help="Include the raw OpenSSL output."),
                FORMAT,
            ),
            domain_param="domainName",
        ),
        _op(
            "subdomains",
            "GET",
            "/v1.0/subdomains",
            "Subdomains",
            "2",
            (
                Param("domain", required=True, max_length=253, help="Root domain."),
                Param("after", "date", help="Seen on or after YYYY-MM-DD."),
                Param("before", "date", help="Seen before YYYY-MM-DD."),
                Param("status", "enum", choices=("active", "inactive")),
                PAGE,
                FORMAT,
            ),
            domain_param="domain",
        ),
        _op(
            "ip_geolocation",
            "GET",
            "/v1.0/geolocation",
            "IP geolocation",
            "1",
            (IP,),
            ip_param="ip",
        ),
        _op(
            "bulk_ip_geolocation",
            "POST",
            "/v1.0/geolocation",
            "Bulk IP geolocation",
            "1 per IP",
            (Param("ips", "list", required=True, location="body", max_items=100),),
        ),
        _op(
            "ip_security",
            "GET",
            "/v2.0/security",
            "IP security / reputation",
            "1",
            (IP,),
            ip_param="ip",
        ),
        _op(
            "bulk_ip_security",
            "POST",
            "/v1.0/security",
            "Bulk IP security",
            "1 per IP",
            (Param("ips", "list", required=True, location="body", max_items=100),),
        ),
        _op("ip_whois", "GET", "/v1.0/ip-whois", "IP WHOIS", "1", (IP, FORMAT), ip_param="ip"),
        _op(
            "asn_whois",
            "GET",
            "/v2.0/asn-whois",
            "ASN WHOIS",
            "1",
            (
                Param(
                    "asn",
                    required=True,
                    pattern=r"^([aA][sS])?\d+$",
                    help="AS number, with or without the AS prefix.",
                ),
                FORMAT,
            ),
        ),
        _op("account_usage", "GET", "/v1.0/whoisapi/usage", "Account usage", "0", ()),
    )
}

# Operations the Wazuh integration may run on indicators taken from alerts.
DOMAIN_ENRICHMENT_OPS = tuple(o.name for o in OPERATIONS.values() if o.domain_param)
IP_ENRICHMENT_OPS = tuple(o.name for o in OPERATIONS.values() if o.ip_param)


def get_operation(name: str) -> Operation:
    try:
        return OPERATIONS[name]
    except KeyError:
        raise ValidationError(
            f"unknown lookup {name!r}. Valid: {', '.join(sorted(OPERATIONS))}"
        ) from None


def target_params(op: Operation, indicator_type: str, value: str) -> Dict[str, Any]:
    """Parameters that point an operation at one domain or IP indicator."""
    if indicator_type == "domain" and op.domain_param:
        return {op.domain_param: value}
    if indicator_type == "ip" and op.ip_param:
        params: Dict[str, Any] = {op.ip_param: value}
        if op.name == "dns":
            params["type"] = "PTR"
        if op.name == "reverse_dns":
            params["type"] = "aaaa" if ipaddress.ip_address(value).version == 6 else "a"
        return params
    raise ValidationError(f"{op.name} cannot be run on a {indicator_type}")


def redact_secrets(obj: Any) -> Any:
    """Remove echoed API keys (the usage endpoint returns the key)."""
    if isinstance(obj, dict):
        return {
            k: (
                "<redacted>"
                if k.lower() in ("apikey", "api_key", "x-api-key")
                else redact_secrets(v)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_secrets(v) for v in obj]
    return obj


@dataclass
class LookupResult:
    operation: str
    status: int
    data: Any
    raw_text: Optional[str] = None

    @property
    def partial(self) -> bool:
        return self.status == 206


class LookupClient:
    def __init__(self, http: HttpClient) -> None:
        self.http = http

    def call(self, name: str, params: Optional[Mapping[str, Any]] = None) -> LookupResult:
        op = get_operation(name)
        merged = dict(params or {})
        query, body = op.build(merged)
        fmt = query.get("format", "json")
        timeout = self.http.timeout
        self.http.timeout = max(timeout, op.min_timeout)
        try:
            resp = self.http.request(
                op.method,
                op.path,
                query,
                json_body=body,
                accept="application/xml" if fmt == "xml" else "application/json",
                ok_statuses=SUCCESS_STATUSES,
                context=op.name,
            )
        finally:
            self.http.timeout = timeout
        text = resp.body.decode("utf-8", "replace")
        if fmt == "xml":
            return LookupResult(op.name, resp.status, None, raw_text=text)
        try:
            data = json.loads(text) if text.strip() else {}
        except (ValueError, RecursionError):
            raise ResponseFormatError(
                f"{op.name}: response is not JSON (HTTP {resp.status})", http_status=resp.status
            ) from None
        return LookupResult(op.name, resp.status, redact_secrets(data))


def describe_operations() -> List[Dict[str, Any]]:
    """Catalog as plain data, for `whoisfreaks lookup list`."""
    out = []
    for op in OPERATIONS.values():
        out.append(
            {
                "name": op.name,
                "title": op.title,
                "method": op.method,
                "path": op.path,
                "credits": op.credits,
                "parameters": [
                    {
                        "name": p.name,
                        "type": p.kind,
                        "required": p.required,
                        "in": p.location,
                        **({"choices": list(p.choices)} if p.choices else {}),
                        **({"min": p.minimum} if p.minimum is not None else {}),
                        **({"max": p.maximum} if p.maximum is not None else {}),
                        **({"max_items": p.max_items} if p.max_items else {}),
                        **({"min_length": p.min_length} if p.min_length is not None else {}),
                        **({"max_length": p.max_length} if p.max_length is not None else {}),
                        **({"format": p.pattern} if p.pattern else {}),
                        **({"max_wildcards": p.max_wildcards} if p.max_wildcards else {}),
                        "help": p.help,
                    }
                    for p in op.params
                ],
                "exactly_one_of": [list(g) for g in op.exactly_one_of],
                "at_least_one_of": [list(g) for g in op.at_least_one_of],
            }
        )
    return out
