"""Compact, rule friendly summaries of lookup responses.

analysisd accepts one event of at most 64 KB, and Wazuh rules cannot compare
numbers, so each summary keeps the fields an analyst or a rule needs and adds
a few derived flags (for example `newly_registered` from the WHOIS create
date). Values are kept exactly as WhoisFreaks returns them; redacted WHOIS
fields such as "REDACTED FOR PRIVACY" stay redacted.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Callable, Dict, List, Optional

LIST_LIMIT = 20


def _get(obj: Any, *path: str, default: Any = None) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return default
        obj = obj.get(key)
        if obj is None:
            return default
    return obj


def _items(value: Any) -> List[Any]:
    """Values as a list. The API may send a list, a single value or nothing;
    a lone string must stay one value, not become a list of characters."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, (str, bytes, int, float, bool, dict)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _texts(values: Any) -> List[str]:
    """The non-empty strings in a value, for min and max over dates."""
    return [v for v in _items(values) if isinstance(v, str) and v]


def _dict(value: Any) -> Dict[str, Any]:
    """The value when it is an object, else an empty one."""
    return value if isinstance(value, dict) else {}


def _join(values: Any, limit: int = LIST_LIMIT) -> str:
    seen: List[str] = []
    for v in _items(values):
        if v is None:
            continue
        text = str(v).strip()
        if text and text not in seen:
            seen.append(text)
        if len(seen) >= limit:
            break
    return ", ".join(seen)


def _parse_day(value: Any) -> Optional[date]:
    if not isinstance(value, str) or len(value) < 10:
        return None
    try:
        return datetime.strptime(value[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _prune(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def _bool(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "true" if value else "false"
    return None


class Thresholds:
    def __init__(
        self,
        newly_registered_days: int = 30,
        ip_high: int = 75,
        ip_medium: int = 40,
        today: Optional[date] = None,
    ) -> None:
        self.newly_registered_days = newly_registered_days
        self.ip_high = ip_high
        self.ip_medium = ip_medium
        self.today = today or date.today()


def _whois_age(create_date: Any, t: Thresholds) -> Dict[str, Any]:
    created = _parse_day(create_date)
    age = (t.today - created).days if created else None
    return {
        "domain_age_days": age,
        "newly_registered": None if age is None else _bool(age <= t.newly_registered_days),
    }


def _ssl_days(valid_from: Any, valid_to: Any, t: Thresholds) -> Dict[str, Any]:
    end, start = _parse_day(valid_to), _parse_day(valid_from)
    return {
        "days_to_expiry": (end - t.today).days if end else None,
        "cert_age_days": (t.today - start).days if start else None,
        "expired": _bool(end < t.today) if end else None,
    }


def refresh(operation: str, summary: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    """Recompute the fields that depend on today's date (for cached summaries).

    A summary cached for days would otherwise keep yesterday's age, and a
    domain would stay "newly registered" for as long as the cache lasts.
    """
    if operation == "whois":
        summary.update(_whois_age(summary.get("create_date"), t))
    elif operation == "ssl":
        summary.update(_ssl_days(summary.get("valid_from"), summary.get("valid_to"), t))
    else:
        return summary
    return _prune(summary)


def whois(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    # Thin registries answer with the registry's record only: fall back to it.
    registry = _dict(data.get("registry_data"))
    create = data.get("create_date") or registry.get("create_date")
    registrar = _dict(data.get("domain_registrar")) or _dict(registry.get("domain_registrar"))
    registrant = _dict(data.get("registrant_contact"))
    return _prune(
        {
            "domain_registered": data.get("domain_registered"),
            "create_date": create,
            "update_date": data.get("update_date") or registry.get("update_date"),
            "expiry_date": data.get("expiry_date") or registry.get("expiry_date"),
            **_whois_age(create, t),
            "registrar": registrar.get("registrar_name"),
            "registrar_iana_id": registrar.get("iana_id"),
            "registrant_company": registrant.get("company"),
            "registrant_country": registrant.get("country_name") or registrant.get("country_code"),
            "name_servers": _join(_items(data.get("name_servers"))),
            "domain_status": _join(_items(data.get("domain_status"))),
            "abuse_email": _get(data, "abuse_contact", "email_address"),
            "whois_server": data.get("whois_server"),
        }
    )


def whois_history(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    records = _items(data.get("whois_domains_historical") or data.get("whois_records"))
    creates = [r.get("create_date") for r in records if isinstance(r, dict)]
    registrars = [
        _get(r, "domain_registrar", "registrar_name") for r in records if isinstance(r, dict)
    ]
    return _prune(
        {
            "total_records": data.get("total_records") or len(records),
            "first_create_date": min(_texts(creates), default=None),
            "registrars_seen": _join(registrars),
        }
    )


def _record_value(rec: Dict[str, Any]) -> Any:
    """The useful part of one DNS record, whatever its type."""
    value = rec.get("address") or rec.get("target") or rec.get("singleName")
    if value is None and rec.get("strings"):
        value = " ".join(str(s) for s in _items(rec["strings"]))
    if value is None and rec.get("host"):  # SOA: primary server and mailbox
        value = " ".join(str(v) for v in (rec.get("host"), rec.get("admin")) if v)
    return value


def dns(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    by_type: Dict[str, List[str]] = {}
    for rec in _items(data.get("dnsRecords")):
        if not isinstance(rec, dict):
            continue
        kind = str(rec.get("dnsType") or "").upper()
        value = _record_value(rec)
        if kind and value:
            by_type.setdefault(kind.lower(), []).append(value)
    out = {"domain_registered": _bool(data.get("domainRegistered"))}
    for kind, values in by_type.items():
        out[kind] = _join(values)
    return _prune(out)


def dns_history(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    snaps = _items(data.get("historicalDnsRecords"))
    addresses = []
    seen: List[Any] = []
    for s in snaps:
        if not isinstance(s, dict):
            continue
        seen.append(s.get("queryTime") or s.get("firstSeen"))
        for rec in _items(s.get("dnsRecords")):
            if isinstance(rec, dict):
                addresses.append(_record_value(rec))
    days = _texts(seen)
    return _prune(
        {
            "total_records": data.get("totalRecords"),
            "total_pages": data.get("totalPages"),
            "first_seen": min(days) if days else None,
            "last_seen": max(days) if days else None,
            "values_seen": _join(addresses),
        }
    )


def reverse_dns(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    recs = _items(data.get("reverseDnsRecords"))
    return _prune(
        {
            "total_records": data.get("totalRecords"),
            "total_pages": data.get("totalPages"),
            "domains": _join(r.get("domainName") for r in recs if isinstance(r, dict)),
        }
    )


def domain_reputation(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    risk = _dict(data.get("risk_category"))
    dga = _dict(data.get("dga_score"))
    trust = _dict(data.get("trust_signals"))
    ind = _dict(trust.get("indicators"))
    intel = _dict(data.get("intelligence"))
    why = _items(_get(data, "evidence_summary", "why_flagged"))
    verdict = risk.get("verdict")
    return _prune(
        {
            "verdict": verdict.lower() if isinstance(verdict, str) and verdict else None,
            "severity": risk.get("severity"),
            "confidence": risk.get("confidence"),
            "primary_threat": risk.get("primary_threat"),
            "threat_types": _join(_items(risk.get("threat_types"))),
            "dga_score": dga.get("score"),
            "is_dga": _bool(dga.get("is_dga")),
            "trust_score": trust.get("trust_score"),
            "trust_band": trust.get("trust_band"),
            "is_newly_registered": _bool(ind.get("is_newly_registered")),
            "domain_age_days": ind.get("domain_age_days"),
            "registrar": ind.get("registrar"),
            "recommended_action": intel.get("recommended_action"),
            "feed_tags": _join(_items(intel.get("feed_tags"))),
            "why_flagged": _join((w if isinstance(w, str) else str(w) for w in why), limit=5),
        }
    )


def ssl(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    certs = [c for c in _items(data.get("sslCertificates")) if isinstance(c, dict)]
    # The end-user certificate comes first, but say so only when it says so.
    leaf = next(
        (c for c in certs if str(c.get("chainOrder", "")).lower() == "end-user"),
        certs[0] if certs else {},
    )
    subject = _dict(leaf.get("subject"))
    issuer = _dict(leaf.get("issuer"))
    return _prune(
        {
            "subject_cn": subject.get("commonName"),
            "issuer_cn": issuer.get("commonName"),
            "issuer_org": issuer.get("organization"),
            "valid_from": leaf.get("validityStartDate"),
            "valid_to": leaf.get("validityEndDate"),
            **_ssl_days(leaf.get("validityStartDate"), leaf.get("validityEndDate"), t),
            "self_signed": _bool(bool(subject) and subject == issuer) if subject else None,
            "chain_length": len(certs) or None,
        }
    )


def subdomains(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    subs = _items(data.get("subdomains"))
    names = [s.get("subdomain") if isinstance(s, dict) else s for s in subs]
    return _prune(
        {
            "total_records": data.get("total_records") or data.get("totalRecords"),
            "subdomains": _join(names),
        }
    )


def domain_availability(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    # With sug=true the answer is a list: the queried domain, then suggestions.
    items = [i for i in _items(data.get("domain_available_response")) if isinstance(i, dict)]
    asked = data.get("domain")
    own = next((i for i in items if asked and i.get("domain") == asked), None)
    if own is None and items:
        own = items[0]
    others = [i.get("domain") for i in items if i is not own and i.get("availability") is True]
    available = own.get("availability") if own is not None else data.get("availability")
    return _prune(
        {
            "availability": _bool(available) if isinstance(available, bool) else available,
            "message": data.get("message"),
            "suggestions_available": _join(others, limit=5),
        }
    )


def ip_security(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    sec = _dict(data.get("security"))
    score = sec.get("threat_score")
    risk = None
    if isinstance(score, (int, float)):
        risk = "high" if score >= t.ip_high else "medium" if score >= t.ip_medium else "low"
    flags = (
        "is_tor",
        "is_proxy",
        "is_vpn",
        "is_residential_proxy",
        "is_relay",
        "is_anonymous",
        "is_known_attacker",
        "is_bot",
        "is_spam",
        "is_cloud_provider",
        "is_corporate_gateway",
    )
    out: Dict[str, Any] = {"threat_score": score, "risk": risk}
    for f in flags:
        out[f] = _bool(sec.get(f))
    out.update(
        {
            "vpn_providers": _join(_items(sec.get("vpn_provider_names"))),
            "proxy_providers": _join(_items(sec.get("proxy_provider_names"))),
            "cloud_provider": sec.get("cloud_provider_name"),
            "country": _get(data, "location", "country_code2"),
            "asn": _get(data, "asn", "as_number"),
            "as_org": _get(data, "asn", "organization"),
        }
    )
    return _prune(out)


def ip_geolocation(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    loc = _dict(data.get("location"))
    net = _dict(data.get("network"))
    return _prune(
        {
            "country": loc.get("country_code2"),
            "country_name": loc.get("country_name"),
            "city": loc.get("city"),
            "asn": _get(net, "asn", "as_number"),
            "as_org": _get(net, "asn", "organization"),
            "company": _get(net, "company", "name"),
            "connection_type": net.get("connection_type"),
        }
    )


def ip_whois(data: Dict[str, Any], t: Thresholds) -> Dict[str, Any]:
    nets = _items(data.get("inet_nums"))
    first = nets[0] if nets and isinstance(nets[0], dict) else {}
    org = _dict(data.get("organization"))
    abuse = _items(data.get("abuse_contacts"))
    emails: List[str] = []
    for a in abuse:
        if isinstance(a, dict):
            emails.extend(_items(a.get("email")))
    return _prune(
        {
            "net_name": first.get("net_name"),
            "cidr": _join(_items(first.get("cidr"))),
            "range": (
                f"{first.get('start_ip')} - {first.get('end_ip')}"
                if first.get("start_ip")
                else None
            ),
            "organization": org.get("name") or first.get("organization"),
            "country": org.get("addressCountry") or _join(_items(org.get("country"))),
            "abuse_email": _join(emails, limit=3),
            "whois_server": data.get("whois_server"),
        }
    )


SUMMARIZERS: Dict[str, Callable[[Dict[str, Any], Thresholds], Dict[str, Any]]] = {
    "whois": whois,
    "whois_history": whois_history,
    "dns": dns,
    "dns_history": dns_history,
    "reverse_dns": reverse_dns,
    "domain_reputation": domain_reputation,
    "ssl": ssl,
    "subdomains": subdomains,
    "domain_availability": domain_availability,
    "ip_security": ip_security,
    "ip_geolocation": ip_geolocation,
    "ip_whois": ip_whois,
}


def summarize(operation: str, data: Any, thresholds: Optional[Thresholds] = None) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    fn = SUMMARIZERS.get(operation)
    if fn is None:
        return {}
    return fn(data, thresholds or Thresholds())
