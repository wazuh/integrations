# Whisper-Wazuh Integration

Enrich Wazuh alerts with relationship context from the [Whisper](https://www.whisper.security)
infrastructure graph — the internet modeled as one connected graph (ASNs, prefixes, DNS, WHOIS,
threat feeds, Tor relays, TLS fingerprints).

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing Whisper](#installing-whisper)
    * [Initial Whisper Configuration](#initial-whisper-configuration)
    * [Installing Wazuh (if applicable)](#installing-wazuh-if-applicable)
    * [Initial Wazuh Configuration (if applicable)](#initial-wazuh-configuration-if-applicable)
    * [Using the Integration Files](#using-the-integration-files)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)

---

## Introduction

When a Wazuh alert carries a public IP or domain, this integration asks the Whisper graph what it
knows about that indicator and writes the answer back into Wazuh as a new, evidence-graded alert
under `data.whisper.*`: verdict (`known_bad` / `suspicious` / `known_good` / `unknown`), risk score,
threat feeds, ASN and its reputation, prefix threat and location; for domains also DNS, WHOIS, domain
age and SPF. For `suspicious` and `known_bad` indicators it adds named threat actors and ATT&CK
techniques when the graph has them. File hashes, CVE ids and JA3 fingerprints are looked up too once
you add their rule group.

The verdict comes from *evidence*: the graph's coverage answer, the threat-feed categories and
confirmed-malicious node flags. It is never copied from the raw score, and an indicator the graph has
not assessed is never `known_good`. A bundled rule maps the verdict to a Wazuh alert level.

It is a Pattern-A `integratord` custom script — stdlib-only Python on the manager's bundled
interpreter. It works **without an API key**, limited to 100 graph queries an hour and 500 a day. For
steady use we recommend a free key (2,000 an hour), see
[Initial Whisper Configuration](#initial-whisper-configuration).

> A *keyed* tier (an agent-activity log source) and an on-demand investigation CLI, plus packaged
> installers, live in the upstream project: <https://github.com/whisper-sec/whisper-wazuh>.

---

## Prerequisites

* **Wazuh Server (manager) 4.x, 4.14.12 or later recommended.** Versions before 4.14.8 let an enrolled
  agent read any file on the manager, including the Whisper key file (CVE-2026-74034). Tested on 4.14.12.
  Wazuh 5.x is not supported: see
  [the upstream notes](https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/wazuh-5.md).
* The manager's **bundled Python** (3.10 on Wazuh 4.14) — the connector is standard-library only; nothing to
  `pip install`.
* **TLS egress** from the manager to `graph.whisper.online` (the graph API).
* The **Wazuh indexer reachable** from the manager, to install the field-type template.
* **An API key is optional.** Without one the graph answers 100 queries an hour and 500 a day, which is
  about 16 to 20 domains or 25 to 33 IPs an hour. A burst of new addresses in the watched logs is enough to
  use that up, so a free key is recommended for steady use. (The
  upstream *keyed* features always need one; see [Sources](#sources).)

---

## Installation and Configuration

### Installing Whisper

Nothing to install — Whisper is a hosted service. The connector queries the graph at
`https://graph.whisper.online`; you only need TLS egress to it from the manager (see
[Prerequisites](#prerequisites)).

### Initial Whisper Configuration

None is needed to start. For steady use, create a free API key on the
[API keys page](https://console.whisper.security/api-keys) and put it in a key file on the manager:

```bash
install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/whisper.key
head -n 1 /path/to/your-whisper-key.txt > /var/ossec/etc/whisper.key
```

The connector reads the file on every run, so no restart is needed. On a containerized manager, set the
`WHISPER_API_KEY` environment variable instead. Do not put the key in `ossec.conf`: it would show up in
the process list. The key is only sent over HTTPS: with a plain `http://` address in the `api_url` option
the connector stops with `error class=auth`, unless the address is the manager itself.

| | Queries an hour | Queries a day |
|---|---|---|
| No key | 100, one at a time | 500 |
| Free key | 2,000 | 20,000 |

A domain costs at most 6 queries, an IP at most 4, and a file hash, CVE or JA3 costs 1. When the limit is
used up, `integrations.log` gets a line with `error class=rate-limit`, even with debug off, and new
alerts are not enriched until the limit resets. WHOIS contact data (registrant, email, phone) is not
included without a key or on the Free plan; the alert then leaves those fields out and says so in
`data.whisper.unmapped_summary`.

### Installing Wazuh (if applicable)

A standard Wazuh installation is assumed. See the official
[Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html).

### Initial Wazuh Configuration (if applicable)

No special configuration is required beyond a standard manager.

### Using the Integration Files

This integration ships five files:

| File | Destination | Perms |
|---|---|---|
| `custom-whisper` (shell wrapper) | `/var/ossec/integrations/` | 750 `root:wazuh` |
| `custom-whisper.py` (connector) | `/var/ossec/integrations/` | 750 `root:wazuh` |
| `whisper_client.py` (shared HTTP/TLS client — imported by the connector) | `/var/ossec/integrations/` | 640 `root:wazuh` |
| `whisper_rules.xml` | `/var/ossec/etc/rules/` | 660 `root:wazuh` |
| `whisper-template.json` (indexer field types) | PUT to the indexer | — |

**1. Scripts** (the connector imports `whisper_client.py`, so all three go together):

```bash
cp custom-whisper custom-whisper.py whisper_client.py /var/ossec/integrations/
chown root:wazuh /var/ossec/integrations/custom-whisper /var/ossec/integrations/custom-whisper.py /var/ossec/integrations/whisper_client.py
chmod 750 /var/ossec/integrations/custom-whisper /var/ossec/integrations/custom-whisper.py
chmod 640 /var/ossec/integrations/whisper_client.py
```

**2. Rules:**

```bash
cp whisper_rules.xml /var/ossec/etc/rules/
chown root:wazuh /var/ossec/etc/rules/whisper_rules.xml && chmod 660 /var/ossec/etc/rules/whisper_rules.xml
```

**3. Indexer field types** (analysisd stringifies every value; the template coerces `data.whisper.*`
numbers/booleans back so range queries work):

```bash
# curl asks for the password; the CA is the one that signed the indexer's certificate
curl --cacert /path/to/root-ca.pem -u <indexer-user> -XPUT "https://<indexer>:9200/_template/whisper" \
  -H 'Content-Type: application/json' -d @whisper-template.json
```

**4. Register the integration** in the manager's `/var/ossec/etc/ossec.conf`. Leave out
**`<api_key>`**, also when you use a key: the key file above is the place for it. `<name>` must match
the shell wrapper:

```xml
<integration>
  <name>custom-whisper</name>
  <group>sshd</group>          <!-- the rule groups whose alerts get enriched -->
  <alert_format>json</alert_format>
</integration>
```

`<group>` (or `<rule_id>`) is your cost/noise dial: every matching alert that carries a public IP or
domain becomes one graph lookup (deduped by a small cache). Start narrow (e.g. `sshd`) and widen
deliberately. Never point it at a group the enrichment alerts themselves carry (any group that starts
with `whisper`).

Three more rule groups turn on more indicator types:

| Group | Looked up | Alert field | Cost |
|---|---|---|---|
| `syscheck` | SHA-256 of an added or changed file | `syscheck.sha256_after` | 1 query per distinct hash, per agent, per hour |
| `vulnerability-detector` | CVE id (not for `Solved` alerts) | `data.vulnerability.cve` | 1 query per distinct CVE, per agent, per hour |
| `suricata` | JA3 of a TLS client | `data.tls.ja3.hash` | 1 query per distinct JA3, per agent, per hour, plus the alert's IPs and domains |

File integrity can be expensive: a package upgrade changes hundreds of files at once. On a busy manager
use a key, and match `<rule_id>554</rule_id>` (file added) instead of the whole `syscheck` group. Filters
inside one block must all match, so give the rule id an `<integration>` block of its own.

The callout is synchronous (integratord runs one alert at a time), so the connector keeps a
wall-clock budget per invocation and never lets a slow or unreachable API stall the manager. Two
optional `<options>` knobs tune it: `deadline` (seconds per alert, default `20`; every query's
timeout and retry backoff shrink to what is left) and `max_iocs` (indicators enriched per alert,
default `5`). A third, `extra_enrichments`, turns on lookups that are off by default:
`tls_fingerprint` (1 query per IPv4), `links` (5 per domain), `variants` (registered look-alikes, 1 per
domain) and `url_lookup` (the full URL in `data.url`, 1 per URL). The last one, `exclude_domains`, lists
domains that are never sent to Whisper, each with its subdomains:

```xml
<options>{"deadline": 20, "max_iocs": 5, "extra_enrichments": ["tls_fingerprint"], "exclude_domains": ["example.com"]}</options>
```

**What is sent to Whisper:** only the indicator.

| Indicator | Sent | Not sent |
|---|---|---|
| IP | the public IP address | private, link-local, multicast, reserved and test addresses |
| Domain | the domain name, and with `variants` also look-alike names generated from it | names that can only be internal, and the domains in `exclude_domains` |
| File hash | the SHA-256 | the file, its name and its path |
| CVE | the CVE id | the package, its version and the affected host |
| JA3 | the JA3 hash | the addresses and server name of the connection |
| URL (only with `url_lookup`) | scheme, host, port and path | user name, password, path parameters such as `;jsessionid=`, query string and fragment. Nothing when the host is an internal name or excluded |

Internal names are those under `.local`, `.localhost`, `.localdomain`, `.internal`, `.intranet`,
`.private`, `.lan`, `.home`, `.corp`, `.arpa`, `.test`, `.example`, `.invalid` and `.onion`. An internal
name under a public domain, such as `fileserver.corp.example.com`, is sent unless you list the domain in
`exclude_domains`. Do that before you watch a group whose alerts carry your own names, such as Sysmon DNS
queries.

**5. Restart the manager** after these changes:

```bash
systemctl restart wazuh-manager   # or: /var/ossec/bin/wazuh-control restart
```

---

## Integration Steps

End to end, an enrichment flows like this:

1. A rule fires and the alert lands in a group your `<integration>` filter watches (e.g. `sshd`).
2. `integratord` invokes `custom-whisper` with the alert JSON.
3. The connector extracts a **public IP or domain**, a file hash, a CVE id or a JA3 from the alert
   (private / TEST-NET addresses are skipped) and queries the Whisper graph, with your key if one is set.
4. It derives an **evidence-based verdict** and writes a new alert under `data.whisper.*` back onto
   the analysisd queue, linked to the triggering alert via `source_ref`.
5. `whisper_rules.xml` renders the verdict as a Wazuh alert level, and the enrichment alert appears
   in `wazuh-alerts-*`.

The verdict → alert-level mapping (bundled rules):

| Verdict | Meaning | Rule | Level |
|---|---|---|---|
| `known_bad` | confirmed-malicious evidence (C2 / malware / phishing) | 100501 | 12 |
| `known_bad` (CRITICAL) | as above, with a critical graph level | 100505 | 14 |
| `suspicious` | the graph holds evidence against it, but nothing that confirms it (e.g. blocklists, spam) | 100502 | 7 |
| `known_good` | the graph assessed it as clean; listings about single URLs on a shared site, or outweighed by an allowlist, stay visible as evidence | 100503 | 3 |
| `unknown` | no data, or not assessed (no data does not mean safe) | 100504 | 3 |

These rules replace the verdict rule when they apply:

| Rule | Level | Fires on |
|---|---|---|
| 100506 | 7 | a TLS fingerprint seen with a named malware family (needs `tls_fingerprint`, or a Suricata JA3). A lead, not proof: unrelated software can share a fingerprint |
| 100507 | 8 | a domain registered in the last 30 days |
| 100508 | 12 | a named threat actor. No actor in the alert does **not** mean "no actor": attribution data is sparse |
| 100550 | 12 | a CVE known to be exploited |
| 100551 | 3 | a CVE rated HIGH or CRITICAL without known exploitation. Other CVEs raise no alert |

---

## Integration Testing

First enable the connector's debug log:

```bash
echo 'integrator.debug=2' >> /var/ossec/etc/local_internal_options.conf
/var/ossec/bin/wazuh-control restart
```

**Test 1 — the rules render a verdict (`wazuh-logtest`).** `wazuh-logtest` loads the ruleset from
disk, so it confirms `whisper_rules.xml` maps a verdict to the right level. The rules accept an event only
from the connector's own location, so pass it with `-l`:

```bash
# suspicious (a Tor exit) → rule 100502, level 7
printf '%s\n' '{"integration":"custom-whisper","whisper":{"ioc":"185.220.101.1","verdict":"suspicious","level":"MEDIUM"}}' | /var/ossec/bin/wazuh-logtest -l custom-whisper
#   Phase 3: id '100502'  level '7'  "Whisper: 185.220.101.1 is SUSPICIOUS (MEDIUM)"

# known_good → rule 100503 (level 3);  known_bad → rule 100501 (level 12)
```

**Test 2 — the connector enriches a live indicator (end to end).** Run the connector against a
single-alert JSON file (argv: `<alert-file> <api_key> <hook_url> debug`; leave `api_key` empty, the
connector reads the key file if there is one):

```bash
cat > /tmp/alert.json <<'JSON'
{"timestamp":"2026-01-01T00:00:00.000+0000","rule":{"id":"5710","level":5,"groups":["sshd"]},
 "agent":{"id":"000","name":"manager"},"id":"1700000000.1","full_log":"...",
 "data":{"srcip":"185.220.101.1"},"location":"/var/log/auth.log"}
JSON

/var/ossec/integrations/custom-whisper.py /tmp/alert.json '' '' debug
#   whisper: invoke ioc=185.220.101.1 type=ipv4 ...
#   whisper: api url=https://graph.whisper.online ms=...      (one line per query)
#   whisper: emit ... payload_bytes=...
```

**Check the results:**

* Connector diagnostics go to `/var/ossec/logs/integrations.log`; manager messages to
  `/var/ossec/logs/ossec.log`; the decoded enrichment event is in
  `/var/ossec/logs/archives/archives.log` when archiving is enabled.
* In the **Wazuh dashboard** (Discover → `wazuh-alerts-*`), search `data.whisper.ioc:185.220.101.1`
  — a new enrichment alert (e.g. rule 100502, *"Whisper: … is SUSPICIOUS (MEDIUM)"*) appears next to
  the original.

Private / non-global IPs are skipped by design — `grep whisper: /var/ossec/logs/integrations.log`
shows `skip reason=non-global`, and no alert is produced. A failed lookup leaves one line with
`error class=…` there, with debug off too.

---

## Sources

* **Original source:** the upstream Whisper–Wazuh project, from which this integration is packaged —
  <https://github.com/whisper-sec/whisper-wazuh> (full documentation, installers, and the keyed
  agent-activity tier).
* **Adapted by:** Whisper Security.
* **Licence:** this copy is contributed under this repository's licence (AGPL-3.0), like every other
  integration here. The upstream project is MIT-licensed.
* **Tested versions:** Wazuh **4.14.12**; the Whisper graph API (`graph.whisper.online`).
* **Maintainer:** Whisper Security (`security@whisper.security`).
* **Support boundary:** **Vendor-maintained**, best-effort via the upstream repository's issues;
  provided as-is. API keys and tiers for the keyed features: <https://www.whisper.security/pricing>.