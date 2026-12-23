# whatoblock-Wazuh Integration

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing whatoblock IP Intelligence](#installing-whatoblock-ip-intelligence)
    * [Initial whatoblock IP Intelligence Configuration](#initial-whatoblock-ip-intelligence-configuration)
    * [Installing Wazuh (if applicable)](#installing-wazuh-if-applicable)
    * [Initial Wazuh Configuration (if applicable)](#initial-wazuh-configuration-if-applicable)
    * [Using the Integration Files](#using-the-integration-files)
    * [Upgrade from 1.0.0](#upgrade-from-100)
    * [Uninstall](#uninstall)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)

---

### Introduction

Wazuh 5.0 companion to `whatoblock_wazuh_v4.14`. It checks the source addresses of Wazuh 5 findings
against the [whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and turns
the verdict into findings of its own: `malicious`, `suspicious`, `known_service` (crawlers, resolvers,
scanner projects and other known services, likely noise) or `not_seen`.

Wazuh 5.0 removed what the 4.x integration is built on: integratord, the XML rules, CDB lists and
`/var/ossec` on the manager. The engine only decodes, and the indexer turns events into findings with Sigma
rules. `whatoblock-wazuh5.py` works with those parts:

* **`install`** loads a custom integration named `whatoblock` into the Content Manager of the Wazuh indexer:
  a decoder, four rules by verdict and a detector that runs them. It promotes them from the draft space
  through test to custom, the path Wazuh gives for custom content. **`uninstall`** removes all of it again.
* **`enrich`, per finding.** Every minute it reads the source addresses of new findings from
  `wazuh-findings-v5-*`, looks up the public ones in batches and appends one JSON line per lookup to
  `/var/log/whatoblock/verdicts.ndjson`. A Wazuh agent reads the file, the decoder turns each line into an
  event, and the rules turn it into a finding by verdict. Each address costs one lookup an hour at most.
* **`rules`, in batches.** Every hour it looks up the source addresses of new findings in the same way and
  keeps the listed ones in Sigma rules, one list per verdict. The rules raise a finding for every later
  event from a listed address, of any integration. No lookup per event, but a new address is listed only
  after the next run.

Use one of `enrich` and `rules`, not both.

---

### Prerequisites

* Wazuh 5.0. Tested with Wazuh 5.0.0, the current release (wazuh-docker, single node), and a Wazuh 5.0.0
  agent, with both timers running under systemd 257 and Python 3.13 on Debian 13.
* Python 3.9 or later with `requests` 2.28 or later and `PyYAML` 5.4 or later, on a host that reaches the
  Wazuh indexer on port 9200 and `api.whatoblock.com` over HTTPS. For `enrich` that host also runs a Wazuh 5
  agent.
* For `install`, `rules` and `uninstall`: the indexer `admin` account, or another one allowed to write content through
  the Content Manager, promote it and manage detectors.
* For `enrich`: an indexer account that may read `wazuh-findings-v5-*` and nothing else.
* A whatoblock API key. A free account on [whatoblock.com](https://whatoblock.com) includes 25 lookups a
  day, enough to try the integration. Every address looked up counts as one lookup, also when it is
  `not_seen`.

---

### Installation and Configuration

#### Installing whatoblock IP Intelligence

Nothing to install. The API is a hosted service at `https://api.whatoblock.com`.

#### Initial whatoblock IP Intelligence Configuration

Create an account on [whatoblock.com](https://whatoblock.com) and copy an API key from your profile. On
the host that runs the lookups, put it in a file only root can read:

```sh
install -d -m 700 /etc/whatoblock
install -m 600 /dev/null /etc/whatoblock/api-key
vi /etc/whatoblock/api-key
```

#### Installing Wazuh (if applicable)

A standard Wazuh 5.0 installation is assumed. See the
[Wazuh 5.0 installation guide](https://documentation.wazuh.com/5.0/installation-guide/index.html). For
`enrich`, a Wazuh 5 agent runs on the host that runs the lookups.

#### Initial Wazuh Configuration (if applicable)

Copy the authority of the indexer certificate to `/etc/whatoblock/indexer-ca.pem` on the host that runs the
lookups. With wazuh-docker it is `config/root-ca/certs/root-ca.pem` of the deployment directory.

For `enrich`, create the read only account for the findings, for example in the dashboard's Dev Tools:

```text
PUT _plugins/_security/api/roles/whatoblock_findings_read
{"index_permissions": [{"index_patterns": ["wazuh-findings-v5-*"], "allowed_actions": ["read"]}]}

PUT _plugins/_security/api/internalusers/whatoblock
{"password": "a-long-random-password", "backend_roles": []}

PUT _plugins/_security/api/rolesmapping/whatoblock_findings_read
{"users": ["whatoblock"]}
```

#### Using the Integration Files

| File | Purpose |
|---|---|
| `whatoblock-wazuh5.py` | `install`, `enrich`, `rules` and `uninstall` |
| `ruleset/integration.yml`, `ruleset/decoders/decoder_whatoblock_0.yml`, `ruleset/rules/*.yml` | The integration, decoder and rules that `install` loads into the Content Manager. Each rule file is named after the 4.14 rule of the same verdict, such as `rule_101301_malicious.yml` |
| `agent-localfile.xml` | The `<localfile>` block for the agent that reads the verdicts |
| `systemd/` | Services and timers for `enrich` (every minute) and `rules` (every hour) |
| `logrotate-whatoblock-wazuh5` | Rotation of `/var/log/whatoblock/verdicts.ndjson` |
| `sample_logs.txt` | Verdict lines for the Content Manager logtest |

Install the script on the host that runs the lookups:

```sh
apt install python3-requests python3-yaml
install -m 755 whatoblock-wazuh5.py /usr/local/bin/whatoblock-wazuh5
```

**Load the integration.** Run `install` once from this folder, which holds `ruleset/`, with the indexer
`admin` account:

```sh
export WAZUH_INDEXER_USERNAME=admin
read -rs WAZUH_INDEXER_PASSWORD && export WAZUH_INDEXER_PASSWORD
python3 whatoblock-wazuh5.py install --content ruleset --indexer https://wazuh-indexer.example.org:9200 --ca-file /etc/whatoblock/indexer-ca.pem
```

It prints the ids it created, such as
`{"integration": "9a73bc03-...", "decoder": "378f2207-...", "detector": "jpzvhKIBZksLqFNC23r6"}`. Running it
again updates the decoder, the rules and the detector, and keeps the schedule, the state and the triggers
you gave the detector.

`install` sets `decoder/whatoblock/0` as the root decoder of the custom space. If the draft policy already
has another root decoder, it stops and changes nothing. Make `decoder/whatoblock/0` a child of your root
decoder in that case.

The manager fetches the custom space from the indexer every two minutes (`analysisd.cm_sync_interval`).
Wait for `Successfully synchronized space 'custom'` in `/var/wazuh-manager/logs/wazuh-manager.log` before
you start `enrich`: lines that arrive earlier are not decoded and are lost.

**Per finding: enrich.**

1. Put the login of the read only account in `/etc/whatoblock/wazuh5-enrich.env`, mode 600:

   ```text
   WAZUH_INDEXER_USERNAME=whatoblock
   WAZUH_INDEXER_PASSWORD=a-long-random-password
   ```

2. Add the `<localfile>` block of `agent-localfile.xml` to `/var/ossec/etc/ossec.conf` of the agent on this
   host and restart the agent. Do this before the timer starts: an agent that gets the block when the file
   already exists reads only the lines written after its restart.

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/whatoblock/verdicts.ndjson</location>
   </localfile>
   ```

3. Install the units, set your indexer address in `ExecStart` of the service, and start the timer:

   ```sh
   install -d -m 750 /var/log/whatoblock
   install -m 644 systemd/whatoblock-wazuh5-enrich.service systemd/whatoblock-wazuh5-enrich.timer /etc/systemd/system/
   install -m 644 logrotate-whatoblock-wazuh5 /etc/logrotate.d/whatoblock-wazuh5
   systemctl daemon-reload
   systemctl enable --now whatoblock-wazuh5-enrich.timer
   ```

**In batches: rules.**

1. Put the `admin` login, or that of another account allowed to promote content and manage detectors, in
   `/etc/whatoblock/wazuh5-rules.env`, mode 600, as above.
2. Install the units, set your indexer address in `ExecStart`, and start the timer:

   ```sh
   install -m 644 systemd/whatoblock-wazuh5-rules.service systemd/whatoblock-wazuh5-rules.timer /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now whatoblock-wazuh5-rules.timer
   ```

| Option | Default | Meaning |
|---|---|---|
| `--indexer URL` | `https://localhost:9200` | The Wazuh indexer |
| `--ca-file PATH` | system authorities | Authority of the indexer certificate |
| `--field FIELD` | `source.ip` | Address field of the findings, repeat for more |
| `--min-level LEVEL` | `low` | Look up the addresses of findings of this level and above |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |
| `--api-url URL` | `https://api.whatoblock.com` | The API address, https only (plain http only for a local stand in on localhost) |
| `--file PATH` | | `rules` only: also look up the addresses in this file, one per line |
| `--output PATH` | `/var/log/whatoblock/verdicts.ndjson` | `enrich` only: where the lines go |
| `--api-key-file`, `--state` | `/etc/whatoblock/api-key`, `/var/lib/whatoblock-wazuh5/COMMAND.json` | Where the files are |
| `--content PATH` | `content` next to the script | `install` only: the folder with `integration.yml`, `decoders/decoder_whatoblock_0.yml` and `rules/`. Here it is `ruleset` |

#### Upgrade from 1.0.0

Install the new `whatoblock-wazuh5.py` in place of the old one and run `install` again from this folder,
as above. It updates the decoder and the rules in place, keeps the ids, the detector settings and the state
files, and promotes the changes. The decoder file moved to `ruleset/decoders/decoder_whatoblock_0.yml`.

#### Uninstall

1. Stop the timers and remove the units. systemctl names a timer you never installed as not loaded,
   and stops the other one all the same:

   ```sh
   systemctl disable --now whatoblock-wazuh5-enrich.timer whatoblock-wazuh5-rules.timer
   rm -f /etc/systemd/system/whatoblock-wazuh5-* /etc/logrotate.d/whatoblock-wazuh5
   systemctl daemon-reload
   ```

2. Remove the detector, the rules (the list rules of `rules` too), the decoder and the integration from the
   Content Manager, with the account used for `install`:

   ```sh
   python3 whatoblock-wazuh5.py uninstall --indexer https://wazuh-indexer.example.org:9200 --ca-file /etc/whatoblock/indexer-ca.pem
   ```

   It clears the root decoder of the custom space when it is `decoder/whatoblock/0`, and promotes the
   removal to test and custom. The manager drops the custom space at its next synchronization. Running it
   again changes nothing.

3. Remove the `<localfile>` block from the agent and restart it, then remove the files and the indexer
   account:

   ```sh
   rm -rf /usr/local/bin/whatoblock-wazuh5 /etc/whatoblock /var/lib/whatoblock-wazuh5 /var/log/whatoblock
   ```

   and `DELETE _plugins/_security/api/internalusers/whatoblock` with its role and role mapping.

---

### Integration Steps

**enrich.** Each run reads the findings stamped since ten minutes before the end of the last run, because
findings carry the time of their event and are written a minute or two after it. It looks up the public
addresses in `source.ip` that were not looked up in the last hour (`POST /v1/ip`, batches of 50 sent a
little over a second apart) and writes one line per address. Addresses that are not globally routable
are not looked up, judged by the same table as the API: private, shared, loopback, link local,
multicast, reserved, benchmarking and documentation ranges, and IPv6 outside `2000::/3`. An IPv4 address
written as IPv6 (`::ffff:192.0.2.1`) is looked up as IPv4, and so is the IPv4 address inside a NAT64
(`64:ff9b::/96`), 6to4 (`2002::/16`) or Teredo (`2001::/32`) address. All spellings of one address
share one lookup an hour. An address with a zone (`fe80::1%eth0`) is skipped, as the API refuses it.
A rate limit or a 502, 503 or 504 answer is tried twice more after its `Retry-After` (up to 60
seconds), and a batch that still fails leaves its addresses and the rest as not checked for the next run.
A batch refused as too large (413) is split in half and sent again, down to single addresses.
Redirects are never followed, so the key goes to the API host only: a 3xx answer is an error such as
`http_301`. A line looks like this:

```text
{"whatoblock":{"message":"203.0.113.96 is malicious until 2027-01-05T02:00:00Z: c2_server, malicious_behaviour, scanning","lookup":"ok","ip":"203.0.113.96","verdict":"malicious",...}}
```

The agent sends the line to the manager, `decoder/whatoblock/0` maps it, and the `whatoblock` detector
turns it into a finding:

| Verdict | Finding | Level |
|---|---|---|
| malicious, while its `valid_until` lies ahead | `whatoblock: malicious address 203.0.113.96` | high |
| suspicious, while its `valid_until` lies ahead | `whatoblock: suspicious address 203.0.113.64` | medium |
| known_service | `whatoblock: known service 198.51.100.11` | informational |
| not_seen | none, the event is kept | |
| the lookup failed | `whatoblock: address 203.0.113.64 not checked` | low |

Answers come from the latest snapshot of the API, so a fresh answer's `valid_until` can have passed
already. A malicious or suspicious answer whose `valid_until` has passed gets the tag `whatoblock:expired`
and no finding, as the `rules` lists drop it. A
failed lookup is written once, and the address is tried again on every run for a day, so an outage never
makes an address look clean. An answer that is not what the API sends is written as not checked
(`bad_response`) and asked for again only when a finding names it an hour later or more. The findings go to `wazuh-findings-v5-security` and their event to
`wazuh-events-v5-security`, with:

| Field | Holds |
|---|---|
| `message` | `203.0.113.96 is malicious until 2027-01-05T02:00:00Z: c2_server, malicious_behaviour, scanning` |
| `tags` | `whatoblock`, and `whatoblock:<verdict>`, `whatoblock:not_checked` or `whatoblock:expired` |
| `threat.indicator.ip`, `related.ip` | the address |
| `threat.indicator.type` | `ipv4-addr` or `ipv6-addr` |
| `threat.indicator.description` | the reasons, such as `c2_server, malicious_behaviour, scanning` |
| `threat.indicator.first_seen`, `threat.indicator.last_seen` | from the answer |
| `threat.indicator.geo.country_iso_code`, `threat.indicator.as.number`, `threat.indicator.as.organization.name` | from the answer |
| `threat.indicator.reference` | the evidence page |
| `threat.indicator.provider`, `threat.feed.name` | `whatoblock.com`, `whatoblock` |
| `event.kind`, `event.category`, `event.type`, `event.action` | `enrichment`, `threat`, `indicator`, `ip-lookup` |
| `event.outcome`, `event.reason` | `success`, or `failure` and the error code |
| `event.original` | the whole line: verdict, score, reasons, earlier_reasons, valid_until, shared_exit, usage, tags |

**rules.** Each run looks up the addresses of new findings that were not looked up in the last hour, writes
the list rules into the draft space, promotes only its own changes to test and custom, and points the
detector at them. A run that changes no list promotes nothing.

| Verdict | Listed | Finding on each event from the address | Level |
|---|---|---|---|
| malicious | until its `valid_until` | `whatoblock list: malicious source 203.0.113.96` | high |
| suspicious | while its `valid_until` lies ahead | `whatoblock list: suspicious source 203.0.113.64` | medium |
| known_service | for a day after the lookup | `whatoblock list: known service 198.51.100.11` | informational |
| not_seen | no | none | |
| not checked | the earlier entry stays and the next run tries again. After `bad_response` the address is asked for again only when a finding or `--file` names it an hour later or more | | |

The list rules match `source.ip` of the events in every `wazuh-events-v5-*` data stream but unclassified.

Limits to know:

* Findings cannot be changed or lowered. A known_service verdict adds an informational finding next to the
  finding it explains, it does not quiet it as the 4.x integration does.
* A list rule holds 250 addresses at most, and longer lists take more rules (`(part 2)` and so on). Each
  rule is compiled into one query string, which the indexer refuses past 32.000 characters
  (`search.query.max_query_string_length`).
* Every list rule is evaluated for each new event of the seven event data streams. Keep `--min-level` and
  `--field` narrow when your findings hold many distinct addresses.
* Detectors run every minute or two and do not go back: events indexed while the `whatoblock` detector is
  disabled never get a finding.
* When the allowance is used up, lookups stop until it resets and every new address is written as not
  checked meanwhile.
* List rules stay in the custom space when the `rules` timer stops. A later `rules` run removes those whose
  addresses are no longer listed, `uninstall` removes them all.

---

### Integration Testing

**Decoder and rules, with the Content Manager logtest.** After `install`, send a line of `sample_logs.txt`
to the logtest of the test space, with the integration id that `install` printed:

```text
POST _plugins/_content_manager/logtest
{"integration": "<integration id>", "space": "test", "queue": 1, "location": "/var/log/whatoblock/verdicts.ndjson", "event": "<a line of sample_logs.txt>", "trace_level": "NONE"}
```

`sample_logs.txt` holds seven lines as `enrich` writes them, built from API answers recorded on 17 December
2026, with documentation addresses (RFC 5737) in place of the real ones: malicious, suspicious, suspicious
after its `valid_until`, known_service, not_seen, malicious after its `valid_until` and a failed lookup. The malicious line decodes to `tags` `whatoblock` and `whatoblock:malicious` and matches the rule
`whatoblock: malicious address {{threat.indicator.ip}}`, the failed lookup to `event.outcome` `failure` and
the rule `whatoblock: address {{threat.indicator.ip}} not checked`.

**enrich, end to end.** Trigger a finding from a public address, for example failed SSH logins on an agent,
then run the service by hand and read its summary:

```sh
systemctl start whatoblock-wazuh5-enrich.service
journalctl -u whatoblock-wazuh5-enrich -n 5
```

A run prints a summary such as
`{"looked_up": 4, "verdicts": {"malicious": 1, "suspicious": 1, "known_service": 1, "not_seen": 1}, "not_checked": 0, "errors": []}`.
Exit status 2 means some addresses were not checked (the summary lists the errors), 1 that the indexer
refused a request or could not be reached, 3 that another run of the same command was still
going. After the next run of the `whatoblock` detector the findings
appear in the dashboard: search `wazuh-findings-v5-*` for `tags:whatoblock`, or for `related.ip` with the
`source.ip` of the finding you triggered.

**rules.** `systemctl start whatoblock-wazuh5-rules.service` prints a summary such as
`{"looked_up": 4, "verdicts": {...}, "not_checked": 0, "errors": [], "listed": 4, "list_rules": 3, "rules_changed": 3}`.
The next event from a listed address raises a `whatoblock list:` finding.

Troubleshooting:

* No `whatoblock` events at all: check that the manager synchronized the custom space after `install`,
  and that the agent's `ossec.conf` holds the `<localfile>` block.
* `403` on `wazuh-findings-v5-*/_search`: the account of `enrich` lacks the read permission on the findings.
* List findings missing: look for `Query string length exceeds` in the indexer log.
* `413 batch_too_large`: `--batch-size` is above your plan's addresses per request. Batches are split until
  they fit, which takes more requests: lower `--batch-size`.

The original repository also holds offline tests (pytest, with an in memory stand in for the Content
Manager and indexer answers recorded from Wazuh 5.0.0).

---

### Sources

* [whatoblock IP Intelligence API documentation](https://whatoblock.com/documentation/ip-lookup-api)
* [Wazuh 5.0: Decoders](https://documentation.wazuh.com/5.0/user-manual/data-analysis/decoders.html)
* [Wazuh 5.0: Sigma rules](https://documentation.wazuh.com/5.0/user-manual/wazuh-indexer/wazuh-sigma-rules.html)
* [Wazuh 5.0: Detection workflow](https://documentation.wazuh.com/5.0/user-manual/data-analysis/detection-workflow.html)
* [Wazuh 5.0.0 release notes](https://github.com/wazuh/wazuh/releases/tag/v5.0.0)
* [Original repository, wazuh5 folder](https://github.com/Whatoblock-com/integrations/tree/main/wazuh5)

---

### Provenance and Maintenance

* Original source: [github.com/Whatoblock-com/integrations](https://github.com/Whatoblock-com/integrations),
  folder `wazuh5`, release v1.1.2. The files here are the same script, content and units. The content
  folder is named `ruleset` here instead of `content`, which is why `install` gets `--content ruleset`.
* Adapted by: whatoblock.
* Tested versions: Wazuh 5.0.0 manager, indexer and dashboard (wazuh-docker, single node), Wazuh 5.0.0
  agent, Python 3.13, requests and PyYAML of Debian 13, whatoblock IP Intelligence API v1.
* Maintainer: whatoblock ([ops@whatoblock.com](mailto:ops@whatoblock.com)).
* Support boundary: vendor maintained. Questions and bug reports through the issues of the original
  repository or [ops@whatoblock.com](mailto:ops@whatoblock.com). Provided as is.
* Licence: the script carries the Apache 2.0 header of the original repository. Apache 2.0 code may be
  distributed as part of this AGPL-3.0 repository.
