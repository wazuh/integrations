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
    * [wazuh-docker](#wazuh-docker)
    * [Upgrade from 1.0.0](#upgrade-from-100)
    * [Uninstall](#uninstall)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)

---

### Introduction

This integration checks the source addresses of Wazuh alerts against the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and raises or lowers
alert levels by verdict: `malicious`, `suspicious`, `known_service` (crawlers, resolvers, scanner projects
and other known services, likely noise) or `not_seen`.

There are two ways to use it. Use one of them, not both.

* **Custom integration, per alert.** integratord runs `custom-whatoblock` for each alert of the groups you
  choose. It looks up the alert's source address and sends the result back to analysisd as a new event,
  which the rules of `whatoblock_rules.xml` turn into an alert by verdict. Answers arrive within seconds,
  and each address costs one lookup an hour at most.
* **CDB list, in batches.** `cdb/whatoblock-cdb.py` runs from cron, looks up the source addresses of new
  alerts in batches and writes the CDB list `etc/lists/whatoblock`. The rules of `whatoblock_cdb_rules.xml`
  match alerts against the list as they are analysed and change the level of the original alert. No API
  call per alert, but a new address is listed only after the next run.

For Wazuh 5.0 use `whatoblock_wazuh_v5.0`: Wazuh 5.0 removed integratord, the XML rules and CDB lists.

---

### Prerequisites

* A Wazuh manager 4.14. Tested with Wazuh 4.14.12 and 4.14.11 (wazuh-docker).
* Nothing to install with pip: both scripts use the Python and the `requests` package that ship with the
  manager in `/var/ossec/framework/python`.
* HTTPS from the manager to `api.whatoblock.com`.
* A whatoblock API key. A free account on [whatoblock.com](https://whatoblock.com) includes 25 lookups a
  day, enough to try the integration. Every address looked up counts as one lookup, also when it is
  `not_seen`, so choose the alerts you enrich with care.
* For `whatoblock-cdb.py --reload`: Wazuh 4.13 or later and a Wazuh server API user with a role that allows
  `manager:read` and `manager:restart` on `*:*:*`. With `manager:restart` alone the reload is refused with
  403.

---

### Installation and Configuration

#### Installing whatoblock IP Intelligence

Nothing to install. The API is a hosted service at `https://api.whatoblock.com`.

#### Initial whatoblock IP Intelligence Configuration

Create an account on [whatoblock.com](https://whatoblock.com) and copy an API key from your profile. Then
put the key in a file that only root and the wazuh group can read:

```sh
install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/whatoblock.key
vi /var/ossec/etc/whatoblock.key
```

#### Installing Wazuh (if applicable)

A standard Wazuh 4.14 installation is assumed. See the
[Wazuh installation guide](https://documentation.wazuh.com/4.14/installation-guide/index.html). With
wazuh-docker, read [wazuh-docker](#wazuh-docker) as well.

#### Initial Wazuh Configuration (if applicable)

None for the custom integration. For the CDB list, declare the list in the `<ruleset>` block of
`/var/ossec/etc/ossec.conf`:

```xml
<list>etc/lists/whatoblock</list>
```

#### Using the Integration Files

| File | Purpose |
|---|---|
| `custom-whatoblock` | Wrapper that runs `custom-whatoblock.py` with the manager's Python |
| `custom-whatoblock.py` | The custom integration, run by integratord |
| `ossec-integration.xml` | The `<integration>` block for `ossec.conf` |
| `ruleset/rules/whatoblock_rules.xml` | Rules 101300 to 101306, for the custom integration |
| `cdb/whatoblock-cdb.py` | Builds the CDB list from recent alerts |
| `ruleset/rules/whatoblock_cdb_rules.xml` | Rules 101310 to 101312, for the CDB list |
| `whatoblock.ini`, `sample_logs.txt` | Test cases for `wazuh-logtest` |

Rule ids 101300 to 101319 are kept for this integration. Run the commands below from this folder.

**Custom integration.** Install the scripts and the rules on the manager, on every node of a cluster:

```sh
install -m 750 -o root -g wazuh custom-whatoblock custom-whatoblock.py /var/ossec/integrations/
install -m 660 -o wazuh -g wazuh ruleset/rules/whatoblock_rules.xml /var/ossec/etc/rules/
```

Add the `<integration>` block of `ossec-integration.xml` to `/var/ossec/etc/ossec.conf`. The file holds it
in an `<ossec_config>` block of its own, which can go at the end of `ossec.conf` as it is:

```xml
<integration>
  <name>custom-whatoblock</name>
  <api_key>file:/var/ossec/etc/whatoblock.key</api_key>
  <group>authentication_failed,authentication_success,attack,web</group>
  <alert_format>json</alert_format>
</integration>
```

* `<api_key>` takes the key itself or `file:` and a path. integratord puts the value on the command line of
  the script, where every local user can read it, so use the file.
* `<group>`, `<level>` and `<rule_id>` choose the alerts that are looked up. Keep them narrow: an alert
  group that fires for every web request uses the allowance fast.
* `<options>` takes JSON. `fields` lists where the address is, first match wins. The default is
  `["data.srcip"]`, the field the syslog decoders fill. Suricata alerts carry `data.src_ip`:
  `<options>{"fields": ["data.srcip", "data.src_ip"]}</options>`.
* `<timeout>` is the request timeout in seconds, 10 by default.
* `<hook_url>` is not needed. When set, it replaces the API address `https://api.whatoblock.com` and must start with
  `https://` (plain http only for a local stand in on localhost).

Restart the manager with `systemctl restart wazuh-manager`.

**CDB list.** Install the builder and its rules:

```sh
install -m 750 -o root -g root cdb/whatoblock-cdb.py /usr/local/sbin/whatoblock-cdb
install -m 660 -o wazuh -g wazuh ruleset/rules/whatoblock_cdb_rules.xml /var/ossec/etc/rules/
```

`whatoblock_cdb_rules.xml` needs the list declared in `ossec.conf` (see
[Initial Wazuh Configuration](#initial-wazuh-configuration-if-applicable)): without it analysisd ignores
its rules and logs warning 7616 for each of them at every start. Run the builder once, which creates the
list, then restart the manager so analysisd loads it:

```sh
/usr/local/sbin/whatoblock-cdb
systemctl restart wazuh-manager
```

Then run it every hour with `--reload`, for example from `/etc/cron.d/whatoblock-cdb`, mode 600 because it
holds the Wazuh API password:

```text
WAZUH_API_USER=whatoblock-cdb
WAZUH_API_PASSWORD=api-user-password
20 * * * * root /usr/local/sbin/whatoblock-cdb --reload
```

| Option | Default | Meaning |
|---|---|---|
| `--field FIELD` | `data.srcip` | Address field of the alerts, repeat for more |
| `--file PATH` | | Also look up the addresses in this file, one per line |
| `--batch-size N` | `50` | Addresses per request, up to your plan's addresses per request |
| `--api-url URL` | `https://api.whatoblock.com` | The API address, https only (plain http only for a local stand in on localhost) |
| `--reload` | off | Reload the ruleset when the list changed. Needs `WAZUH_API_USER` and `WAZUH_API_PASSWORD`. `WAZUH_API_URL` defaults to `https://localhost:55000`, `WAZUH_API_CA` names the authority of the API certificate when it is not the self signed one |
| `--alerts`, `--list`, `--state`, `--api-key-file` | Wazuh paths | Where the files are |

#### wazuh-docker

The manager container writes `/var/ossec/etc/ossec.conf` again from
`config/wazuh_cluster/wazuh_manager.conf` of the deployment each time it starts. Put the `<integration>`
block, or the `<list>` line of the CDB list, into that file, then run `docker compose restart wazuh.manager`. The
rules, the key, `/var/ossec/integrations`, `/var/ossec/logs` and the lists are kept in volumes, but
`/usr/local/sbin`, `/var/ossec/var` and `/var/ossec/tmp` are not. Install the builder into
`/var/ossec/integrations/whatoblock-cdb` instead, keep its state in `/var/ossec/logs`, and run it from the
cron of the host, with the Wazuh API login in the root only file
`/etc/whatoblock/wazuh-cdb.env` (mode 600, the lines `WAZUH_API_USER=whatoblock-cdb` and
`WAZUH_API_PASSWORD=...`), so the password never shows on a command line
(`single-node-wazuh.manager-1` is the manager container of the single node deployment):

```text
20 * * * * root docker exec --env-file /etc/whatoblock/wazuh-cdb.env single-node-wazuh.manager-1 /var/ossec/integrations/whatoblock-cdb --state /var/ossec/logs/whatoblock-cdb.json --reload
```

The answer cache of `custom-whatoblock` starts empty each time the container is created again.

#### Upgrade from 1.0.0

Install the files again with the commands above, on every node, and restart the manager so analysisd
loads the new rules. Nothing changes in `ossec.conf`, and the state of the builder is kept. The answer cache starts
empty, as the manager empties `/var/ossec/tmp` when it restarts.

* The rule ids moved from 100900 to 100912 to 101300 to 101312, as 100900 to 100916 are taken by other
  integrations of this repository. Change any local rule, filter or dashboard that names the old ids.
* The list rules moved to their own file, `whatoblock_cdb_rules.xml`, so that the custom integration no
  longer logs warning 7616 at each start. With the CDB list, install that file too.
* Each alert now waits 20 seconds at most for its lookup, and failures that every alert would meet pause
  the lookups (see [Integration Steps](#integration-steps)).

#### Uninstall

1. Remove the `<integration>` block, or the `<list>etc/lists/whatoblock</list>` line, from `ossec.conf`
   and restart the manager.
2. Remove the files and the cron line:

   ```sh
   rm -f /var/ossec/integrations/custom-whatoblock /var/ossec/integrations/custom-whatoblock.py \
     /var/ossec/etc/rules/whatoblock_rules.xml /var/ossec/etc/rules/whatoblock_cdb_rules.xml \
     /var/ossec/etc/whatoblock.key \
     /var/ossec/tmp/whatoblock-cache.db /usr/local/sbin/whatoblock-cdb /etc/cron.d/whatoblock-cdb \
     /var/ossec/etc/lists/whatoblock /var/ossec/etc/lists/whatoblock.cdb \
     /var/ossec/var/whatoblock-cdb.json /var/ossec/var/whatoblock-cdb.json.lock
   ```

3. Restart the manager again, then delete the Wazuh API user `whatoblock-cdb` and its role, and the
   whatoblock API key in your account.

With wazuh-docker, remove the block or the line from `wazuh_manager.conf`, the files from the volumes
(`/var/ossec/integrations/whatoblock-cdb` and `/var/ossec/logs/whatoblock-cdb.json*` included) and the cron line and
`/etc/whatoblock/wazuh-cdb.env` from the host.

---

### Integration Steps

**Custom integration.**

1. A rule fires for an alert of one of the groups in `<group>`.
2. integratord runs `custom-whatoblock` with the alert. The script reads the address from `data.srcip` (or
   the `fields` you set) and skips alerts without an address. Addresses that are not globally routable
   are not looked up, judged by the same table as the API: private, shared, loopback, link local,
   multicast, reserved, benchmarking and documentation ranges, and IPv6 outside `2000::/3`. An IPv4
   address written as IPv6 (`::ffff:192.0.2.1`) is looked up as IPv4, and so is the IPv4 address inside
   a NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) or Teredo (`2001::/32`) address. An address with a zone
   (`fe80::1%eth0`) is skipped, as the API refuses it.
3. It looks the address up with `GET /v1/ip/<address>`, keeps the answer for up to an hour in
   `/var/ossec/tmp/whatoblock-cache.db`, and writes a new event to the analysisd queue:
   `{"integration": "whatoblock", "whatoblock": {...}}`.
4. `whatoblock_rules.xml` turns the event into an alert by verdict. The original alert stays as it was.

| Rule | Level | When |
|---|---|---|
| 101300 | 0 | every lookup result, parent of the rules below |
| 101301 | 12 | malicious, while its `valid_until` lies ahead |
| 101302 | 6 | suspicious, while its `valid_until` lies ahead |
| 101303 | 3 | malicious or suspicious after its `valid_until` has passed. Answers come from the latest snapshot of the API, so a fresh answer can be past it too. The CDB list drops such an address in the same way |
| 101304 | 2 | known_service, likely noise |
| 101305 | 2 | not_seen, which is no proof that the address is clean |
| 101306 | 3 | the lookup failed, the address was not checked |

Levels below 3, the default `log_alert_level`, are not stored as alerts. The new alert carries the result
under `data.whatoblock`: `lookup` (ok or failed), `ip`, `verdict`, `score`, `reasons`, `earlier_reasons`,
`valid_until`, `expired`, `first_seen`, `last_seen`, `shared_exit`, `country`, `asn`, `as_name`, `usage`,
`tags`, `evidence_url`, `cached`, `error` for a failure, and `source` with the id, rule and description of
the alert that was looked up. A failed lookup never makes an address look clean: it raises rule 101306,
which names the reason in `data.whatoblock.error`:

| Error | Cause | Lookups paused for |
|---|---|---|
| `unauthorized`, `forbidden` and any other 403 | The key is wrong, the account cannot use the API, or the API refuses this client | 60 seconds |
| `quota_exhausted` | The allowance is used up | until it resets (the `Retry-After` of the answer) |
| `rate_limited` | Too many requests, and the `Retry-After` is longer than 3 seconds | 10 seconds, or the `Retry-After` |
| `unavailable`, `http_5xx` and any other 5xx | The API is briefly unavailable | 30 seconds, or the `Retry-After` |
| `http_3xx` | The API answered with a redirect, which is never followed, so the key goes to the API host only | 30 seconds |
| `timeout`, `connection_failed` | No answer in time, or no connection | 30 seconds |
| `bad_response` | The answer is not the JSON the API sends, or longer than 1 MiB | 30 seconds |
| `no_api_key` | The key file is missing, empty or not readable by the wazuh group | not paused |
| `insecure_url` | `<hook_url>` is not an https address, so nothing is sent | not paused |
| `invalid_ip` and other refusals | The API refused this address only | not paused |

integratord runs one integration at a time and waits for it, so a slow lookup holds back every alert
behind it. Each run ends within 20 seconds, the answer read included: a lookup still running then is
stopped and sent as `timeout`. Within that time the request timeout is the `<timeout>` of the
integration, a connection that could not be made is tried once more, a late or broken answer is not asked for again (the API
counts it all the same), and a
`Retry-After` of up to 3 seconds is waited for once. During a pause, alerts are sent as not checked at
once, without a call to the API, so an outage or a used up allowance does not hold back the queue.

**CDB list.**

1. Each run of `whatoblock-cdb` reads the alerts written to `/var/ossec/logs/alerts/alerts.json` since the
   last run and looks up the public addresses in `data.srcip` that were not looked up in the last hour, in
   batches of 50 (`POST /v1/ip`) sent a little over a second apart. A rate limit or a 502, 503 or 504
   answer is tried twice more, and a redirect is never followed. After midnight it reads the rest of the previous day from
   `logs/alerts/<year>/<month>/ossec-alerts-<day>.json` or its `.gz`, so no alert is missed when the
   manager starts a new file. The first run reads the whole of today's file.
2. It rewrites `etc/lists/whatoblock` when it changed, one line per address, `address:verdict`. IPv6 keys
   are quoted. A list key matches only the same text, so every spelling the alerts wrote gets a line,
   and all spellings of one address share one lookup an hour. Answers are kept in `/var/ossec/var/whatoblock-cdb.json`.
3. With `--reload` it asks analysisd to reload the ruleset through the Wazuh server API
   (`PUT /manager/analysisd/reload`).
4. Rules 101310 to 101312 match alerts of the groups `authentication_failed`, `authentication_success`,
   `web` and `attack` against the list and replace them with the level of the verdict.

| Verdict | In the list | Rule |
|---|---|---|
| malicious | Until its `valid_until` | 101310, level 12 |
| suspicious | While its `valid_until` lies ahead | 101311, level 7 |
| known_service | For a day after the lookup | 101312, level 2, which quiets failed logins, web and attack alerts. Never applied to a successful login |
| not_seen | Not listed | none |
| not checked | The earlier line stays and the next run tries again. After `bad_response` the address is asked for again only when an alert or `--file` names it an hour later or more | none |

Limits to know:

* Every alert of the chosen groups with a new public address costs a lookup. integratord sends them one at
  a time, and the API answers about one a second: a burst of alerts from many addresses is looked up over
  the following minutes.
* When the allowance is used up, the integration stops calling the API until it resets and sends a "not
  checked" event (rule 101306) for each alert meanwhile. The builder stops at the first batch that meets
  the end of the allowance and tries those addresses again on its next run.
* Only one builder runs at a time: a second run exits with status 3 while the first holds its lock.
* In a cluster, run `whatoblock-cdb` on the master. The cluster copies the list to the workers, but
  `--reload` reloads the master only: reload the workers with `PUT /cluster/analysisd/reload` or restart
  them.
* Use `lookup="match_key_value"` in list rules. In Wazuh 4.14.11 `address_match_key_value` matched
  addresses that were not in the list and returned the wrong value.

---

### Integration Testing

**Rules, with `wazuh-logtest`.** `whatoblock.ini` holds 13 cases in the format of the Wazuh ruleset tests,
and `sample_logs.txt` the same lines. The first seven are events as `custom-whatoblock.py` sends them, built
from API answers recorded on 17 December 2026, with documentation addresses (RFC 5737) in place of the
real ones. The other six are sshd lines for the CDB rules, which need
`whatoblock_cdb_rules.xml`, the list declared in `ossec.conf` and `/var/ossec/etc/lists/whatoblock`
holding:

```text
198.51.100.11:known_service
203.0.113.64:suspicious
203.0.113.96:malicious
```

Paste a line of `sample_logs.txt` into `/var/ossec/bin/wazuh-logtest`. The malicious event gives, on
Wazuh 4.14.12:

```text
**Phase 3: Completed filtering (rules).
    id: '101301'
    level: '12'
    description: 'whatoblock: 203.0.113.96 is malicious (["c2_server", "malicious_behaviour", "scanning"]), seen in rule 5760'
    groups: '['whatoblock', 'whatoblock_malicious']'
    firedtimes: '1'
    mail: 'True'
```

To run all cases, put `whatoblock.ini` in the `tests/` folder of `ruleset/testing` from the
[wazuh/wazuh](https://github.com/wazuh/wazuh/tree/v4.14.12/ruleset/testing) repository and run
`python3 runtests.py -s -t whatoblock` on the manager. On Wazuh 4.14.12 and 4.14.11 all 13 cases pass:

```text
|          File           |  Passed  |  Failed  |  Status  |
|        --------         | -------- | -------- | -------- |
|./tests/whatoblock.ini   |    13    |    0     |    ✅     |
```

**The integration, end to end.** Set `integrator.debug=2` in
`/var/ossec/etc/local_internal_options.conf` and restart the manager. Trigger an alert of a chosen group
from a public address, for example a failed SSH login. Then check:

* `/var/ossec/logs/integrations.log` for the event the script sent, or the error of a failed lookup.
* `/var/ossec/logs/alerts/alerts.json` for the new alert, rule 101301 to 101306, with `data.whatoblock`.
* In the Wazuh dashboard, Discover on `wazuh-alerts-*` with `rule.groups:whatoblock`, or
  `data.whatoblock.verdict:malicious`.

`Couldn't execute command` in `ossec.log` means the files in `/var/ossec/integrations` lack owner
`root:wazuh` and mode 750. `cannot read the API key` in `integrations.log`, with rule 101306 and the error
`no_api_key`, means the key file is not readable by the wazuh group.

**The CDB list.** Run `/usr/local/sbin/whatoblock-cdb` by hand. It prints a JSON summary of the run. Exit
status 2 means some addresses were not checked (the summary lists the reasons), 1 that the ruleset reload
failed, 3 that another run was still going, 4 that the alerts, key or `--file` file could not be read. A failed reload is tried again on the next run, and the
addresses not checked too. `cat /var/ossec/etc/lists/whatoblock` shows the list.

The original repository also holds offline tests of both scripts (pytest, with a real Unix socket in place
of analysisd and recorded API answers).

---

### Sources

* [whatoblock IP Intelligence API documentation](https://whatoblock.com/documentation/ip-lookup-api)
* [Wazuh 4.14: Integration with external APIs](https://documentation.wazuh.com/4.14/user-manual/manager/integration-with-external-apis.html)
* [Wazuh 4.14: CDB lists](https://documentation.wazuh.com/4.14/user-manual/ruleset/cdb-list.html)
* [Wazuh server API: reload analysisd](https://documentation.wazuh.com/4.14/user-manual/api/reference.html)
* [Original repository, wazuh folder](https://github.com/Whatoblock-com/integrations/tree/main/wazuh)

---

### Provenance and Maintenance

* Original source: [github.com/Whatoblock-com/integrations](https://github.com/Whatoblock-com/integrations),
  folder `wazuh`, release v1.1.2. The files here are the same scripts and rules, with this README in the
  template of this repository.
* Adapted by: whatoblock.
* Tested versions: Wazuh manager 4.14.12 and 4.14.11 (wazuh-docker) with its bundled Python 3.10,
  whatoblock IP Intelligence API v1.
* Maintainer: whatoblock ([ops@whatoblock.com](mailto:ops@whatoblock.com)).
* Support boundary: vendor maintained. Questions and bug reports through the issues of the original
  repository or [ops@whatoblock.com](mailto:ops@whatoblock.com). Provided as is.
* Licence: the scripts carry the Apache 2.0 header of the original repository. Apache 2.0 code may be
  distributed as part of this AGPL-3.0 repository.
