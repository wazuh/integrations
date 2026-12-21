# WhoisFreaks-Wazuh Integration

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing WhoisFreaks](#installing-whoisfreaks)
    * [Initial WhoisFreaks Configuration](#initial-whoisfreaks-configuration)
    * [Installing Wazuh (if applicable)](#installing-wazuh-if-applicable)
    * [Initial Wazuh Configuration (if applicable)](#initial-wazuh-configuration-if-applicable)
    * [Using the Integration Files](#using-the-integration-files)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Troubleshooting](#troubleshooting)
* [Known Limitations](#known-limitations)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)
* [License](#license)

---

### Introduction

[WhoisFreaks](https://whoisfreaks.com) provides domain and IP intelligence: WHOIS, DNS, SSL, domain reputation, IP security and geolocation, and daily threat and newly registered domain feeds. This integration brings it into a Wazuh 4.x manager in two ways:

1. **Feeds.** A command wodle downloads the WhoisFreaks phishing, malware and spam threat feeds and the newly registered domain feeds (gTLD and ccTLD) into CDB lists, every 6 hours. Rules then flag any DNS query, TLS SNI or HTTP host from Sysmon or Suricata that is on one of those lists. Matching happens inside analysisd, so it costs no API credits and adds no latency.
2. **Lookups.** A custom integration (`custom-whoisfreaks`) enriches the feed hit alerts, or any alerts you choose, with live WhoisFreaks lookups such as domain reputation and WHOIS, and sends the results back to Wazuh as new alerts. All 22 WhoisFreaks lookups can also be run from the command line.

For an analyst this means a DNS query to a known phishing domain raises a level 10 or 12 alert, followed a few seconds later by a second alert with the domain's reputation verdict, trust score and registration age.

Support: support@whoisfreaks.com

---

### Prerequisites

* Wazuh manager 4.8 to 4.14, single node or cluster. Wazuh 5.x replaced analysisd, XML rules and integratord, so this integration does not support it, and the installer stops when it finds a 5.x manager.
* Wazuh 4.13 or later for live list reloads. Older managers have no reload command, so by default the manager is restarted 5 seconds after a feed run that changed a list.
* A WhoisFreaks API key. The feeds need a feed subscription, and each feed is sold separately. Lookups use API credits.
* Python: nothing to install. The code uses the Python standard library only and runs on the Python bundled with Wazuh.
* Disk on the manager: about 2 GB under `/var/ossec/etc/lists/whoisfreaks` with every feed on, plus about 2 GB of working space under `/var/ossec/var/whoisfreaks` during a download.
* Network: outbound HTTPS from the manager to `api.whoisfreaks.com` and `files.whoisfreaks.com`. An HTTP proxy is supported.
* Data for the feed hit rules, from your agents: Sysmon event 22 (DNS query) from Windows agents, or Suricata `eve.json` DNS, TLS or HTTP events. Agents need nothing from this integration.

---

### Installation and Configuration

#### Installing WhoisFreaks

WhoisFreaks is a hosted service, so there is nothing to install. Create an account at https://billing.whoisfreaks.com/signup.

#### Initial WhoisFreaks Configuration

1. Sign in at https://billing.whoisfreaks.com and copy your API key.
2. For the feeds, add a subscription for each feed you want: phishing, malware, spam, newly registered gTLD domains, newly registered ccTLD domains. See https://whoisfreaks.com/products/threat-intelligence-feed and https://whoisfreaks.com/products/newly-registered-domains. A feed your plan does not include is reported by rule 109704 and skipped; the other feeds still run.
3. Lookups use credits from your plan. The cost of each lookup is listed at https://whoisfreaks.com/documentation/credit-usage, and `whoisfreaks lookup list` prints it too.

#### Installing Wazuh (if applicable)

A standard Wazuh manager installation is assumed: https://documentation.wazuh.com/current/installation-guide/index.html. For a test setup, the official single-node Docker stack (manager, indexer and dashboard) works well: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html.

#### Initial Wazuh Configuration (if applicable)

Nothing has to be configured on the manager before the install. For the feed hit rules to fire, your agents must send one of these event types:

* Windows agents: Sysmon event 22 (DNS query), collected from the `Microsoft-Windows-Sysmon/Operational` channel. The Sysmon configuration must log DNS queries.
* Suricata sensors: `eve.json` read by the agent as JSON (`<log_format>json</log_format>`), with DNS, TLS or HTTP events turned on. Suricata 8 writes DNS events in a new layout that Wazuh 4.x cannot read from rules; see [Known Limitations](#known-limitations) for the one-line fix.

#### Using the Integration Files

What is in this folder:

| Path | What it is |
| --- | --- |
| `scripts/install.sh` | installs or upgrades the integration on the manager |
| `scripts/uninstall.sh` | removes it again |
| `scripts/ossec_conf.py` | adds and removes the integration's blocks in `ossec.conf`, with a backup |
| `scripts/generate_rules.py` | generates the rules file; use it only to move the rule IDs (see below) |
| `packaging/integrations/custom-whoisfreaks`, `custom-whoisfreaks.py` | the enrichment integration that integratord runs |
| `packaging/wodles/whoisfreaks/` | the feed job and command line tool |
| `src/whoisfreaks_wazuh/` | the library both of them use |
| `ruleset/rules/whoisfreaks_rules.xml` | rules 109700 to 109799 |
| `config/whoisfreaks.conf.example` | every setting at its default, with an explanation |
| `config/exclude.txt.example` | example of your own list exclusions |
| `config/ossec.conf.snippet.xml` | the `ossec.conf` blocks, for a manual setup |

Install, as root on the manager:

```bash
git clone --depth 1 https://github.com/wazuh/integrations.git
cd integrations/integrations/whoisfreaks
sudo ./scripts/install.sh --configure-ossec --set-api-key
sudo /var/ossec/bin/wazuh-control restart
sudo /var/ossec/wodles/whoisfreaks/whoisfreaks check --live
```

`--set-api-key` asks for the key without echoing it. To read it from a file instead: `sudo ./scripts/install.sh --configure-ossec --set-api-key < keyfile`. Add `--restart` to let the installer restart the manager itself.

The installer copies the files below, then runs `wazuh-analysisd -t` to check that the configuration and rules load. With `--restart` it restarts the manager only when that check passes; otherwise the manager keeps running as it is and the installer tells you to run the check by hand. `--configure-ossec` makes three changes to `ossec.conf`, after saving a backup next to it:

* five `<list>` lines inside the existing `<ruleset>` block
* an `<integration>` block for `custom-whoisfreaks`
* a command `<wodle>` that runs the feed job every 6 hours and when the manager starts (left out with `--worker`)

If you manage `ossec.conf` with your own tooling, leave out `--configure-ossec` and copy `config/ossec.conf.snippet.xml` by hand.

What gets installed (paths under `/var/ossec`):

| Path | What |
| --- | --- |
| `wodles/whoisfreaks/` | feed job and command line tool, with the library in `lib/` |
| `integrations/custom-whoisfreaks`, `custom-whoisfreaks.py` | the enrichment integration |
| `etc/rules/whoisfreaks_rules.xml` | rules 109700 to 109799 |
| `etc/whoisfreaks/whoisfreaks.conf` | settings (kept on upgrade) |
| `etc/whoisfreaks/whoisfreaks.conf.example` | every setting at its default (replaced on upgrade) |
| `etc/whoisfreaks/exclude.txt` | your own exclusions (kept on upgrade) |
| `etc/whoisfreaks/api_key` | the API key, `root:wazuh`, mode 640 |
| `etc/lists/whoisfreaks/<feed>` | one CDB list per feed. Until a feed has data its list holds one placeholder entry, `whoisfreaks-empty-list.invalid:0`, because the Wazuh API, and with it the dashboard, refuses an empty list file |
| `var/whoisfreaks/` | feed downloads, checkpoints, lookup cache |
| `logs/whoisfreaks/` | `feeds.log`, `integration.log`, `cli.log` |

Who runs what: Wazuh starts the feed job as root and the integration as the `wazuh` user. The feed job switches to `wazuh` straight away, so downloads, parsing and every file it writes belong to `wazuh`. The root part only waits for it and, when a list changed on a manager older than 4.13, runs the restart. That restart reads its settings again from a `whoisfreaks.conf` that must be owned by root and not writable by anyone else, and runs only a root-owned `restart_command`. If it refuses, it raises rule 109708 (level 10) saying why; fix that and restart the manager yourself.

A manager built from source into another folder: add `--wazuh-path PATH` (an absolute path) to `install.sh` and `uninstall.sh`.

**Cluster.** Install on every node, because workers run the integration for the alerts they raise. Use `--worker` on worker nodes so the feed job only runs on the master; the cluster copies `etc/rules` and `etc/lists` from the master to the workers. On the master, set `[reload] mode = api` and `api_scope = cluster` in `whoisfreaks.conf` so every node reloads the lists (Wazuh 4.13 and later; older clusters need a restart of each node). That mode also needs `api_credentials_file`: a file with one `user:password` line for a Wazuh API user allowed `cluster:read` and `cluster:restart`, owned `root:wazuh` with mode 640 (`whoisfreaks check` tests that it is readable). Set `api_ca_bundle = /var/ossec/api/configuration/ssl/server.crt` so the integration trusts exactly the API's self-signed certificate. The cluster copies files to the workers some time after the master changes them, so the job asks for a second cluster reload 2 minutes after the first. On Wazuh 4.14.2 the cluster reload does not reach the workers; `whoisfreaks check` warns about it, and a worker restart is the way around it. The cluster copies at most 1 GB of lists at a time, so with every feed on, `check` warns above 800 MB. Try a cluster setup on staging first: the tests so far covered single managers.

**Upgrading.** Get the new version of this folder (`git pull`) and run `sudo ./scripts/install.sh` again. Code, rules and `whoisfreaks.conf.example` are replaced. Your `whoisfreaks.conf`, `exclude.txt`, API key, lists and feed progress stay. If you changed the WhoisFreaks block in `ossec.conf` (the interval, say), the installer keeps your block and prints a note when it differs from the new snippet.

**Uninstalling.**

```bash
sudo ./scripts/uninstall.sh --restart            # keeps settings, key, lists and downloads
sudo ./scripts/uninstall.sh --purge --restart    # removes those too
```

Both remove the code, the rules and the `ossec.conf` blocks (with a backup). With `--restart` they restart the manager after the same `wazuh-analysisd -t` check as the installer; without it, restart the manager yourself afterwards.

**Restart the manager** (`systemctl restart wazuh-manager`, or `/var/ossec/bin/wazuh-control restart`) after any change to `ossec.conf` or the rules.

---

### Integration Steps

How data flows:

```text
files.whoisfreaks.com --(feed job, every 6 h)--> etc/lists/whoisfreaks/<feed> --(analysisd)--> feed hit alert
Sysmon DNS query / Suricata DNS, TLS, HTTP event ------------------------------------------------^
feed hit alert (level 8 and up) --(integratord: custom-whoisfreaks)--> api.whoisfreaks.com --> enrichment alert
```

#### Feeds

| Feed | Config section | List value | Rows per day (approx.) | Default kept |
| --- | --- | --- | --- | --- |
| Phishing | `[feed:phishing]` | confidence 0 to 1 | 5 million | latest day |
| Malware | `[feed:malware]` | confidence 0 to 1 | 8.5 million | latest day |
| Spam | `[feed:spam]` | confidence 0 to 1 | 50 thousand | latest day |
| Newly registered gTLD | `[feed:nrd_gtld]` | day first seen | 700 thousand | 7 days |
| Newly registered ccTLD | `[feed:nrd_cctld]` | day first seen | 190 thousand | 7 days |

How a run works:

* The job reads the feed status endpoint to learn which days each feed has (`available_from` to `last_update`). Nothing is requested outside that window.
* With no date configured it takes the newest day. The newly registered feeds then move forward one day at a time, so a manager that was down for three days catches up on the next run.
* A `date = YYYY-MM-DD` in a feed section (or `feeds sync --date`) downloads that day once, if it is inside the window. If it is not, the job raises rule 109702 and uses the newest day instead.
* Pages are saved as they arrive, with a checkpoint after each one. If the job is stopped or the network drops, the next run resumes from the last page instead of starting over. The download ends when a page comes back with no rows.
* Domains are normalized, de-duplicated and sorted into the list, minus the shared services described below. The list file is replaced in one step, and only when its content changed. analysisd is then told to reload.
* Each feed has its own switch (`enabled = yes|no` in its section), and `[feeds] enabled = no` turns the whole job off. A switched-off feed's list is emptied, so it stops matching.

Files are published once a day, so the wodle runs every 6 hours and a run that finds nothing new costs a single status request. Do not schedule it more often than that.

Feed job alerts (group `whoisfreaks_feed`):

| Rule | Level | When |
| --- | --- | --- |
| 109701 | 3 | a feed was synced: day, domains, list size |
| 109702 | 5 | the requested date was outside the window; the newest day was used |
| 109703 | 2 | a feed was up to date, switched off or not published yet (below the default alert level) |
| 109704 | 7 | the plan does not cover a feed |
| 109705 | 10 | the API key was rejected |
| 109706 | 8 | one feed failed (network, server error); the next run resumes |
| 109707 | 3 | lists reloaded |
| 109708 | 10 | the lists could not be reloaded |
| 109709 | 3 | the run finished |
| 109710 | 5 | the run finished with warnings |
| 109711 | 8 | the run failed |

#### Feed hit rules

| Source | Field | Rules |
| --- | --- | --- |
| Sysmon event 22 (DNS query) | `win.eventdata.queryName` | 109740 to 109746 |
| Suricata DNS (eve DNS log version 2: Suricata 6 and 7, or 8 with `version: 2`) | `dns.rrname` | 109750 to 109756 |
| Suricata TLS | `tls.sni` | 109760 to 109766 |
| Suricata HTTP | `http.hostname` | 109770 to 109776 |

Within each group: +0 phishing (level 10), +1 malware (10), +2 spam (5), +3 newly registered gTLD (4), +4 newly registered ccTLD (4), +5 phishing with confidence 1.0 (12), +6 malware with confidence 1.0 (12). Every hit carries the groups `whoisfreaks_feed_hit` and `whoisfreaks_<feed>`.

CDB rules match the exact name, so `login.bad.example` does not hit a list entry for `bad.example`. The enrichment step does check parent domains (but never public suffixes such as `co.uk`), so routing feed hits or DNS alerts through the integration covers subdomains.

To use the lists in your own rules, for example on a proxy log, put a rule like this in `etc/rules/local_rules.xml`. Replace `my_proxy` and `hostname` with your decoder's name and the field it sets for the host name:

```xml
<rule id="100100" level="10">
  <decoded_as>my_proxy</decoded_as>
  <list field="hostname" lookup="match_key">etc/lists/whoisfreaks/phishing</list>
  <description>Proxy request to a WhoisFreaks phishing domain.</description>
</rule>
```

If rules 109700 to 109799 collide with your own, change `BASE_ID` in `scripts/generate_rules.py`, run `python3 scripts/generate_rules.py`, and run `install.sh` again.

#### Shared services

The phishing and malware feeds name the host a bad URL lives on. When that host is a shared service, the feed lists names like `docs.google.com`, `t.co`, `discord.com`, `raw.githubusercontent.com` or `s3.amazonaws.com`, often with confidence 1.0. A DNS query or TLS handshake only shows the host, so matching those names would raise an alert on every normal visit.

The feed job leaves such names out of the lists. About 50 are left out by default: link shorteners, messaging links, document, form and file sharing hosts, object storage and IPFS gateways, and the root names of hosting platforms such as `pages.dev` or `vercel.app`. Names under them (`evil.pages.dev`) stay on the lists, because they are one tenant's site. `whoisfreaks check` prints how many names are left out, and every 109701 alert carries `list_excluded`.

To add your own names, for example your company's domains, edit `/var/ossec/etc/whoisfreaks/exclude.txt`:

```text
example.com      # this exact name
*.example.com    # the name and every name under it
!t.co            # put a default name back on the lists
```

The next feed run applies the change, or run `whoisfreaks feeds rebuild-lists` to apply it now without downloading anything.

#### Lookups and enrichment

The integration runs for alerts that match its `<integration>` block. The installed block sends feed hits of level 8 and up (`<group>whoisfreaks_feed_hit</group>`, `<level>8</level>`): phishing, malware and confidence 1.0 hits, not spam or newly registered domain hits (levels 4 and 5). Lower `<level>` to 4 to enrich those too, knowing that every new domain then costs credits. Wazuh requires an alert to match every filter in one block; to enrich other alerts too, add a second block with its own filter:

```xml
<integration>
  <name>custom-whoisfreaks</name>
  <rule_id>100200,100201</rule_id>
  <alert_format>json</alert_format>
</integration>
```

Keep the filter narrow: integratord runs one integration process per alert, one after another, and this one takes about 0.2 seconds for a cached answer and a few seconds for a new lookup, so a busy rule group would delay your other integrations.

The integration reads the API key from `/var/ossec/etc/whoisfreaks/api_key`. Leave `<api_key>` out of the `<integration>` block: Wazuh passes it on the command line, where any local user can read it with `ps`.

For each alert the integration:

1. pulls up to `max_indicators_per_alert` domains and IPs from the configured alert fields (URLs are reduced to their host, private IPs and internal suffixes are skipped)
2. checks domains against the local feed lists, including parent domains
3. runs the configured lookups, reusing cached results, within a per-minute credit budget (`max_credits_per_minute`, 60 by default) and a time limit (`max_runtime_seconds`, 15 by default)
4. sends one WhoisFreaks event per indicator, tied to the agent of the source alert

Default lookups are `domain_reputation` and `whois` for domains and `ip_security` for IPs. Any lookup that takes a single domain or IP can be used: whois, whois_history, dns, dns_history, domain_availability, domain_reputation, ssl and subdomains for domains; dns, reverse_dns, ip_geolocation, ip_security and ip_whois for IPs. Every parameter of every lookup can be set in a `[lookup.<operation>]` section of `whoisfreaks.conf`.

WHOIS, WHOIS history, availability and subdomain lookups run on the registered domain, so `a.b.example.co.uk` is looked up as `example.co.uk` and every host under it shares one cached answer. Domain reputation rates the exact host name. For a site on a shared hosting platform (`evil.vercel.app` and similar) the WHOIS-type lookups are marked `not_applicable` and cost nothing, because they would describe the platform, not the site.

A paid lookup that was sent but got no answer is not sent again, since it may already have been charged. When the API rejects the key, or reports that the credits or the plan limit are used up, enrichment raises one alert (109732 or 109735) and stops calling the API for 10 minutes. After three failed calls within five minutes (network errors, timeouts, server errors, rate limits) with no answer in between, it stops for 90 seconds.

Enrichment alerts (group `whoisfreaks_enrichment`):

| Rule | Level | When |
| --- | --- | --- |
| 109721 | 12 | domain reputation verdict is malicious |
| 109722 | 10 | domain is on the phishing or malware feed |
| 109723 | 10 | IP is a known attacker |
| 109724 | 10 | IP threat score at or above `ip_high_risk_score` |
| 109725 | 8 | domain reputation verdict is suspicious |
| 109726 | 8 | domain registered within `newly_registered_days` |
| 109727 | 8 | IP is a Tor exit node |
| 109728 | 6 | domain is on the spam or a newly registered feed |
| 109729 to 109731 | 6 | IP is a VPN, proxy or residential proxy |
| 109732 | 10 | the API key was rejected |
| 109735 | 10 | the API credits or the plan limit are used up |
| 109733 | 5 | the plan does not cover a lookup |
| 109734 | 4 | every lookup for the indicator failed |
| 109720 | 3 | anything else that was enriched |

The results are in the alert under `data.whoisfreaks`: `indicator.type` and `indicator.value`, `feed_match` and `feeds.<feed>` (the free local list check), one part per lookup (for example `domain_reputation.verdict`, `trust_score`, `primary_threat`, `recommended_action`, `whois.create_date`, `whois.domain_age_days`), each with its `status` and `cache` (`miss` or `hit`), and `lookup_status` and `lookup_errors` when a lookup did not finish. WHOIS values redacted by the registry, such as "REDACTED FOR PRIVACY", stay redacted.

#### Configuration

All settings live in `/var/ossec/etc/whoisfreaks/whoisfreaks.conf`. The installed file has every setting commented out at its default, with a short explanation. Unknown keys are rejected, so a typo is reported instead of being ignored.

The integration settings can also be set per `<integration>` block, as JSON in `<options>`, with the same keys as `[integration]` plus `params` for lookup parameters. This is the way to change them from the dashboard (Server management > Settings > Edit configuration):

```xml
<options>{"domain_lookups": ["domain_reputation", "whois", "dns"], "max_credits_per_minute": 30, "params": {"dns": {"type": "A,MX"}}}</options>
```

#### Command line

Start it as root; it switches to the `wazuh` user.

```text
alias whoisfreaks=/var/ossec/wodles/whoisfreaks/whoisfreaks
whoisfreaks check [--live]                     check the install; --live also tests the key
whoisfreaks feeds status [--json]              feed windows, local progress, list sizes
whoisfreaks feeds sync [--feed NAME] [--date YYYY-MM-DD] [--no-reload] [--no-events]
whoisfreaks feeds rebuild-lists [--no-reload]  rebuild lists from downloaded days
whoisfreaks feeds reset --feed NAME            forget one feed's progress
whoisfreaks lookup list [--json]               every lookup with its parameters and credit cost
whoisfreaks lookup <operation> --<param> VALUE [--file [PARAM=]PATH] [--summary] [--send]
whoisfreaks enrich --alert alert.json [--print-only] [--options FILE] [--no-cache]
```

Examples:

```bash
whoisfreaks lookup whois --domainName example.com --summary
whoisfreaks lookup dns --domainName example.com --type A,MX
whoisfreaks lookup ip_security --ip 8.8.8.8
```

---

### Integration Testing

These steps need no agent. Each one shows what you should see; the examples come from a test on Wazuh 4.14.11 on 2026-12-21.

**1. Check the install and the key.**

```bash
sudo /var/ossec/wodles/whoisfreaks/whoisfreaks check --live
```

Every line starts with `[ok  ]` or `[info]`, ending with the key and the feed windows:

```text
[ok  ] ossec.conf has the custom-whoisfreaks integration
[ok  ] ossec.conf has the feed wodle
[info] Wazuh version: 4.14.11
[ok  ] WhoisFreaks accepted the key: subscription active, credits <used>/<limit> used
[ok  ] feed phishing: 2026-09-21 to 2026-12-21
[ok  ] feed malware: 2026-09-21 to 2026-12-21
```

In the dashboard, Server management > Status shows `wazuh-analysisd`, `wazuh-modulesd` and `wazuh-integratord` running. Some other daemons (`wazuh-maild`, `wazuh-agentlessd` and similar) show as stopped on a default install; that is normal.

**2. Watch the first feed run.** The job starts with the manager. With every feed on, the first run took about 22 minutes in our test, most of it for phishing (about 5 million rows) and malware (about 8.5 million); a slower connection takes longer. Later runs that find nothing new take a few seconds. In the dashboard, open Threat Hunting > Events and search `rule.groups:whoisfreaks`:

```text
109709  3  WhoisFreaks feed job finished: 5 feed(s): phishing=success, malware=success, spam=success, nrd_gtld=success, nrd_cctld=success
109707  3  WhoisFreaks lists reloaded (method: analysisd).
109701  3  WhoisFreaks feed malware synced for 2026-12-21: 8678985 domains, list has 8678979 entries.
109701  3  WhoisFreaks feed phishing synced for 2026-12-21: 5194078 domains, list has 5194043 entries.
```

Progress is logged in `/var/ossec/logs/whoisfreaks/feeds.log`, one line per page.

**3. Test a feed hit rule without an agent.** Take a domain from the phishing list:

```bash
sudo grep -m3 ':1.0$' /var/ossec/etc/lists/whoisfreaks/phishing
```

Pick one that is not under a hosting platform (not `.vercel.app`, `.pages.dev` and so on). In the dashboard, open Server management > Ruleset Test (or run `/var/ossec/bin/wazuh-logtest`) and test this Suricata TLS event with the domain in place of `DOMAIN`:

```json
{"timestamp": "2026-12-21T11:00:00.000000+0000", "flow_id": 1, "event_type": "tls", "src_ip": "10.0.0.5", "src_port": 53000, "dest_ip": "1.2.3.4", "dest_port": 443, "proto": "TCP", "tls": {"sni": "DOMAIN", "version": "TLS 1.3"}}
```

You should see rule `109765`, level `12`, "WhoisFreaks phishing domain (confidence 1.0): Suricata TLS SNI for DOMAIN.", and "Alert to be generated". A name on no list, such as `www.wikipedia.org`, only matches Wazuh's own rule 86604 ("Suricata: TLS.", level 0), so no alert is generated.

**4. Test a lookup without an agent.** This costs one credit:

```bash
sudo /var/ossec/wodles/whoisfreaks/whoisfreaks lookup domain_reputation --domainName DOMAIN --send
```

It prints the API's answer and sends the summary to Wazuh. In Threat Hunting you should see:

```text
109721  12  WhoisFreaks: domain DOMAIN has a malicious reputation (phishing).
```

with `data.whoisfreaks.domain_reputation.verdict: malicious`. A harmless domain gives 109720 (level 3) instead.

**5. The full path, with an agent.** On a Windows agent with Sysmon logging DNS queries, open the domain from step 3 in a browser. Within seconds Threat Hunting shows the feed hit, then the enrichment:

```text
109745  12  WhoisFreaks phishing domain (confidence 1.0): DNS query from <program path> for DOMAIN.
109721  12  WhoisFreaks: domain DOMAIN has a malicious reputation (phishing).
```

Open the 109721 alert: `data.whoisfreaks` holds the reputation verdict, trust score and the WHOIS creation date and domain age, with `cache: miss`. The same domain again within `cache_ttl_hours` shows `cache: hit` and costs no credits.

**6. Error handling.** Each case raises an alert instead of failing quietly:

| Case | How to cause it | Alert |
| --- | --- | --- |
| Rejected key | put a wrong key in `/var/ossec/etc/whoisfreaks/api_key`, run `whoisfreaks feeds reset --feed spam`, restart the manager | 109705 (level 10), then 109710; the lists stay as they were |
| Date outside the window | `date = 2020-01-01` under `[feed:spam]`, `feeds reset --feed spam`, restart | 109702 (level 5), then 109709 |
| Feed not in the plan | a key whose plan leaves out an enabled feed | 109704 (level 7); the other feeds still sync |
| Credits used up | a lookup with a key that has no credits left | 109735 (level 10), then lookups pause for 10 minutes |

Run `install.sh --set-api-key` again afterwards to put the right key back.

Where to look:

| What | Where |
| --- | --- |
| feed job | `/var/ossec/logs/whoisfreaks/feeds.log` |
| enrichment | `/var/ossec/logs/whoisfreaks/integration.log` |
| command line | `/var/ossec/logs/whoisfreaks/cli.log` |
| Wazuh itself (wodle and integratord start-up) | `/var/ossec/logs/ossec.log` |
| alerts | dashboard Threat Hunting, `rule.groups:whoisfreaks`; or `/var/ossec/logs/alerts/alerts.json` |

---

### Troubleshooting

* `whoisfreaks check --live` tests the key, the folders, the lists and `ossec.conf` in one go.
* Set `log_level = DEBUG` in `[wazuh]` for more detail in the logs. API keys never appear in logs.
* Routine feed results (up to date, switched off, not published yet) are rule 109703, level 2, below Wazuh's default alert level of 3. `whoisfreaks feeds status` shows each feed's last result.
* `disk_error` means a file could not be written, often a full disk. `internal_error` means something unexpected happened: `feeds.log` has the details, and support@whoisfreaks.com would like to see them.
* "Plan does not cover" for a feed means the subscription does not include it. Switch that feed off or contact support@whoisfreaks.com.
* "Invalid API key" with a key that looks right: a well-formed but unknown key (a typo or a revoked key) makes the feed endpoints answer "record not found". The job then asks the account usage endpoint and reports the key as invalid if that endpoint rejects it too.

---

### Known Limitations

* CDB lists match exact text, and Wazuh compares the case. Sysmon and Suricata report DNS names as the client sent them, so a query for `EVIL.example` does not hit a list entry for `evil.example`. Most resolvers and browsers send lower case. Routing those alerts through the integration closes the gap, since enrichment lowercases names before it checks the lists.
* Suricata 8 writes DNS events in a new layout (version 3) that puts the queried names in a `dns.queries` list, which Wazuh 4.x rules cannot read. On Suricata 8, keep the old layout by adding `version: 2` to the `dns` entry under the eve-log `types` in `suricata.yaml`. Suricata 6 and 7, and the TLS and HTTP rules, are not affected.

  ```yaml
  - eve-log:
      types:
        - dns:
            version: 2
  ```

* The dashboard's Server management > CDB Lists page, and the Wazuh API call behind it (`GET /lists`), read every list file in full. Once the phishing and malware lists hold their millions of names, the page runs into the API's 10 second limit and shows no lists at all, the stock ones included. To check the lists, use `whoisfreaks feeds status`, test a name in Server management > Ruleset Test, or list the files with `GET /lists/files`, which reads names only.
* The feed records stay on the manager as CDB lists and are not sent to the indexer, so they are not searchable in Discover. Their counts are in the 109701 alerts.
* The enrichment rules trust the `whoisfreaks` location of the integration's events. An agent that is already compromised could send events with that name; they show up with the agent's name in the location, `[001] (host) any->whoisfreaks`, so they can be told apart.
* When a feed drops out of your plan, its list keeps the last day it downloaded, and every run reports the feed as not covered (rule 109704). Set `enabled = no` for that feed to empty its list on the next run.

---

### Sources

* WhoisFreaks API documentation: https://whoisfreaks.com/documentation
* WhoisFreaks credit usage per lookup: https://whoisfreaks.com/documentation/credit-usage
* WhoisFreaks threat intelligence feeds: https://whoisfreaks.com/products/threat-intelligence-feed
* WhoisFreaks newly registered domains: https://whoisfreaks.com/products/newly-registered-domains
* Wazuh, integration with external APIs (custom integrations): https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
* Wazuh, command wodle: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/wodle-command.html
* Wazuh, CDB lists: https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html
* Wazuh, testing decoders and rules: https://documentation.wazuh.com/current/user-manual/ruleset/testing.html
* Wazuh Docker deployment: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html

---

### Provenance and Maintenance

* **Original source**: written from scratch by WhoisFreaks against the WhoisFreaks API and file feed documentation and the Wazuh documentation listed above. No existing integration was copied or adapted.
* **Adapted by**: WhoisFreaks (https://github.com/WhoisFreaks).
* **Tested versions**: Wazuh manager 4.14.11, standalone and on the official single-node Docker stack with indexer and dashboard: full download of all five feeds, resume after a manager restart in the middle of a download, live list reload, feed hit rules, enrichment, the rejected key, plan not covered and date outside the window cases, upgrade, and install, check, lookup and uninstall from this folder. Wazuh manager 4.8.2: install, feed run with list reload by restart, uninstall. The unit tests (251) pass on the Python bundled with Wazuh 4.14.11; on 4.8.2 they last ran before the final review pass. Agent events were injected in the exact Sysmon event 22 and Suricata eve (DNS version 2, TLS, HTTP) formats rather than sent by live agents. Wazuh clusters were not tested live. WhoisFreaks API and file feeds as of December 2026.
* **Maintainer**: WhoisFreaks, support@whoisfreaks.com.
* **Support boundary**: maintained by WhoisFreaks and supported through support@whoisfreaks.com. Not covered by Wazuh commercial support. Use of the WhoisFreaks API is subject to your WhoisFreaks plan.

---

### License

MIT. See `LICENSE` in this folder.
