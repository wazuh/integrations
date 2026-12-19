# Wazuh Alert Manager-Wazuh Integration

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing Wazuh Alert Manager](#installing-wazuh-alert-manager)
    * [Initial Wazuh Alert Manager Configuration](#initial-wazuh-alert-manager-configuration)
    * [Installing Wazuh (if applicable)](#installing-wazuh-if-applicable)
    * [Initial Wazuh Configuration (if applicable)](#initial-wazuh-configuration-if-applicable)
    * [Using the Integration Files](#using-the-integration-files)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)

---

### Introduction

**Wazuh Alert Manager** is an open-source (Apache 2.0) OpenSearch Dashboards plugin that turns the Wazuh Dashboard into a SOC triage desk. Wazuh alerts (4.x) or findings (5.0) get an owner, a status, a disposition, an SLA due date and an audit trail; related records are grouped into cases with tasks, evidence, a timeline and an attack-path view; automation rules triage, case and notify on new records as they arrive; threat-intelligence and asset context sit beside every record; and the Reporting app summarises outcomes for any time window.

It is one plugin for **Wazuh 4.12, 4.13, 4.14 and 5.0**. On 4.x it reads `wazuh-alerts-*`; on 5.0 it reads the `wazuh-findings-v5-*` data streams. Native Wazuh indices are only ever read; all plugin state lives in its own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` indices.

Key capabilities:

- **Triage** - open, in progress, closed, with assignee, disposition, SLA due dates and a full audit trail; bulk actions on the queue.
- **Cases** - link records into an investigation with tasks and reusable task lists, comments, attachments, a timeline, an attack-path graph and printable reports.
- **Automation rules** - per-record, burst and co-occurrence rules with status, assignment, case creation, task lists and notifications as actions; preview before enabling, revision history and rollback.
- **Context** - indicator extraction (IPs, domains, URLs, hashes, users, processes, hosts), lookups against AbuseIPDB, MISP, any JSON HTTP source and, on Wazuh 5.0, the built-in CTI catalog; asset criticality you define, plus live OS, IP, port, vulnerability and SCA chips from `wazuh-states-*`.
- **SLA** - assign and resolve targets per severity band, breach stamps and escalation rules (assign, raise severity, comment, notify).
- **Notifications** - case, SLA, automation and report events delivered through the dashboard's Notifications channels or direct signed webhooks, with a retrying outbox.
- **Reporting** - status, severity, response-time and outcome figures for a cohort, HTML / Markdown / CSV / JSON export and scheduled summaries.
- **Optional AI analysis** - per-alert or per-case summaries through OpenAI, DeepSeek, Gemini or Anthropic, off by default.

![The alert queue](images/workbench-alert-queue.png)

This plugin is community-built and is not produced or endorsed by Wazuh Inc.

---

### Prerequisites

* A running Wazuh deployment: **Wazuh 4.12, 4.13, 4.14 or 5.0** (server, indexer and dashboard). The plugin is compiled once per exact OpenSearch Dashboards version, and the installer picks the matching artifact; see the [support matrix](https://github.com/xrisbarney/Wazuh-alert-manager/blob/main/SUPPORTED_VERSIONS.md).
* Root (sudo) access on the **Wazuh Dashboard** host. The plugin is installed on the dashboard node only, never on the manager, an indexer-only node or an agent.
* Outbound HTTPS from the dashboard host to `github.com` to fetch the release, or a copy of the artifact for air-gapped hosts.
* An OpenSearch Security user with `all_access` (for example `admin`) to grant the plugin's roles during the install and to administer its settings afterwards.
* Optional, only if you will store secrets (an AI provider key, enrichment API keys, webhook signing secrets): a 32+ character value for the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable on the `wazuh-dashboard` service.
* Optional, for threat-intelligence lookups: an AbuseIPDB API key, a MISP instance and key, or any JSON HTTP reputation service.

---

### Installation and Configuration

#### Installing Wazuh Alert Manager

On the Wazuh Dashboard host:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

The installer detects the OpenSearch Dashboards version, downloads the matching `wazuhAlertManager-<osd-version>.zip`, verifies its SHA-256, backs up any installed copy of the plugin, installs the new one, grants the plugin's OpenSearch Security roles to the dashboard's service identity, and rolls back if any step fails. Restart the dashboard when it finishes:

```bash
sudo systemctl restart wazuh-dashboard
```

To pin a release, or to verify the installer before running it:

```bash
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.0/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.0/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 3.0.0
```

Air-gapped hosts: copy the zip for your dashboard version and its `.sha256` file, then run `sudo bash install.sh --artifact ./wazuhAlertManager-<osd-version>.zip --checksum ./wazuhAlertManager-<osd-version>.zip.sha256`.

Container deployments (Docker Compose, Kubernetes, Helm): prebuilt dashboard images with the plugin already installed are published for every supported Wazuh release. Replace only the image of the `wazuh-dashboard` service with the tag that equals your `wazuh/wazuh-dashboard` tag, for example:

```bash
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:5.0.0
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10
```

#### Initial Wazuh Alert Manager Configuration

Nothing is required for the core workflow: after the restart the plugin provisions its own indices, starts the background sync, and **Alert Manager** appears in the dashboard's side navigation.

If you will store secrets (AI provider key, enrichment API keys, webhook signing secrets), set the encryption key on the dashboard service once and restart:

```bash
sudo mkdir -p /etc/systemd/system/wazuh-dashboard.service.d
sudo tee /etc/systemd/system/wazuh-dashboard.service.d/override.conf <<'EOT'
[Service]
Environment=WAZUH_ALERT_MANAGER_ENCRYPTION_KEY=<32+ random characters, e.g. openssl rand -base64 32>
EOT
sudo systemctl daemon-reload
sudo systemctl restart wazuh-dashboard
```

In a container, pass the same variable as an environment variable of the dashboard container. Use the same value on every dashboard replica.

Optional settings live in `/etc/wazuh-dashboard/opensearch_dashboards.yml` under the `wazuh_alert_manager.*` prefix (sync interval, severity floor, retention, SLA scanner, notification dispatcher, report scheduler). The defaults work without changes; the full list is in the [Architecture](https://github.com/xrisbarney/Wazuh-alert-manager/wiki/Architecture#configuration-keys-opensearch_dashboardsyml) page.

#### Installing Wazuh (if applicable)

A standard Wazuh installation is assumed. Follow the [Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html) for 4.x or 5.0.

#### Initial Wazuh Configuration (if applicable)

No manager, agent or indexer configuration is needed. The installer creates three OpenSearch Security roles on the indexer (`wazuh_alert_manager_store`, `wazuh_alert_manager_native_read`, `wazuh_alert_manager_notify`) and maps them to the dashboard's service user; it prompts for an `all_access` user to do so. Users who should administer the plugin's settings need `all_access`; every other signed-in dashboard user can triage, work cases and run reports.

#### Using the Integration Files

This integration ships no rules, decoders or dashboards to copy: the plugin is installed from its signed release by the installer above. This directory contains this README and the `images/` folder. Source code, release artifacts and the full documentation are in the upstream repository listed under [Sources](#sources).

---

### Integration Steps

1. Install the plugin and restart the dashboard (above).
2. Sign in to the Wazuh Dashboard and open **Alert Manager** from the side navigation. The **Alerts** (4.x) or **Findings** (5.0) queue fills as the background sync projects native records into the plugin's operational store; the first sync covers the configured lookback window.
3. Triage from the queue: set status, assignee and disposition on one record or in bulk; open a record to see its SLA countdown, indicators, asset context, history and comments.
4. Create a case from one or more records (**Create case**) or let an automation rule do it; add tasks or apply a task list; work the case through its timeline and attack-path view.
5. Under **Settings**, optionally configure **SLA** targets and escalations, **Automation rules**, **Notifications** channels, **Enrichment** sources, **Assets** criticality and **AI analysis**. Each page documents its own fields; the wiki pages linked under Sources walk through every form.
6. Use **Reporting** for outcomes over a time window, export it, or schedule a summary to a notification channel.

Data flow: the plugin reads native Wazuh storage read-only (`wazuh-alerts-*` on 4.x, `wazuh-findings-v5-*` on 5.0, `wazuh-states-*` for asset context, `wazuh-threatintel-enrichments*` on 5.0 for the built-in CTI source) and writes only to its own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` indices. Outbound connections happen only for the enrichment sources, notification targets and AI provider you configure, and are subject to an egress policy (HTTPS, public hosts, with an explicit allowlist for private ones).

![A record with its SLA, indicators and verdicts](images/alert-flyout.png)

![A case](images/case-overview.png)

![Automation rules and the runtime](images/automation-rules.png)

![Threat-intelligence sources](images/settings-enrichment.png)

---

### Integration Testing

1. Confirm the plugin is loaded:
   ```bash
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin list
   # expected: wazuhAlertManager@3.0.0
   ```
   In a container: `docker exec <dashboard-container> /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin list` (add `--allow-root` on a 5.0 image).
2. Confirm the sync is running: **Alert Manager > Settings > Background sync** shows the resolved native source (`wazuh-alerts-*` or `wazuh-findings-v5-*`), state **ready**, and a **Last successful watermark** that advances every interval (default 30 s). On the indexer, `GET _cat/indices/wazuh-alert-status-v2-*` lists the operational index.
3. Generate an event an agent will report, for example a failed SSH login on a Linux agent:
   ```bash
   ssh nosuchuser@<agent-host>   # enter a wrong password
   ```
   Within one sync interval the resulting alert (4.x rule `5710` / 5.0 tag `attack.t1110`) appears in the queue with status **Open**.
4. Triage it: set **In progress**, assign it to yourself, add a comment. The record's **History** tab shows each change with actor and timestamp; the same events are in `wazuh-alert-manager-v2-activity-*`.
5. Create a case from it. The case appears in the **Cases** tab with the record under **Linked alerts** / **Linked findings**, and an SLA due date computed from the severity band.
6. Optional: under **Settings > Enrichment**, add an AbuseIPDB source with your key, click **Test** (expected: a verdict for `8.8.8.8`), then open a record with a public source IP and click **Look up** on its indicator; a stored verdict appears next to the indicator and on the **Enrichment** rail.
7. Optional: under **Settings > Automation rules**, create a burst rule (for example 5 failed logins from one source IP in 10 minutes that creates a case), **Preview** it against recent records, enable it, repeat step 3 a few times, and confirm the rule's **Last fired** counter and the automatically created case.

---

### Sources

* Project repository, releases and installer: https://github.com/xrisbarney/Wazuh-alert-manager
* Documentation wiki (installation, user guide, automation rules, SLA, notifications, enrichment, assets, reporting, security model): https://github.com/xrisbarney/Wazuh-alert-manager/wiki
* Prebuilt dashboard images: https://github.com/xrisbarney/Wazuh-alert-manager/pkgs/container/wazuh-dashboard-alert-manager
* Wazuh installation guide: https://documentation.wazuh.com/current/installation-guide/index.html
* OpenSearch Dashboards plugin management: https://docs.opensearch.org/latest/install-and-configure/install-dashboards/plugins/

---

### Provenance and Maintenance

* **Original source:** https://github.com/xrisbarney/Wazuh-alert-manager (Apache License 2.0). This directory is a pointer to that project; the code is not copied here.
* **Adapted by:** Chris Bassey (xrisbarney), the plugin's author.
* **Tested versions:** Wazuh 4.12, 4.13, 4.14 and 5.0 (plugin release 3.0.0). Each release is built and unit-tested in CI against the matching `wazuh-dashboard` source tree for every supported version, and installed and exercised end to end on live 4.x and 5.0 deployments before it is published.
* **Maintainer:** Chris Bassey (xrisbarney). Issues and pull requests: https://github.com/xrisbarney/Wazuh-alert-manager/issues
* **Support boundary:** community-maintained, provided as-is under the Apache License 2.0. Not produced, endorsed or supported by Wazuh Inc.
