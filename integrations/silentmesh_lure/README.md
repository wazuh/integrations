# SilentMesh Lure–Wazuh Integration

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing Lure](#installing-lure)
    * [Initial Lure configuration](#initial-lure-configuration)
    * [Installing Wazuh](#installing-wazuh)
    * [Initial Wazuh configuration](#initial-wazuh-configuration)
    * [Using the integration files](#using-the-integration-files)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)

## Introduction

This draft reads Lure's local JSON-lines alert log. It proposes a Wazuh alert for high-severity records that name a bait file, and a separate alert when Lure finds hidden instructions in an AI agent's memory or instruction file. It leaves medium events, acknowledgements and simulated events out of the proposed rule.

## Prerequisites

- SilentMesh Lure 0.1.0b5 writing its usual `alerts.jsonl` file.
- A Wazuh 4.x test manager and a log collector on the Lure host.
- The log collector must be able to read the file. Lure creates it with owner-only permissions on Linux. Use your site's access mechanism to grant only the collector the required read access. Use a disposable lab log first.

## Installation and Configuration

#### Installing Lure

Use the [upstream install instructions](https://github.com/SilentMesh-Systems/Lure#readme) in a test environment.

#### Initial Lure configuration

Locate the alert log for the listener under test. Keep its existing output and permissions policy. The integration requires no new Lure service or network listener.

#### Installing Wazuh

Use your existing Wazuh 4.x test deployment, or follow the [installation guide](https://documentation.wazuh.com/current/installation-guide/index.html).

#### Initial Wazuh configuration

Check for rule IDs 118971, 118972 and 118973 in local rules. If any is in use, choose unused custom IDs and update the child rule reference and test expectations.

#### Using the integration files

1. Copy `ruleset/lure_rules.xml` into the test manager's local rules directory, normally `/var/ossec/etc/rules/`.
2. Add the block in `config/localfile.xml` inside the collector's `ossec_config` element. Replace the placeholder with the absolute path to the Lure alert log.
3. Validate the configuration, then restart the applicable test manager and collector services so they load the changes.

## Integration Steps

The collector reads one JSON event per line and adds a source label. The rules check that label, the severity, and the bait filename. Keep the alert log access restricted. Its source addresses and bait names can reveal details about the monitored environment.

## Integration Testing

### Ruleset test

Paste the lines in `tests/events.jsonl` into `/var/ossec/bin/wazuh-logtest` on a test manager with the rule file installed. The first two lines should fire rule 118972. Line 8 (hidden text in an agent's memory file) should fire rule 118973. Lines 3–7 and 9 should produce no alert from this integration. The manually supplied label stands in for the collector during this test.

### Collection test

Point the collector at a disposable file and append the first sample after removing `lure_source`. The collector should supply that label. Check rule 118972 in the Wazuh dashboard or the manager's `/var/ossec/logs/alerts/alerts.json`. Repeat with the simulated event and confirm there is no Lure alert. Keep any live lab-generated records out of production.

### Validation status

The files were checked locally against synthetic fixtures using the Lure 0.1.0b5 alert shape. The tests include a production event with and without a `demo` field, since the published demo labels its synthetic records. Wazuh's runtime match behavior, file permissions and ingestion have not been verified on a running manager.

## Sources

- [SilentMesh Lure](https://github.com/SilentMesh-Systems/Lure/tree/v0.1.0b5) and its [alert log implementation](https://github.com/SilentMesh-Systems/Lure/blob/v0.1.0b5/lure/alertlog.py).
- [Wazuh rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) and [ruleset testing](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html).

## Provenance and Maintenance

Original design based on Lure's published log format and Wazuh's public documentation. Prepared as a draft for SilentMesh Systems. Wazuh runtime versions validated: none. Maintainer: Mayur Agarwal, SilentMesh Systems (GitHub: mayur-3112). Support: issues on this repository or on [SilentMesh-Systems/Lure](https://github.com/SilentMesh-Systems/Lure/issues).
