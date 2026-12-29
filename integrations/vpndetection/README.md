# VPNDetection-Wazuh Integration

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
    * [Installing VPNDetection](#installing-vpndetection)
    * [Initial VPNDetection Configuration](#initial-vpndetection-configuration)
    * [Installing Wazuh (if applicable)](#installing-wazuh-if-applicable)
    * [Initial Wazuh Configuration (if applicable)](#initial-wazuh-configuration-if-applicable)
    * [Using the Integration Files](#using-the-integration-files)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)
* [Provenance and Maintenance](#provenance-and-maintenance)

---

### Introduction

A sign-in alert has the visitor's IP address, but not whether that address is a VPN or Tor. This integration takes the source address of each alert you choose, asks [VPNDetection](https://vpndetection.io/) about it, and writes the answer back to Wazuh as an alert of its own:

```text
VPNDetection: 185.220.101.1 is Tor - sshd: authentication success.
```

The answer also has the address's country and network, the user name of the first alert, and that alert's ID, so you can go from one to the other.

---

### Prerequisites

* A Wazuh manager 4.x. The integration runs in the Integrator (`wazuh-integratord`), which Wazuh 5.0 no longer has.
* HTTPS from the manager to `api.vpndetection.io`.
* A VPNDetection API key. A free one answers everything used here.

There is nothing to install with `pip`: the script uses the Python and the `requests` library that come with Wazuh.

---

### Installation and Configuration

#### Installing VPNDetection

VPNDetection is a hosted API, so there is nothing to install.

#### Initial VPNDetection Configuration

[Sign up](https://app.vpndetection.io/auth/signup) and copy your API key from the console. The free plan needs no card.

The integration sends VPNDetection the source addresses of the alerts you choose, and nothing else from them. See its [terms](https://vpndetection.io/terms) and [privacy policy](https://vpndetection.io/privacy).

#### Installing Wazuh (if applicable)

A standard Wazuh installation is assumed. See the [installation guide](https://documentation.wazuh.com/4.14/installation-guide/index.html).

#### Initial Wazuh Configuration (if applicable)

None beyond a standard manager.

#### Using the Integration Files

| File | Goes to |
|---|---|
| `custom-vpndetection.py` | `/var/ossec/integrations/` |
| `vpndetection_rules.xml` | `/var/ossec/etc/rules/` |

1. Copy the script, with the wrapper that Wazuh starts it through. The wrapper is the same for every Python integration, so it is copied from one that comes with Wazuh:

    ```bash
    cp custom-vpndetection.py /var/ossec/integrations/
    cp /var/ossec/integrations/virustotal /var/ossec/integrations/custom-vpndetection
    chown root:wazuh /var/ossec/integrations/custom-vpndetection*
    chmod 750 /var/ossec/integrations/custom-vpndetection*
    ```

2. Copy the rules:

    ```bash
    cp vpndetection_rules.xml /var/ossec/etc/rules/
    chown wazuh:wazuh /var/ossec/etc/rules/vpndetection_rules.xml
    chmod 660 /var/ossec/etc/rules/vpndetection_rules.xml
    ```

3. Add this to `/var/ossec/etc/ossec.conf`, with your key:

    ```xml
    <integration>
      <name>custom-vpndetection</name>
      <api_key>YOUR_VPNDETECTION_API_KEY</api_key>
      <group>authentication_success</group>
      <alert_format>json</alert_format>
    </integration>
    ```

    `<group>` decides which alerts are looked up. Successful sign-ins are a good start, since there are few of them and each one matters. `<rule_id>` and `<level>` work too. Leave out the group `vpndetection`, which is this integration's own.

4. Restart the manager:

    ```bash
    systemctl restart wazuh-manager
    ```

---

### Integration Steps

1. An alert in the group you chose is handed to the script.
2. The script takes its source address: `srcip`, or the field Windows, AWS, Microsoft 365 and Okta events have it in. Private addresses are skipped.
3. It asks VPNDetection about the address. The answer is kept in `/var/ossec/tmp/vpndetection.db` for a day, so an address that signs in again and again is looked up once.
4. The answer comes back as an event, under `data.vpndetection`, and the rules turn it into an alert:

| Rule | Level | When |
|---|---|---|
| 110864 | 8 | the address is Tor |
| 110863 | 6 | the address is a VPN |
| 110861 | 5 | the lookup failed, with the reason |
| 110862 | 3 | the address is a privacy relay, such as iCloud Private Relay |
| 110865 | 3 | the answer didn't say whether it is a VPN, which happens without an API key |
| 110860 | 0 | none of these. Raise the level to 3 to keep these too |

If the key is refused or its quota is used up, the first failure is reported and no address is looked up for an hour.

---

### Integration Testing

Save an alert to a file:

```bash
cat > /tmp/alert.json <<'JSON'
{"id": "1.1", "rule": {"id": "5715", "description": "sshd: authentication success."},
 "agent": {"id": "000", "name": "manager"}, "data": {"srcip": "185.220.101.1", "dstuser": "alice"}}
JSON
```

Run the script on it, with your key:

```bash
/var/ossec/integrations/custom-vpndetection /tmp/alert.json YOUR_VPNDETECTION_API_KEY "" debug
```

It prints the event it sends to the manager:

```json
1:vpndetection:{"integration": "vpndetection", "vpndetection": {"srcip": "185.220.101.1", "is_vpn": false, "is_tor": true, "is_relay": false, "country": "DE", "asn": 60729, "as_name": "Stiftung Erneuerbare Freiheit", "dstuser": "alice", "source": {"alert_id": "1.1", "rule": "5715", "description": "sshd: authentication success."}}}
```

The alert is then in `/var/ossec/logs/alerts/alerts.json`, and in the dashboard under `data.vpndetection.srcip: 185.220.101.1`:

```text
Rule: 110864 (level 8) -> 'VPNDetection: 185.220.101.1 is Tor - sshd: authentication success.'
```

If nothing comes, set `integrator.debug=2` in `/var/ossec/etc/local_internal_options.conf`, restart the manager and look in `/var/ossec/logs/ossec.log`.

---

### Sources

* [VPNDetection's API](https://docs.vpndetection.io/api)
* [Wazuh: integration with external APIs](https://documentation.wazuh.com/4.14/user-manual/manager/integration-with-external-apis.html)

---

### Provenance and Maintenance

* **Original source**: written for this repository.
* **Adapted by**: not adapted from another integration.
* **Tested versions**: Wazuh manager 4.14.6, VPNDetection API on 2026-12-27.
* **Maintainer**: VPNDetection ([@UmanShahzad](https://github.com/UmanShahzad)).
* **Support boundary**: vendor-maintained. Open an issue here, or write to support@vpndetection.io about the API.
