# Changelog

## 1.0.0 - 2026-12-21

First release.

- Daily download of the WhoisFreaks phishing, malware, spam and newly registered domain (gTLD, ccTLD) feeds into Wazuh CDB lists, with per-feed switches, date windows from the status endpoint, checkpoints and resume, and live list reloads.
- Rules for feed hits on Sysmon DNS queries, Suricata TLS and HTTP events, and Suricata DNS events in the eve DNS version 2 layout (Suricata 6 and 7, or 8 with `version: 2`).
- Shared services that the feeds name by host (docs.google.com, t.co, discord.com and others) are left out of the lists by default, with an editable exclude file.
- Alert enrichment through a custom integration, with a lookup cache and a per-minute credit budget.
- Command line access to all 22 WhoisFreaks lookup operations with every parameter.
- Installer, uninstaller and a check command for Wazuh 4.8 to 4.14, including managers installed outside /var/ossec (`--wazuh-path`). With `--restart` they restart the manager only after `wazuh-analysisd -t` passes.
- List reloads use analysisd's reload command on Wazuh 4.13 and later. Older managers get a delayed restart instead. A reload that analysisd refuses (for example a rules error) is reported and never turns into a restart.
- The feed job starts as root (Wazuh runs wodles as root) but downloads, parses and writes as the wazuh user. Only the manager restart, when one is needed, runs as root, and only from a root-owned configuration.
- Enrichment stops calling the API for 10 minutes after a rejected key, a used-up credit balance or a plan limit, and raises a level 10 alert once. After three failed calls in five minutes (network errors, timeouts, 5xx, rate limits) it stops for 90 seconds, so an outage does not hold up integratord.
- The feed job downloads a page again when it arrives cut off, retries a failed list reload on the next run, moves past an unpublished newly registered domain day instead of waiting for it, sets a damaged state file aside, cleans up temporary files left by a killed run, and reports any failure it cannot handle as a level 8 alert.
- An empty list holds one placeholder entry (`whoisfreaks-empty-list.invalid`) instead of being a 0-byte file, which the Wazuh API and the dashboard's CDB Lists page refuse.
