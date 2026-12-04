# Wazuh ActivityWatch on Windows Integration

Send application usage and active/idle time from [ActivityWatch](https://activitywatch.net) on Windows endpoints to Wazuh, with ready-made rules and dashboards.

## Index

1. [Overview](#overview)
2. [Requirements](#requirements)
3. [Deployment](#deployment)
   1. [Install ActivityWatch](#1-install-activitywatch)
   2. [Install the export script](#2-install-the-export-script)
   3. [Configure the Wazuh agent](#3-configure-the-wazuh-agent)
   4. [Add the rules](#4-add-the-rules)
   5. [Declare the field types](#5-declare-the-field-types)
   6. [Import the dashboard](#6-import-the-dashboard)
   7. [Verify](#7-verify)
4. [Troubleshooting](#troubleshooting)

## Overview

ActivityWatch keeps its data in a local database and exposes it on `http://localhost:5600`; it doesn't write a log file. A scheduled PowerShell script exports finished events to a JSON file that the Wazuh agent reads.

![alt text](image.png)

| File | Purpose |
|---|---|
| `aw-export.ps1` | Exports ActivityWatch events to `C:\ProgramData\AW-Wazuh\activitywatch.json` |
| `activitywatch_rules.xml` | Wazuh rules: app categories, idle/active time, notable activity |
| `activitywatch-dashboard.ndjson` | Overview and report dashboards, visualizations and saved searches |

## Requirements

- Windows 10/11 (64-bit) endpoints with the Wazuh agent installed.
- Wazuh 4.x, self-hosted or Wazuh Cloud. All server steps are done in the Wazuh dashboard.

## Deployment

Run endpoint commands in **PowerShell as Administrator**.

### 1. Install ActivityWatch

Download the Windows installer from the [ActivityWatch releases](https://github.com/ActivityWatch/activitywatch/releases) and run it as the user, with **Start at login** enabled. Check that `http://localhost:5600` shows data.

### 2. Install the export script

Copy `aw-export.ps1` to `C:\ProgramData\AW-Wazuh\` and schedule it every 10 minutes:

```powershell
New-Item -ItemType Directory -Force -Path "C:\ProgramData\AW-Wazuh" | Out-Null
Copy-Item ".\aw-export.ps1" "C:\ProgramData\AW-Wazuh\" -Force

$action  = New-ScheduledTaskAction -Execute "powershell.exe" `
           -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\AW-Wazuh\aw-export.ps1"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName "AW-Wazuh-Export" -Action $action -Trigger $trigger `
                       -User "SYSTEM" -RunLevel Highest -Force
```

### 3. Configure the Wazuh agent

Add this block to the agent configuration: in `C:\Program Files (x86)\ossec-agent\ossec.conf` for one computer, or in the `agent.conf` of an agent group (**Server management → Endpoint Groups**) for many.

```xml
<localfile>
  <location>C:\ProgramData\AW-Wazuh\activitywatch.json</location>
  <log_format>json</log_format>
</localfile>
```

If you edited `ossec.conf`, restart the agent with `Restart-Service WazuhSvc`.

### 4. Add the rules

Add the rules to your environment via the **Rules** tab (**Server management → Rules**): create a custom rules file named `activitywatch_rules.xml`, paste the content of `activitywatch_rules.xml`, save, and restart the manager when prompted.

### 5. Declare the field types

Wazuh sends decoded values as text, so the duration must be mapped as a number. In **Indexer management → Dev Tools**, run both requests before data arrives:

```json
PUT _template/wazuh-activitywatch
{
  "order": 10,
  "index_patterns": ["wazuh-alerts-4.x-*"],
  "mappings": { "properties": { "data": { "properties": {
    "aw_duration": { "type": "float" },
    "aw_user":     { "type": "keyword" },
    "aw_time":     { "type": "keyword" },
    "aw_end":      { "type": "keyword" },
    "aw_domain":   { "type": "keyword" }
  } } } }
}
```

```json
PUT wazuh-alerts-4.x-*/_mapping
{
  "properties": { "data": { "properties": {
    "aw_duration": { "type": "float" },
    "aw_user":     { "type": "keyword" },
    "aw_time":     { "type": "keyword" },
    "aw_end":      { "type": "keyword" },
    "aw_domain":   { "type": "keyword" }
  } } }
}
```

### 6. Import the dashboard

1. **Dashboard management → Index patterns → `wazuh-alerts-*`**: refresh the field list.
2. **Dashboard management → Saved objects → Import**: select `activitywatch-dashboard.ndjson`. If asked, map the index pattern to `wazuh-alerts-*`.
3. Open **ActivityWatch – Overview**. To export, open **ActivityWatch – Activity report** and use **Reporting → Download PDF**.

### 7. Verify

Use the computer for a few minutes, then run the export:

```powershell
Start-ScheduledTask -TaskName "AW-Wazuh-Export"
```

In **Discover**, search `rule.groups:activitywatch` for the last 15 minutes.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `activitywatch.json` stays empty | ActivityWatch isn't running for the signed-in user. Check `http://localhost:5600`. |
| Rules match in the ruleset test but no alerts arrive | Restart the manager after saving the rules. |
| Old events never reach Wazuh | The agent only reads lines added after it started reading the file. New events are sent normally. |
| *"data.aw_duration" is invalid for use with the "Sum" aggregation* | Run step 5, then refresh the index pattern field list. |
| *Could not locate that index-pattern-field* | Refresh the index pattern field list. |
