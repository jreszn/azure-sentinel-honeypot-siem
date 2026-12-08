# Azure Sentinel Honeypot: Windows Failed Logon Detection and Attack Mapping

A hands-on Microsoft Sentinel lab. A deliberately exposed Windows 10 VM in Azure collects failed logon attempts, forwards them to a Log Analytics Workspace through the Azure Monitor Agent, enriches each source IP with geolocation data from a Sentinel watchlist, and visualizes where the attempts come from on an attack map.

## Skills Demonstrated

- **Azure infrastructure:** Virtual Machines, Network Security Groups, Log Analytics Workspace
- **SIEM:** Microsoft Sentinel, data connectors, Data Collection Rules (DCR), Azure Monitor Agent (AMA)
- **Detection engineering:** KQL (Kusto Query Language) for hunting, filtering and enrichment
- **Threat context:** IP-to-geolocation enrichment with a Sentinel watchlist and `ipv4_lookup`
- **Visualization:** Sentinel Workbook with a map visualization
- **Log analysis:** Windows Security Event ID 4625 (failed logon)

## Architecture

A summary is below. The full write-up is in [`docs/architecture.md`](docs/architecture.md).

```
Internet sources
      │  RDP / logon attempts
      ▼
Azure VM (Windows 10, NSG allows all inbound)
      │  Windows Security events
      ▼
Azure Monitor Agent + DCR  ──►  Log Analytics Workspace
                                        │
                                        ▼
                         Microsoft Sentinel (SIEM)
                         ├── KQL queries (queries/)
                         ├── GeoIP watchlist enrichment (watchlists/)
                         └── Attack map workbook (workbooks/)
```

## Lab Walkthrough

### 1. Environment setup

- Created an Azure subscription and a Windows 10 virtual machine.
- Set the Network Security Group to allow all inbound traffic and turned off the Windows firewall. This is intentional and applies to this isolated lab only. Never do this on a production system.

![NSG inbound rule](docs/screenshots/01-nsg-allow-all-inbound.jpg)

### 2. Generating telemetry

- Failed three logons as `employee` to create Security events.
- Opened Event Viewer and confirmed the Event ID 4625 entries in the Security log.

![Event Viewer 4625](docs/screenshots/02-event-4625.jpg)

### 3. Centralized logging

- Created a Log Analytics Workspace as the central log store.
- Deployed Microsoft Sentinel on top of the workspace.
- Connected the **Windows Security Events via AMA** data connector, which created a Data Collection Rule to forward Security events.

![Data connector status](docs/screenshots/07-sentinel-connector.jpg)

### 4. Detection with KQL

Queried failed logons directly from the SecurityEvent table:

```kql
SecurityEvent
| where EventID == 4625
```

![Failed logons query](docs/screenshots/04-kql-failed-logons.jpg)

All queries used in the lab are saved in [`queries/`](queries/).

### 5. Log enrichment

- Imported a GeoIP CSV as a Sentinel watchlist named `geoip`, with about 54,000 network ranges. The source file is in [`watchlists/`](watchlists/).
- Joined each failed logon's source IP to country, city and coordinates with `ipv4_lookup`.

![Watchlist import](docs/screenshots/08-geoip-enrichment.jpg)

### 6. Attack map

- Built a Sentinel Workbook with a map visualization driven by the enriched query. The workbook JSON is in [`workbooks/map.json`](workbooks/map.json).

![Attack map](docs/screenshots/06-attack-map.jpg)

## Repository Structure

| Path | Purpose |
|------|---------|
| `queries/` | KQL for failed logon hunting, GeoIP enrichment, single-IP investigation and watchlist validation |
| `workbooks/` | Sentinel Workbook JSON for the attack map |
| `watchlists/` | Source GeoIP CSV imported as the `geoip` watchlist |
| `docs/` | Architecture write-up and screenshots |

## Lessons Learned

- Event ID 4625 is the main indicator of failed Windows logons, and it carries the source IP needed for enrichment.
- Forwarding requires both the AMA agent and a DCR. If logs don't appear in the workspace, check the connector status and the DCR first.
- Enrichment turns a raw IP into context an analyst can act on, such as country and city when triaging alerts.
- Raw logs are noisy. Filtering on Event ID and time range, then pivoting on a single IP, is how analysts narrow an investigation.

## Possible Next Steps

- Write a Sentinel analytics rule that alerts when one source IP exceeds N failed logons within M minutes.
- Add a Sentinel incident playbook to notify on high-volume failures.

## Cleanup

All Azure resources for this lab were deleted after the screenshots were captured to avoid ongoing cost.

## Acknowledgements

Based on the Cyber Range lab material. GeoIP data from the [lognpacific-public](https://github.com/joshmadakor1/lognpacific-public) lab repository.
