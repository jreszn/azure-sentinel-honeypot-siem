# Architecture: Azure Sentinel Honeypot

This lab collects Windows failed logon telemetry from an intentionally exposed Azure VM, forwards it to a central workspace, enriches each source IP with geolocation data, and maps the results in Microsoft Sentinel.

## Components

| Component | Role |
|-----------|------|
| Azure VM (Windows 10) | Honeypot. The Network Security Group allows all inbound traffic and the Windows firewall is off. |
| Network Security Group (NSG) | Controls inbound access to the VM. Opened for this lab only. |
| Azure Monitor Agent (AMA) | Runs on the VM and collects Windows Security events. |
| Data Collection Rule (DCR) | Defines which events to collect and where to send them. |
| Log Analytics Workspace | Central log store. Queried with KQL. |
| Microsoft Sentinel | SIEM layer on the workspace. Hosts the data connector, the watchlist and the workbook. |
| `geoip` watchlist | About 54,000 network ranges mapped to country, city and coordinates. |
| Sentinel Workbook | Attack map built from the enriched query (`workbooks/map.json`). |

## Data Flow

```mermaid
flowchart TD
    A[Internet sources] -->|Failed RDP / logon attempts| B[Azure VM: Windows 10]
    B -->|Security events, Event ID 4625| C[Azure Monitor Agent]
    C -->|Collection rules from| D[Data Collection Rule]
    C --> E[Log Analytics Workspace]
    E --> F[Microsoft Sentinel]
    G[geoip watchlist] -->|ipv4_lookup on IpAddress| F
    F --> H[KQL hunting queries]
    F --> I[Attack map workbook]
```

## Step by Step

1. **Exposure.** The NSG allows all inbound traffic, so any internet source can reach the VM.
2. **Event generation.** Each failed logon writes a Security event with Event ID 4625. The event records the source IP address and the account name.
3. **Collection.** The AMA reads the Security log, and the DCR determines which events are sent.
4. **Storage.** Events land in the `SecurityEvent` table of the Log Analytics Workspace.
5. **Detection.** KQL queries in `queries/` filter and summarize failed logons.
6. **Enrichment.** The `geoip` watchlist is joined to each source IP with `ipv4_lookup`, which adds country, city and coordinates.
7. **Visualization.** The workbook plots the enriched results on a map.

## Design Decisions

- **Watchlist for enrichment.** Keeping the GeoIP data inside Sentinel lets queries join to it without calling an external service. In production, a provider or scheduled feed keeps this data current.
- **One central workspace.** Sentinel analytics rules, workbooks and queries all read from the same data, so there is one place to investigate.
- **Exposed VM for the lab only.** The open NSG rule and disabled firewall attract real attack traffic. They are not a production pattern.

## Limitations

- The GeoIP data is a static snapshot, so its accuracy depends on when it was exported.
- Enrichment shows where an IP is registered, not necessarily where the attacker is. Attackers often use proxies or compromised hosts.
- The lab captures only Event ID 4625. Successful logons, process activity and network events would need additional collection rules.

## Next Steps

- Add a Sentinel analytics rule that alerts when one source IP exceeds a set number of failed logons within a set window.
- Schedule the GeoIP watchlist refresh so the workbook reflects current data.
