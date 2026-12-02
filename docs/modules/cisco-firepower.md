# Cisco Firepower

CEF syslog from Cisco Firepower Threat Defense and Firepower Management Center: connections,
IPS, AMP file malware, URL filtering and Security Intelligence.

| | |
|---|---|
| Dataset | `cisco_firepower_raw` |
| Sent by | Syslog (TCP), CEF, port 514 by default |
| Settings | `firepower_config` in `config.json` |

## What it sends

Normal traffic, by share of events:

| Event | Share | What it is |
|---|---|---|
| Web browsing | 50% | Mostly allowed 80/443; some blocked connections to suspicious ports |
| Inbound block | 22% | Internet probes blocked at the perimeter |
| Internal app tier | 13% | User to app server on 443, then app server to database on 1433 |
| DNS | 5% | Queries to public resolvers |
| Email | 5% | IMAPS, SMTPS and SMTP submission |
| NTP | 3% | Time sync |
| Software updates | 2% | Large downloads from Windows Update and AV servers |

## Threats

The 30 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `ips`, `malware`,
`url_filtering`, `security_intel`, `brute_force`, `ddns_connection`, `large_download`,
`dns_tunneling`, `ldap_recon`, `app_control`, `network_anomaly`. Why they have no analytic
is in [Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `firepower_config.event_mix.threat`. A non-empty list there replaces
the module's built-in list, so add a new threat to both.

## Format notes

The CEF header names vendor `Cisco` and product `Firepower`, and the signature ID carries the
FTD syslog ID:

| Syslog ID | Event |
|---|---|
| `430002` | Connection (allow or block) |
| `430001` | Intrusion event |
| `411002` | AMP file malware |
| `410001` | URL filtering block |
| `430005` | Security Intelligence (DNS block) |

**Interfaces** follow the packet's path: outbound traffic is `deviceInboundInterface=inside`,
`deviceOutboundInterface=outside`; inbound and IPS events are the reverse; internal traffic
is `inside` on both. `deviceDirection` is `1` outbound and `0` inbound.

**Fields for hunting.** These stay in the raw dataset but aren't mapped to the data model:

| Field | Holds |
|---|---|
| `msg` | Readable event description |
| `cs1` | Access control policy; the SHA256 on malware events |
| `cs6` | URL reputation; intrusion policy on IPS events; disposition source on malware |
| `start`, `end` | Connection times in epoch milliseconds |
| `requestMethod` | `GET` for browsing, `POST`/`PUT` for uploads |
| `shost`, `dhost` | Source host; destination domain (malware, blocked URL or C2) |
| `sproc`, `filePath`, `fsize` | Process, path and size on malware events |

**Generated values.** Malicious domains, malware file names, file types and detection names
are generated rather than taken from short fixed lists, and the detection name matches the
file type (`JS.Trojan.Nemucod` for a script). Uploads and downloads use the shared
`exfiltration_destinations` pool, so the DNS lookup and the transfer name the same service.
See [Generated values](../value-cardinality.md).
