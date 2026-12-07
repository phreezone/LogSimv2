# Fortinet FortiGate

CEF syslog from a FortiGate 7.6.4: forward traffic, web filter, DNS filter, antivirus, IPS,
application control, WAF, SSL inspection, SSL and IPsec VPN, and admin events.

| | |
|---|---|
| Dataset | `fortinet_fortigate_raw` |
| Sent by | Syslog (TCP), CEF, port 514 by default |
| Settings | `fortinet_config` in `config.json` |

## What it sends

Normal traffic, by default weight:

| Event | Weight | Log type | What it is |
|---|---|---|---|
| Web browsing | 45 | `traffic:forward` | HTTPS with TLS, HTTP method and destination location |
| Inbound block | 18 | `traffic:forward` | Internet probes denied by the implicit-deny policy |
| Web filter allow | 11 | `utm:webfilter` | Requests checked and allowed by FortiGuard |
| DNS | 7 | `utm:dns` | A, AAAA, MX and TXT queries through the DNS filter |
| Admin login | 4 | `event:system` | Mostly successful HTTPS admin logins |
| SSL VPN | 4 | `event:vpn` | Mostly tunnel-up, some login failures |
| NTP | 4 | `traffic:forward` | Time sync |
| Antivirus clean | 3 | `utm:antivirus` | Clean file verdicts |
| SSL inspection | 2 | `utm:ssl` | Certificate inspection for HTTPS sessions |
| IPsec VPN | 2 | `event:vpn` | IKE phase 1 and phase 2 negotiation |

The weights can be changed in `fortinet_config.event_mix.benign`.

## Threats

The 32 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `ips`, `antivirus`,
`webfilter_block`, `waf_attack`, `auth_brute_force`, `app_control_block`, `large_download`,
`dns_tunneling`, `ldap_recon`, `external_port_scan`, `dos_anomaly`, `dlp_block`. Why they
have no analytic is in [Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `fortinet_config.event_mix.threat`. A non-empty list there replaces
the module's built-in list, so add a new threat to both.

## Format notes

**Header.** `CEF:0|Fortinet|Fortigate|v7.6.4|{signature}|{type}:{subtype} {action}|{severity}|`.
The signature is the last five digits of the log ID (`00013` for forward traffic); the full
ID is in `FTNTFGTlogid`. Every event carries `devid`, `deviceExternalId`, `dvchost`,
`FTNTFGTlogid`, `FTNTFGTlevel`, `FTNTFGTsubtype`, `FTNTFGTvd` and `FTNTFGTeventtime`.

**`FTNTFGTeventtime` is required.** The parsing rule sets `_time` from it (event time minus
duration).

**Field names.** Fortinet's own fields take the `FTNTFGT` prefix; standard CEF keys don't.
Some on-device names map to standard CEF keys:

| On the device | CEF key |
|---|---|
| `filename`, `filesize` | `fname`, `fsize` |
| `url` | `request` |
| `agent` | `requestClientApplication` |
| `hostname` | `dhost` |
| `catdesc` | `requestContext` |
| `count` | `cnt` |
| `direction` | `deviceDirection` |
| `status` | `outcome` |
| `virus` | `FTNTFGTvirus` |

**What reaches the data model**, from the FortiGate modeling rule:

| CEF fields | Data model |
|---|---|
| `src`, `spt`, `shost`, `suser` / `dst`, `dpt`, `dhost`, `duser` | `xdm.source.*` / `xdm.target.*` |
| `out` / `in` | sent bytes for source / target |
| `FTNTFGTduration` | `xdm.event.duration` |
| `FTNTFGTpolicyname`, `profile`, `applist` | `xdm.network.rule` |
| `FTNTFGTattack`, `virus`, `vulnname` | `xdm.alert.original_threat_name` |
| `FTNTFGTqname`, `qtype`, `qclass` | `xdm.network.dns.*` |
| `request` with `dhost` and `dpt` | `xdm.network.http.url` |
| `FTNTFGTfilehash` | file MD5 or SHA256, by length |
| `act`, `FTNTFGTutmaction` | `xdm.observer.action` |
| `outcome`, `FTNTFGTresult` | `xdm.event.outcome` |
| `app` | `xdm.network.application_protocol` |
| `FTNTFGTsrccountry`, `city`, `region` | `xdm.source.location.*` |

The source country comes from `FTNTFGTsrccountry`, so every VPN event carries its IP's real
country.

**DGA domains.** The C2 base domain is generated for each source and stays the same for it,
while the subdomain changes with each beacon, as in a real implant. See
[Generated values](../value-cardinality.md).
