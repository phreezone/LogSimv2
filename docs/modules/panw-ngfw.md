# Palo Alto Networks NGFW

PAN-OS traffic, URL filtering, threat and file data logs, sent in the Syslog Collector's CEF
format. XSIAM parses PAN-OS natively, so no content pack is needed.

| | |
|---|---|
| Datasets | `panw_ngfw_traffic_raw`, `panw_ngfw_url_raw`, `panw_ngfw_threat_raw` |
| Sent by | Syslog (TCP) to a Syslog Collector applet with Format = CEF, port 514 by default |
| Settings | `panw_ngfw_config` in `config.json` |

## What it sends

| Traffic | Share | What it is |
|---|---|---|
| Internet egress | 60% | Users to 35 everyday destinations, each with a matching App-ID and URL category, NATed behind the egress pool |
| Internal east-west | 30% | Workstations to servers over DNS, Kerberos, LDAP, SMB, RPC and RDP |
| Perimeter deny | 10% | Internet noise denied inbound |

About 35% of web sessions also write a URL log, tied to the traffic log by `session_id`.
Normal traffic never includes threat logs, because each one raises its own alert.

The firewall shares LogSim's identities and network: clients use their own Infoblox DNS
server, destinations match the DNS answers, each host keeps the MAC address that DHCP gave
it, and a user's web traffic leaves from the same egress IP as their cloud sign-in.

## Threats

The 94 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall). These run only in long-running sessions
and are not offered on demand: `rare_appid`, `threat_default_credentials_http`,
`kerberos_preauth_pattern`, `ntlm_relay_pattern`, `dns_tunnel_pattern`, `ldap_recon`,
`large_download`, `dos_anomaly`, `external_port_scan`, `file_data_web`, `file_data_internal`,
`file_data_ocsp`.

- **Rare detectors are rationed.** Each fires at most once per `rarity_horizon_days` (30 by
  default) at the Realistic level. High-volume detectors (`port_scan`, `port_sweep`,
  `failed_connections`, large uploads, `spam_bot`, `crypto_miner`, `torrent`) aren't capped.
- **Recurring detectors get daily events.** XSIAM sets `_time` to ingestion time for this
  feed, so a detector that needs the same host and destination on several days can't be fed
  by back-dated events. `recurring_rare_ip`, the `recurring_rare_domain*` events and
  `ddns_access` take the first threat slots of each UTC day instead, from one fixed host to
  one fixed destination.
- **SSH habits.** Eight users SSH to their usual jump host every day, which gives the SSH
  rarity detectors a history to compare against.
- **Internet-facing servers.** Internet clients reach the Apache httpd module's web servers
  through `untrust → dmz`, so the firewall and the web logs describe the same servers, and
  the internet-facing detection variants come from them.
- **Signature threats.** Threat-log events use real PAN-OS signature IDs and names. Most
  are grouped into families (`threat_web_rce`, `threat_web_infoleak`,
  `threat_web_detect_only`, `threat_web_sqli_overflow_dos`, `threat_legacy_service_exploit`)
  that pick one signature per fire. Each one raises a native PAN NGFW alert named
  `Name(ID)` after the signature.

### Firing one exact signature

The **Palo Alto Networks NGFW Vulnerabilities** module (`modules/panw_ngfw_vulns.py`) lists
each of its 235 vulnerability signatures as a separate threat, so you can fire one exact
signature. Pick the module under **Fire Individual Threat**, then the signature. Entries are
named `vuln_<id>`; the bare ID also works. Spyware signatures aren't listed. The module
sends nothing in long-running sessions and shares `panw_ngfw_config`. The native alert
`Name(ID)` should appear within minutes; signature 59995 (default credentials) is
informational and never alerts.

### What can't fire over syslog

These traffic-log alerts need Enhanced Application Logging fields, process data or an XDR
agent:

- **Kerberos:** pre-auth failures, user enumeration, weakly encrypted tickets, Kerberoasting
  without SPNs.
- **NTLM:** NTLM relay, machine-account relay, password spray, hash harvesting, rare NTLM
  access.
- **Account state:** sign-in from a dormant account, failed sign-in for a locked-out
  account.
- **Process or agent:** a user accessed an uncommon AppID, rare process created an SSH
  session, suspicious DNS traffic.

## Format notes

**Header and routing.**
`CEF:0|PANW|NGFW_CEF|<sw_version>|<signature>|<type>|<severity>| __firewall_type=firewall.traffic ...`.
The collector routes by `__firewall_type` (`firewall.traffic`, `firewall.url`,
`firewall.threat`, `firewall.filedata`). Don't confuse this with CEF product `ngfw_cef`,
which goes to `panw_ngfw_cef_raw` and is discarded.

**The body isn't rewritten.** Every key becomes a column of the same name, so LogSim sends
both the documented PAN-OS key (`src`, `dst`, `sport`, `rule`, `from`, `sessionid`) and the
dataset column (`source_ip`, `dest_ip`, `source_port`, `rule_matched`, `from_zone`,
`session_id`). It also sends `sub_type` next to `subtype`, because the modeling rule reads
`sub_type` to mark denies and drops as failed.

**No back-dating.** `_time` is always ingestion time; the event time survives only in
`log_time`, `time_generated`, `high_res_timestamp` and `session_start_time`. CEF `rt` isn't
a PAN-OS field, so it's left out unless `emit_rt` is on.

**Severity.** The header severity is a number from 0 to 10. Threat severity words map to
`informational` 0, `low` 3, `medium` 6, `high` 8 and `critical` 10, so the header always
matches the body.

**URL logs.** A cleartext HTTP session's URL log carries the method, user agent, referer and
content type. An undecrypted TLS session shows only the SNI host: `url_domain` with
`http_method=unknown` and no user agent.

**Threat logs.** The header's signature slot, `threat_id` and `threat_name` all carry
`Name(ID)`; a bare numeric `threat_id` is dropped. Each threat shares its session with a
traffic log. When the action ends the session (`drop`, `reset-*`), the traffic log ends with
`session_end_reason=threat` and still shows `action=allow`, as a real firewall does. Web
exploits ride cleartext HTTP on 80 or 8080, because the firewall can't inspect undecrypted
TLS. New signatures with a known ID can be added in `panw_ngfw_config.threat_signatures`.

**File data logs.** `file_data_web`, `file_data_internal` and `file_data_ocsp` each send a
traffic log, a file log and, where there is one, a URL log on one session.

**Sessions.** Interfaces follow the zones a session crosses. Source NAT applies only to
outbound internet traffic. A denied session is a SYN with no reply: zero bytes, one packet
sent, `session_end_reason=policy-deny`.

**What reaches the data model:**

| Column | Data model |
|---|---|
| `source_ip`, `source_port` / `dest_ip`, `dest_port` | `xdm.source.*` / `xdm.target.*` |
| `nat_source`, `nat_dest` and their ports | source and target NAT |
| `source_user`, `dest_user` | `xdm.source/target.user.username` |
| `app`, `app_category`, `app_sub_category`, `technology_of_app`, `risk_of_app` | `xdm.target.application.*`, `xdm.network.application_protocol*` |
| `action` with `sub_type` | `xdm.observer.action`, `xdm.event.outcome` (failed on deny or drop) |
| `bytes_sent` / `bytes_received` | `xdm.source.sent_bytes` / `xdm.target.sent_bytes` |
| `total_time_elapsed` | `xdm.event.duration` |
| `session_id` | `xdm.event.id`, `xdm.session_context_id` |
| `rule_matched` | `xdm.network.rule` |
| `from_zone` / `to_zone` | source / target zone |
| `url_category` | `xdm.network.http.url_category` |

## Zones

The firewall has six zones. An address's zone comes from the role it plays, checked in this
order:

1. Not RFC 1918: `untrust`.
2. An address listed under `panw_ngfw_config.zones.<name>.hosts`.
3. The published DMZ servers: `dmz`.
4. `domain_controllers`: `identity`.
5. `database_servers`: `database`.
6. `internal_servers`: `servers`.
7. `zones.<name>.cidrs`, longest prefix first.
8. Any other internal address: `users`.

Interfaces are `users` ethernet1/2, `untrust` 1/1, `dmz` 1/3, `servers` 1/4, `database` 1/5
and `identity` 1/6. Rules are named for the zone pair (`Allow-Users-to-Servers`,
`Deny-Users-to-DMZ`). To add a zone, set for example
`"zones": {"guest": {"cidrs": ["192.168.150.0/24"], "interface": "ethernet1/7"}}`.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `syslog_port` | `514` | Syslog Collector port |
| `serial_number` | `007051000012345` | Firewall serial, sent as `serial` and `log_source_id` |
| `hostname` | `PA-VM-01` | Firewall name, sent as `log_source_name` and `device_name` |
| `mgmt_ip` | `10.0.0.1` | Management IP |
| `syslog_hostname_format` | `hostname` | Syslog header host: `hostname` or `ipv4-address` (uses `mgmt_ip`) |
| `sw_version` | `12.2.4-h1` | PAN-OS version |
| `content_version` | `8872-8916` | Apps and Threats content version |
| `rarity_horizon_days` | `30` | Days each rare detector waits between fires at Realistic; `0` turns rationing off |
| `vsys` | `vsys1` | Virtual system |
| `emit_rt` | `false` | Also send CEF `rt` |
| `threat_severity_format` | `number` | `severity` as a `number` or a `word` |
| `log_set` | `Full EAL Logging` | The `logset` field |
| `action_source` | `from-policy` | The `action_source` field |
| `interface_lan`, `interface_wan`, `interface_dmz` | `ethernet1/2`, `1/1`, `1/3` | User, untrust and DMZ interfaces |
| `zones` | `{}` | Extra or overriding zones |
| `default_rule` | `Allow-Users-Outbound` | Rule for user-to-internet traffic |
| `nat_pool_cidr` | `203.0.113.0/27` | Source NAT egress pool |
| `domain_controllers` | `["10.0.10.10","10.0.20.10"]` | Domain controllers |
| `threat_signatures` | | Extra signatures: `{key: [id, name, severity, category, subtype]}` |
