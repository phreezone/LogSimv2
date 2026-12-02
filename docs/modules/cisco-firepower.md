# Cisco Firepower

**Dataset:** `cisco_firepower_raw`
**Transport:** Syslog (TCP)
**Format:** CEF (ArcSight Common Event Format)

Simulates Cisco FTD/FMC (Firepower Threat Defense / Firepower Management Center) CEF syslog events for the XSIAM `cisco_firepower_raw` dataset. XSIAM auto-parses `cefDeviceVendor="Cisco"` and `cefDeviceProduct="Firepower"` from the CEF header. The `CiscoFirepower_1_3.xif` XIF rule then maps CEF extension fields to XDM. Syslog PRI is `<13>` (facility local0 + informational). The CEF SignatureID (position 4) carries the FTD syslog ID.

### CEF Syslog IDs

| Syslog ID | Event Type |
|---|---|
| `430002` | Connection Statistics (allow/block) |
| `430001` | Intrusion Prevention System (IPS) |
| `411002` | AMP File / Malware detection |
| `410001` | URL Filtering block |
| `430005` | Security Intelligence (DNS block) |

### Hunt-Relevant Extra Fields

These fields are not modeled by `CiscoFirepower_1_3.xif` but are preserved in the raw dataset and available for custom detection rules and threat hunting:

| Field | Description |
|---|---|
| `msg` | Human-readable event description; key field for free-text hunting searches |
| `cs1` / `cs1Label` | Access Control Policy name on connection/IPS/URL/secintel/SMB events; SHA256 hash on malware events (`cs1Label="SHA256"`) |
| `cs6` / `cs6Label` | URL Reputation string on connection/URL/upload/SMB events (`cs6Label="URLReputation"`); Intrusion Policy name on IPS events (`cs6Label="IntrusionPolicy"`); Disposition source on malware events (`cs6Label="DispositionSource"`) |
| `start` / `end` | Connection start and end times in epoch milliseconds |
| `deviceDirection` | Traffic direction: `1`=outbound (LAN→WAN, default); `0`=inbound (WAN→LAN, set on IPS and inbound_block events) |
| `cnt` | Always `1` for individual (non-aggregated) events |
| `requestMethod` | HTTP method on HTTP/HTTPS events: `GET` (browsing/malware/URL), `POST`/`PUT` (uploads) |
| `shost` | Source hostname when available from session context |
| `dhost` | Destination hostname: malware delivery domain, blocked URL domain, or C2 domain |
| `sproc` | Source process name on malware events (browser or suspicious process) |
| `filePath` | Full endpoint path on malware events (e.g., `C:/Users/user/Downloads/fname`) |
| `fileSize` (`fsize`) | File size in bytes on malware events |

### Interface Naming Convention

FTD packet-flow perspective: `deviceInboundInterface` = interface where the ingress packet arrived; `deviceOutboundInterface` = interface where the egress packet departed.
- Outbound (LAN→WAN): `deviceInboundInterface=inside`, `deviceOutboundInterface=outside`
- Inbound/IPS (WAN→LAN): `deviceInboundInterface=outside`, `deviceOutboundInterface=inside`
- Internal (LAN→LAN): both interfaces = `inside`

XIF mapping: `xdm.source.interface = deviceOutboundInterface`; `xdm.target.interface = deviceInboundInterface`

---

## Benign Events

Benign events are dispatched from `_generate_benign_log` with roll-based proportions. The `_base_fields` helper sets `cnt=1`, `deviceDirection=1` (outbound), and zone/interface defaults for all events. `_conn_timing` generates `start`/`end` epoch-millisecond timestamps.

| Event Type | Description | Key Fields | Weight |
|---|---|---|---|
| `connection` | Outbound web browsing (85%) or blocked suspicious port (15%). Browsing: Allow on TCP/80 or 443, 0.5–15 KB request, 20–500 KB response. Blocked: non-standard port (23/137/138/666/4444/31337), Block, cefSeverity=5. | `_syslog_id=430002`, `act=Allow or Block`, `dpt=80/443 or suspicious`, `app=HTTPS/HTTP or UNKNOWN`, `cs2=Allow_Outbound_Web or Block_Suspicious_Ports`, `bytesOut=500–15000`, `bytesIn=20000–500000`, `cs6=url_rep`, `requestMethod=GET` (browsing only), `cefSeverity=3 or 5` | 50% |
| `internal_app_tier` | Two-event chain: user→app-server HTTPS (TCP/443), then app-server→database MSSQL (TCP/1433). Both are internal sessions (both interfaces = inside). May return a list of 2 events. | `_syslog_id=430002`, `act=Allow`, user→app: `dpt=443`, `app=HTTPS`, `cs4=App-Server-Zone`; app→db: `dpt=1433`, `app=MSSQL`, `cs3=App-Server-Zone`, `cs4=DB-Zone`, both `cefSeverity=3` | 13% |
| `inbound_block` | External probe blocked at perimeter. `deviceDirection=0`, zones/interfaces reversed. Ports: 22/23/80/443/445/1433/3389/8080/8443. Duration 0–50 ms (blocked at first SYN). | `_syslog_id=430002`, `act=Block`, `src=external`, `dst=internal_server`, `dpt=probe_port`, `cs3=Internet-Zone`, `cs4=Server-Zone`, `deviceDirection=0`, `deviceInboundInterface=outside`, `deviceOutboundInterface=inside`, `bytesOut=0`, `bytesIn=40–100`, `cefSeverity` by port (6 for 445/1433/3389, 3 for 80/443/8080/8443, 5 for 22/23) | 22% |
| `dns_query` | Benign outbound DNS resolution. UDP/53 to a public resolver (8.8.8.8, 8.8.4.4, 1.1.1.1, 9.9.9.9, 208.67.222.222). Small bytes (~40–100 query, ~80–400 response). | `_syslog_id=430002`, `act=Allow`, `app=DNS`, `dpt=53`, `proto=17`, `cs2=Allow_Outbound_DNS`, `cs6=Trustworthy`, `bytesOut=40–100`, `bytesIn=80–400`, `cefSeverity=3` | 5% |
| `email_traffic` | Outbound email client connection — IMAPS/993 (50%), SMTPS/465 (30%), or SMTP/587 (20%). IMAPS has large bytesIn (downloading mail); SMTP* has large bytesOut (sending). Duration 5–120 seconds. | `_syslog_id=430002`, `act=Allow`, `app=IMAPS/SMTPS/SMTP`, `dpt=993/465/587`, `proto=6`, `cs2=Allow_IMAPS/Allow_SMTPS/Allow_SMTP`, `cs6=Trustworthy`, `cefSeverity=3`, `bytesIn=1000–300000` (IMAPS) or `bytesOut=1000–300000` (SMTP*) | 5% |
| `ntp_sync` | NTP time synchronisation. UDP/123 to a public NTP server (pool.ntp.org cluster). Tiny payload (~48–76 bytes each direction). Duration under 100 ms. | `_syslog_id=430002`, `act=Allow`, `app=NTP`, `dpt=123`, `proto=17`, `cs2=Allow_NTP_Outbound`, `cs6=Trustworthy`, `bytesOut=48–76`, `bytesIn=48–76`, `cefSeverity=3` | 3% |
| `software_update` | Large software patch download from Windows Update, Microsoft Update, or AV definition servers. Very large bytesIn (5 MB–200 MB), small bytesOut. Duration 30 seconds–10 minutes. | `_syslog_id=430002`, `act=Allow`, `app=HTTPS`, `dpt=443`, `cs2=Allow_Software_Updates`, `cs6=Trustworthy`, `cefSeverity=3`, `bytesOut=300–2000`, `bytesIn=5MB–200MB`, `dhost=windowsupdate.com/update.microsoft.com/etc.` | 2% |

---

## Threats

The 30 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `ips`, `malware`, `url_filtering`, `security_intel`, `brute_force`, `ddns_connection`, `large_download`, `dns_tunneling`, `ldap_recon`, `app_control`, `network_anomaly`.

Why the background threats have no analytic is in
[Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `config.json` → `firepower_config.event_mix.threat`. A non-empty list there
replaces the module's built-in list, so add a new threat to both.

## Generated Values

See [value-cardinality.md](../value-cardinality.md) for the full reasoning.

- **Malicious DNS domains** were **three** fixed entries, so every AMP and
  security-intelligence event in a run named one of three hosts. Now generated, with the
  family token preserved (`malware-distro-*` for delivery, `command-control-*` for
  callbacks).
- **Malware file identity** was six fixed dicts. `fname`, `fileType` and `threatname` are
  now generated together, and the AV detection name's prefix matches the file type —
  `JS.Trojan.Nemucod`, `W97M.Downloader.gen`, `Android.Agent.G` — rather than being
  picked independently of it.
- **Large uploads and downloads** now draw from the shared `exfiltration_destinations`
  pool (60 real services) that Check Point, ASA, FortiGate and Zscaler already used.
  Firepower was the one outlier, with three defects: a separate four-entry
  `file_sharing_domains` list (since removed from `config.json`), a destination IP
  unrelated to the domain, and an invented `upload.` / `cdn.` host prefix
  (`upload.pastebin.com` does not exist). Destinations went from 4 to ~130 distinct per 300
  events, each curated IP now falls inside that service's own range so the DNS precursor
  and the transfer name the same host, and links use the service's real format
  (`pastebin.com/raw/...`, `filebin.net/...`). Long-tail destinations are labelled
  `Uncategorized` rather than `File Sharing`.
