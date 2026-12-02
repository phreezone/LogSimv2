# Cisco ASA Firewall

**Dataset:** `cisco_asa_raw`
**Transport:** Syslog (TCP)
**Format:** Native Cisco ASA syslog (`%ASA-N-MSGID: ...`)

Simulates Cisco ASA firewall syslog messages for the XSIAM `cisco_asa_raw` dataset. The module generates native ASA syslog format; XSIAM's built-in Cisco ASA parsing rule creates the `generalCiscoLog` JSON structure, and `CiscoASA_1_4.xif` maps `_json -> generalCiscoLog.*` fields to XDM. Each message is wrapped with a syslog PRI header using facility local4 (20×8=160) plus the severity digit from the `%ASA-N-` prefix, e.g., `<166>` for informational and `<164>` for warning.

### Timestamp format is mandatory — RFC 5424 / ISO 8601 only

The wire format is `<PRI>YYYY-MM-DDThh:mm:ssZ HOSTNAME : %ASA-N-MSGID: text` — verified genuine against Cisco's own RFC 5424 example (`<166>2018-06-27T12:17:46Z asa : %ASA-6-110002: ...`), standard **non-EMBLEM** format. This is not cosmetic: the Cortex `CiscoASA` **ParsingRule** extracts `_time` **only** when the timestamp matches `%Y-%m-%dT%H:%M:%SZ` (contains `Z`) or `%Y-%m-%dT%H:%M:%S%Ez` (numeric offset). It has **no pattern for the ASA default BSD timestamp** (`Mmm dd hh:mm:ss`). A real ASA out-of-the-box therefore ingests with `_time` unset, silently breaking every time-windowed detection (UEBA, brute-force, port-scan, impossible-travel). To onboard a real ASA to XSIAM you **must** configure `logging timestamp rfc5424` (ASA 9.10+) — the XSIAM Cisco ASA onboarding page omits this, which is the most likely cause of "ASA logs ingest but no analytics fire." The simulator emits this format by design; do **not** revert it to a BSD-style timestamp.

### Format fidelity — verified against official Cisco docs (source of truth)

All emitted message bodies were cross-checked against the Cisco Secure Firewall ASA Series Syslog Messages guide: `302013`/`302014` Built/Teardown (incl. `duration H:MM:SS bytes N reason`), `302015`/`302016` UDP, `106023` deny (`by access-group "ACL" [0x..., 0x0]`), `109005`/`109006` auth (`for user 'user' from ip/port to ip/port on interface`), and the AnyConnect `113019`/`113039`/`722051` — all match, **with one deliberate exception documented under "Source orientation" below**. **ICMP `302020`/`302021`**: Cisco's template is `faddr <addr>/<port> gaddr <addr>/<port> laddr <addr>/<port> [(user)] type <type> code <code>` — the value after each address is a **port** (ICMP carries none, so real ASA logs `/0`) and type/code are **separate trailing keyword fields**. There is no `icmp_seq_num` field. Field *order* deviates deliberately — see the ICMP correction under "XSIAM only models a fixed set of message IDs".

### XSIAM only models a fixed set of message IDs

Per the XSIAM Cisco ASA onboarding doc, XSIAM's ASA analytics **only parse into XDM**:
- **Connections:** `302013`, `302014`, `302015`, `302016`
- **AnyConnect:** `113019`, `113039`, `716001`, `716002`, `722022`, `722023`, `722033`, `722034`, `722037`, `722051`, `722053`

Every ASA analytics detection therefore has to be driven by connection events or AnyConnect session events. **Deny (`106023`), cut-through auth (`109001`/`109005`/`109006`), IDS (`4000xx`), and NAT (`305011`/`305012`) messages are NOT modeled** — they land in `cisco_asa_raw` as raw text (usable for XQL hunting) but never fire an analytic.

> **ICMP `302020`/`302021` are modeled.** They are not in XSIAM's supported list and drive no analytic of their own, but they **do** parse into XDM — `xdm.source.ipv4` and `xdm.network.ip_protocol="ICMP"` both populate — so a malformed one pollutes the baselines the supported messages feed. `parse_cisco()` maps `faddr`→`src_ip` and `laddr`→`dst_ip`, while genuine Cisco puts the *foreign* peer in `faddr`; in genuine order every ICMP event would record an external actor and an internal target. This is the same root cause as the `for`/`to` swap documented under "Source orientation" below, and it is handled the same way: the internal host leads `faddr`. Do **not** revert it to the genuine Cisco field order.

How the catalog threats stay parseable:
- **`failed_connections_burst`** — reworked from `106023` denies to a burst of `302013`+`302014` inbound flows with reason `SYN Timeout` and 0 bytes, and is Non-Analytic. The messages parse, but `parse_cisco` **discards the teardown reason entirely** — there is no reason, outcome or failure field in either `_json` or `generalCiscoLog`, and `xdm.event.outcome` stays null — so XSIAM sees 50–150 **successful** connections. `port_scan` survives the same erasure only because it keys on destination-port breadth rather than on failure.
- **`vpn_impossible_travel`** — reworked from a `109006`→`109005` fail→success door-knock (invisible to XSIAM) to two SUCCESSFUL AnyConnect sessions (`113039`+`722051`) from impossibly-distant IPs. *The fail→success pattern cannot apply to ASA because XSIAM does not parse ASA auth-failure messages.*
- **`external_port_scan`** — REMOVED (it used `106023`; the internal `port_scan` already covers scanning via `302013`/`302014`, and external denies are unparseable).
- **`vpn_bruteforce`** — DELISTED from the threat catalog (no supported AnyConnect auth-failure message exists). Its generator is retained only for the cross-source XQL-hunt scenario that reads the raw `109006` text.
- **Benign** `aaa_auth`/`inbound_block`/ICMP/NAT are intentionally kept as realistic raw-stream noise (they don't parse; harmless).

### Source orientation — a deliberate deviation from genuine Cisco

Genuine Cisco logs an **outbound** connection with the destination leading the `for` clause and the initiator in the `to` clause:

```
Built outbound TCP connection 506986 for outside:17.151.140.30/80 (17.151.140.30/80) to inside:192.168.1.44/61094 (50.197.188.217/61094)
```

Cortex's built-in `parse_cisco()` assigns `for`→`src_ip` and `to`→`dst_ip` unconditionally, so emitting the genuine order makes XSIAM record the **external peer as the actor** on outbound events. Analytics baseline the source entity, so nothing can accumulate.

**The module therefore emits the clauses swapped** (internal host leads `for`). This is intentional — the emit site in `modules/cisco_asa.py` carries a `DO NOT "FIX" BACK` comment. Inbound sessions are unaffected: genuine inbound ASA is already source-first, so only outbound output deviates.

### VPN identity must be a BARE username — no `EXAMPLECORP\` prefix

AnyConnect messages (`113039`/`113019`/`722051`) use `_vpn_user()`, **not** `_ad_user()`. XSIAM's Identity Analytics reduces `EXAMPLECORP\jdoe` to the **domain**, collapsing every VPN user into one identity called `examplecorp`.

With all logins merged into one identity, Tor access becomes that identity's baseline-normal behaviour and **"A Successful VPN connection from TOR"** stops firing. The message *format* (`Group <G> User <U> IP <P>` vs `Group = G, Username = U, IP = P`) makes no difference — both parse identically. Connection-event IDFW parentheticals still use `_ad_user()`; they parse to `dst_fwuser`, which the modeling rule never reads.

## Benign Events

Benign events are dispatched from `generate_log` using weighted random choice. The primary generator `_simulate_benign_office_traffic` picks a service type and builds a `Built` + `Teardown` session pair (or ICMP pair). `_simulate_inbound_block` generates single-line `106023` deny messages. `_generate_anyconnect_vpn_log` generates VPN session start (`113039`) or end (`113019`) messages. `_generate_aaa_auth_log` generates `109001` + `109005/109006` pairs. Duration is formatted as `H:MM:SS` for XIF regex parsing into `xdm.event.duration`.

| Event Type | Description | Key Fields | Weight |
|---|---|---|---|
| `benign_session` | Standard office traffic: Web Browsing (65%), DNS Query (15%), Email Client (10%), SSH (5%), ICMP Ping (5%). Generates `302013`/`302014` Built+Teardown pairs for TCP, `302015`/`302016` for UDP, or `302020`/`302021` for ICMP. NAT/PAT applied for outbound sessions. | Web: `%ASA-6-302013/302014`, `dpt=80 or 443`, duration 5–120s; DNS: `302015/302016`, `dpt=53`, proto=UDP; Email: `302013/302014`, `dpt=25/587/993`; SSH: `302013/302014`, `dpt=22`; ICMP: `302020/302021` | 50 |
| `inbound_block` | External internet probe blocked by outside-in ACL. Single `%ASA-4-106023` deny message per event. | `%ASA-4-106023: Deny tcp/udp src outside:ext_ip/port dst inside:target_ip/port by access-group "ACL_NAME"`, `dpt` one of 22/23/25/80/135/139/443/445/1433/1521/3306/3389/4444/5900/6379/8080/8443, proto TCP (85%) or UDP (15%) | 22 |
| `anyconnect_vpn` | AnyConnect VPN session start (113039) or end (113019), chosen randomly. Session start has 0 bytes; session end has duration 60–3600s and byte counters. | `%ASA-6-113039` (start): `Group <group> User <user> IP <public_ip> AnyConnect parent session started.`; `%ASA-4-113019` (end): `Group = group, Username = user, IP = ip, ... Duration: H:MM:SS, Bytes xmt: N, Bytes rcv: N` — username is **bare**, see "VPN identity" above | 9 |
| `aaa_auth` | AAA authentication request+result pair. `109001` auth start followed by `109005` success (85%) or `109006` failure (15%). | `%ASA-6-109001: Auth start for user 'user' from src/0 to outside/443`; `%ASA-6-109005: Authentication succeeded` or `%ASA-6-109006: Authentication failed` | 5 |
| `ntp_sync` | NTP time synchronisation — UDP/123 Built+Teardown pair from an internal host to a public NTP pool server. Very short duration (0 seconds), tiny bytes (~48–76 each direction). | `%ASA-7-302015/302016: Built/Teardown UDP connection`, `src=internal_host/random_port`, `dst=ntp_server/123`, `duration=0:00:00`, `bytes=48–76` | 6 |
| `internal_traffic` | East-west LAN traffic — workstation to internal file/app/print server (both interfaces = inside). Service types: SMB/445 (30%), RPC/135 (15%), LDAP/389 (15%), HTTP-internal/8080 (15%), MSSQL/1433 (10%), Print/9100 (10%), HTTPS-internal/8443 (5%). Returns Built+Teardown pair. | `%ASA-6-302013/302014`, `src_interface=inside`, `dest_interface=inside`, `dpt=445/135/389/8080/1433/9100/8443`, `bytes_sent=1000–500000`, `bytes_recv=1000–50MB`, `duration=1–300s` | 5 |
| `dhcp_log` | DHCP address assignment/release — `%ASA-6-305011` (translation built) or `%ASA-6-305012` (teardown). Models DHCP client activity seen by an ASA running a DHCP server or relay. Picks built (70%) or teardown (30%). | `%ASA-6-305011: Built dynamic TCP translation from inside:client_ip/68 to outside:nat_ip/port`; `%ASA-6-305012: Teardown dynamic TCP translation ...` | 3 |

---

## Threats

The 29 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `failed_connections_burst`, `ldap_recon`, `rare_port_connection`, `vpn_data_exfil`.

Why the background threats have no analytic is in
[Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `config.json` → `cisco_asa_config.event_mix.threat`. A non-empty list there
replaces the module's built-in list, so add a new threat to both.

