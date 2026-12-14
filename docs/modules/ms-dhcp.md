# Microsoft DHCP

Windows DHCP Server audit logs — the `DhcpSrvLog-<Day>.log` CSV every Windows DHCP server
writes. XSIAM has no published analytic for this source; its threats are for hunting and
correlation rules, and the benign leases enrich the network logs with host names and MACs.

| | |
|---|---|
| Dataset | `microsoft_dhcp_raw` (see [Which dataset](#which-dataset)) |
| Sent by | Cribl (raw body), source `b55819e8…`; vendor `microsoft`, product `dhcp` |
| Format | **Bare** CSV rows, Windows Server 2012+ 19-column schema (no syslog header) |
| Settings | `microsoft_dhcp_config` in `config.json` |
| Module | `modules/ms_dhcp.py` |

## Which dataset

Rows are sent under the dedicated Cribl catalog UUID for Microsoft DHCP (`b55819e8…`). Cortex's
"Data source UUIDs" page lists that UUID's dataset as `msft_dhcp_raw`, but the tenant stores it
in **`microsoft_dhcp_raw`** (`_collector_type` `MS_DHCP`). `msft_dhcp_raw` is never created, and
any XQL or correlation rule that names it fails with 403 "Datasets not found". Read
`microsoft_dhcp_raw`. Rows are raw-body: `_raw_log` holds the CSV line and no parsing rule
splits it into columns, so queries extract fields from `_raw_log` themselves.

## Line format

Each event is one bare CSV row. The parser drops any line not matching `^[0-9]+,`, so no
header or syslog framing is added. Columns (WS2012+):

```
ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name,TransactionID,QResult,Probationtime,CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError
```
```
10,12/06/26,08:14:22,Assign,192.168.51.76,FIN-WS-099,F48E38AB12CD,,1975862785,6,,,00A2…,,,,,,0
11,12/06/26,12:31:09,Renew,192.168.51.76,FIN-WS-099,F48E38AB12CD,,3788500728,6,,,,,,,,,0
32,12/06/26,08:14:23,DNS Update Successful,192.168.51.76,FIN-WS-099.examplecorp.local,F48E38AB12CD,,1975862785,6,,,00A2…,,,,,,0
00,12/06/26,07:30:22,Started,,,,,0,6,,,,,,,,,0
```
Date is `MM/DD/YY`, time `HH:MM:SS` (24-hour); MAC is 12 hex chars uppercase, no separators.
**TransactionID** is the DHCP message xid as a **decimal** uint32 (not hex); server-level
events with no client transaction (Started, Authorized, cleanup) carry `0`. **QResult** is `6`
(No Quarantine / NAP not applicable) — the value modern NAP-removed servers emit on every
event, matching a real `00,...,Started,,,,,0,6,...` row. The audit log records only the lease
**outcome** — the DISCOVER/OFFER/REQUEST/ACK packets are not in it (those show in the DNS debug
log and the firewalls).

## Event IDs used

| ID | Description | Meaning |
|---|---|---|
| 00 / 01 | Started / Stopped | Server service lifecycle |
| 10 | Assign | A new lease to a client |
| 11 | Renew | Lease renewed (the dominant event) |
| 12 | Release | Lease released |
| 13 | Conflict | Address already in use |
| 14 | Pool exhausted | Scope out of addresses |
| 17 / 18 | Expired | Lease expired (DNS kept / deleted) |
| 24 / 25 | IP cleanup | Database cleanup begin / stats |
| 30 / 31 / 32 | DNS Update | Request / Failed / Successful (dynamic DNS registration) |
| 51 / 55 | Authorized | AD authorization confirmed |

## What it sends

Renewal-dominated, around the clock; new leases and releases follow office hours.

| Event | Weight | What it is |
|---|---|---|
| Renew (11) | 200 | Clients renewing at T1 — the bulk |
| DNS Update (30→32) | 50 | The server registering a client's forward/reverse record |
| Full lease (10 + 30/32) | 45 | A client powering on: new lease then its DNS registration |
| Release (12) | 18 | Shutdowns / evenings |
| Expire (17/18) | 10 | Stale leases aging out |
| Conflict (13) | 3 | Offered address found in use |
| Denied (15) | 2 | A client denied a lease (deny filter / no matching policy) |
| Server lifecycle (00/01/24/25) | 3 | Start, stop, database cleanup |
| Authorization (51/55) | 2 | AD authorization |

## IPs, host names and MACs match the rest of the estate

Every lease is drawn from the shared device model (`modules/session_utils.py`), not invented
here:

- the client's IP is its reservation-style `_sticky_ip` address (the same one the firewalls
  and Windows logs show; `.1–.19` stay free for gateways, as in a real scope);
- the host name is the device's `hostname` (`FIN-WS-099`, `SALES-LT-001`, …);
- the MAC is `session_utils.host_mac()` — the stable NIC with a real Dell/HP/Lenovo/Apple OUI,
  the same MAC every other feed reports for that host.

So a DHCP `Assign` for `192.168.51.76` lines up with that host's firewall flows and its Windows
4624s, and the `DNS Update` events pair with the MS-DNS module's dynamic-update records. DHCP
scopes are each client's own `/24`. The audit CSV has no server-identity column (it is a
per-server file), so no DHCP server name appears on the wire; servers default to the AD domain
controllers.

## Threats

Correlation-only. Both were validated end to end on 2026-12-14 (fire, ingest, correlation alert), so neither carries the `wip_` prefix.

| Threat | What it sends |
|---|---|
| `dhcp_starvation` | A rogue client exhausts a scope: 20–40 new leases (10 Assign) to spoofed random-OUI MACs with throwaway names, then the pool-exhausted event (14). Not attributable to a user |
| `dhcp_mac_spoof` | A known host name requesting a lease from a MAC that is **not** its stable NIC (10 Assign), and the resulting address conflict (13) while the real host is online |

Bad User mode excludes both (network-level, not a single insider's workstation action), in
`modules/bad_user_policy.py`.

## Sources

- NXLog / Microsoft "Analyze DHCP Server Log Files": the `DhcpSrvLog-<Day>.log` CSV, the
  WS2012+ column order, the Event ID Meaning table and QResult codes.
- Cortex XSIAM "Ingest logs from Windows DHCP": the `^[0-9]+,` parser anchor, vendor=microsoft
  product=dhcp, and the `microsoft_dhcp_raw` dataset.
- Cortex XSIAM "Data source UUIDs": the dedicated DHCP UUID. The page names its dataset
  `msft_dhcp_raw`, but the tenant stores that UUID's rows in `microsoft_dhcp_raw`.
