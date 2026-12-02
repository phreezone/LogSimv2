# Windows Event Log Module

**Dataset:** `microsoft_windows_raw`
**Transport:** WEC (Windows Event Collector) — direct WS-Management over mutual TLS
**Format:** native Windows Security Event XML (`<Event>` … `<System>` / `<EventData>`)

Generates native Windows Security-channel Event XML targeting XSIAM's Identity Analytics (UEBA) engine and endpoint detections. Events are delivered to the Broker VM via the **WEC** transport (WS-Management / HTTPS 5986, mutual-TLS client certificate) — the same protocol as Windows Event Forwarding (WEF) source-initiated subscriptions. Because LogSim builds the SOAP/XML envelopes directly, it can simulate events from hundreds of distinct hostnames on a single machine (each event carries its own `<Computer>` field) — something native WEF cannot do.

- **Rendering:** `_render_event_xml()` uses `lxml` for correct namespace/prefix control and single-quoted attributes, matching real Windows XML byte-for-byte (lowercase GUIDs, nanosecond timestamps, `%%` message codes).
- **Event modeling:** every record is built through `_build_event(event_id, computer, event_data, …)` so `microsoft_windows_raw` modeling rules, correlation rules, and UEBA analytics process it identically to real WEC-collected events. `_raw_log` is the Windows Event **XML** (not JSON) — extract fields with `regextract(_raw_log, "Name='<Field>'>([^<]+)<")`.
- **Covered Event IDs:** 1644, 4624, 4625, 4634, 4647, 4648, 4656, 4662, 4663, 4672, 4688, 4689, 4697, 4720, 4722, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4738, 4740, 4741, 4742, 4756, 4757, 4767, 4768, 4769, 4771, 4776, 4781, 4886, 4887, 4888, 4898, 4899, 4900, 5136, 5137, 1102.
> **WEC subscription filter:** the Broker VM's WEC subscription must **forward the Event IDs** LogSim emits for them to reach XSIAM. If a newly added Event ID (e.g. 1102) doesn't appear in search, confirm it's in the subscription's query filter. See [Windows events](../setup/4-connect-your-tenant.md#windows-events) in the setup guide.
> **WEC subscription filter:** the Broker VM's WEC subscription must **forward the Event IDs** LogSim emits for them to reach XSIAM. If a newly added Event ID (e.g. 1102) doesn't appear in search, confirm it's in the subscription's query filter. See **WEC Transport Setup** in the [README](../../README.md) for broker configuration.

---

## Benign Events

20 benign generators establish the baseline that UEBA analytics train against. They cover:

| Category | Patterns |
|---|---|
| Authentication | interactive logon (4624 type 2), network logon (type 3), remote/RDP (type 10), service (type 5), cached (type 11), unlock (4624 type 7), logoff (4634/4647), failed logon (4625) |
| Kerberos / DC | TGT request (4768), service ticket (4769), pre-auth failure (4771), NTLM validation (4776), special-privilege logon (4672) |
| Directory service | LDAP bind, directory-service access (4662), directory-service changes (5136/5137 with proper `%%14674`/`%%14675` add/delete pairs) |
| Process / app | process creation (4688), SQL and web-app service access |

---

## Threats

The 36 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#identity).

These run only in long-running sessions and are not offered on demand: `rogue_forest_trust`, `existing_trust_sid_filter_downgrade`, `dcshadow`, `golden_ticket`, `malicious_gpo`, `wip_irregular_service_tgs`, `lsass_handle_access`, `account_access_removal`, `psexec_lateral`, `remote_scheduled_task`, `share_enumeration`, `malicious_service_install`.

### Detection requirements

What some of these analytics need to fire is in [Detections](../detections.md#windows).

The renderer writes real CRLF line endings into the event message, because analytics such
as "Possible Kerberos relay attack" parse `action_evtlog_message` with patterns anchored on CRLF.

---

## Endpoint Execution, Persistence & Anti-Forensics

Added for the advanced linked kill chains (Beaconing Implant, Domain Dominance). All are Security-channel events that ingest and parse in `microsoft_windows_raw`.

| `scenario_event` | Event | Description | Key Fields |
|---|---|---|---|
| `PROCESS_TREE` (`MALWARE_EXECUTION`) | 4688 ×4 | A linked process tree — `WINWORD.EXE` → hidden-PowerShell → `cmd.exe` → LOLBin (`certutil` download, or `vssadmin`/`wbadmin` shadow-delete). Each stage's `ParentProcessName` is the prior stage, with realistic command lines. Returns a list. | `NewProcessName`, `ParentProcessName`, `CommandLine` |
| `SERVICE_INSTALL` (`IMPLANT_SERVICE`) | 4697 | A service was installed (malware persistence). Subject defaults to SYSTEM (SCM-brokered); suspicious `ServiceFileName` paths (Temp/Public/encoded PowerShell); auto-start. | `ServiceName`, `ServiceFileName`, `ServiceType`, `ServiceStartType` |
| `CLEAR_LOGS` (`LOG_CLEARED`) | 1102 | The Security audit log was cleared (anti-forensics finale). | `SubjectUserName`, `SubjectDomainName` |
| `NETWORK_LOGON` (`WORKSTATION_LOGON`) | 4624 type 3 | A network logon carrying an explicit source IP — used as an **IP↔user binding** so IP-keyed detections (DNS/SMB) can join to resolve the user for full alert enrichment. | `IpAddress`, `TargetUserName`, `LogonType` |

---

## Scenario Events

The `scenario_event` parameter in `generate_log(config, scenario_event=…, context=…)` drives kill-chain integration. `context` accepts `session_context`, `user_identity` (resolve a specific user), `src_ip` (bind/network-logon source), and `hostname`.

| `scenario_event` | Purpose |
|---|---|
| `LOGIN` / `LOGIN_SUCCESS` | 4624 type-2 interactive logon |
| `LOGIN_FAILURE` / `LOGIN_FAILED` | 4625 failed logon |
| `NETWORK_LOGON` | 4624 type-3 network logon with a pinned source IP (IP↔user binding) |
| `LOGOFF` | 4634 logoff correlated to an open session |
| `LOCKOUT` | 4740 account lockout |
| `KERBEROS_TGT` | 4768 TGT request |
| `SERVICE_INSTALL` | 4697 service installed (persistence) |
| `PROCESS_TREE` | 4688 execution tree (initial access) |
| `CLEAR_LOGS` | 1102 log cleared (anti-forensics) |
| *any threat key* | e.g. `DCSYNC`, `MULTIPLE_SERVICE_TICKETS`, `DELEGATION_CHANGE` |

Multi-event generators (process trees, some threats) return a Python **list** of JSON records; `process_and_send()` renders each to XML and delivers it over WEC. Standalone runs that emit fewer than a full WEC batch should call `_flush_wec_batch(config)` on completion (the dashboard scenario wrapper does this automatically).

---

## Transport Setup

WEC broker configuration (certificate export, subscription URL, subscription filter) is in [Windows events](../setup/4-connect-your-tenant.md#windows-events) in the setup guide. In brief: the Broker VM's Windows Event Collector must be activated, and LogSim's `.env` must supply `WEC_BROKER_URL`, `WEC_PFX_PATH`, and `WEC_PFX_PASSWORD`.

## Delivery and Volume

One worker per active workstation plus a DC worker and a threats worker generate events
into buffers that `generate_log()` drains. `endpoint_cap` (`active: 800`, `core: 500`)
bounds the workstation workers at 5,000 users: 500 core hosts every day (all base-estate
machines first) and 300 slots that rotate daily over the rest. A new hire's machine stays
idle until their `start_date`, and its DC-side events name the DC at their site. User
SIDs come from `user_profiles.*.sid_rid`. This is the only ambient mode: the old
single-threaded mode (`parallel_hosts: false`) has been removed, and the key is no
longer read.

- **Events are released at their own timestamps.** Workers schedule each generated
  sequence into a time-ordered queue and a release thread hands every event out when its
  time arrives, assigning its `EventRecordID` at that moment. Per host and channel, ids
  therefore rise with time exactly as on a real machine (before, ~16% of consecutive ids
  ran backwards), and nothing is ever stamped in the future. A sequence that spans time
  arrives over that time: a process's 4689 exit is delivered when the process exits,
  minutes after its 4688. Scenario fires and other direct generator calls are not
  deferred; they return their events immediately.

- **Volume is set by pacing, not by a cap.** `wks_interval_multiplier` (default 10.0) sets
  how often each workstation emits; see [Delivery: buffers, not limits](../configuration.md).
- **Threats are delivered whole.** Each threat is queued as one unit on its own queue and
  drained before benign traffic, so a multi-event sequence is never cut short and its
  label is exact. They used to share the benign queue, where a full queue cut a threat off
  part-way and it was never retried.
- **No drops.** Workers wait when a buffer is full. A slow WEC broker pauses only the
  Windows module (`wec_max_pending`); WEC POSTs are pooled and retried, and anything still
  undeliverable is counted under "WEC delivery" in the health check.
- **Insane** fires a threat on every threats-worker tick (base interval x
  `threat_interval_multiplier`, 2 s by default). It previously fired none in parallel mode.
