# Windows events

Windows Security event log XML from the company's workstations, servers and domain
controllers, for XSIAM's Identity Analytics and endpoint detections.

| | |
|---|---|
| Dataset | `microsoft_windows_raw` |
| Sent by | Windows Event Collector: WS-Management over HTTPS 5986 with a client certificate |
| Settings | `windows_events_config` in `config.json`; `WEC_BROKER_URL`, `WEC_PFX_PATH`, `WEC_PFX_PASSWORD` in `.env` |

Setup is in [Windows events](../setup/4-connect-your-tenant.md#windows-events). The Broker
VM's WEC subscription must forward every event ID LogSim sends; if an ID doesn't show up in
XSIAM, check the subscription's filter first.

LogSim builds the WS-Management messages itself, so one machine can send events from
hundreds of computers; each event carries its own `<Computer>`.

## What it sends

| Area | Events |
|---|---|
| Sign-ins | Interactive, network, RDP, service, cached and unlock logons (4624), logoffs (4634, 4647), failures (4625) |
| Kerberos and NTLM | TGT (4768), service tickets (4769), pre-auth failures (4771), NTLM validation (4776), special privileges (4672) |
| Directory | LDAP binds, directory access (4662), directory changes (5136, 5137) |
| Processes and apps | Process creation (4688), SQL and web app service access |

Events cover IDs 1102, 1644, 4624, 4625, 4634, 4647, 4648, 4656, 4662, 4663, 4672, 4688,
4689, 4697, 4720, 4722, 4724–4726, 4728, 4729, 4732, 4733, 4738, 4740–4742, 4756, 4757,
4767–4769, 4771, 4776, 4781, 4886–4888, 4898–4900, 5136 and 5137.

## Threats

The 36 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#identity). What some of them need before they fire is in
[Detections: Windows](../detections.md#windows).

These run only in long-running sessions and are not offered on demand: `rogue_forest_trust`,
`existing_trust_sid_filter_downgrade`, `dcshadow`, `golden_ticket`, `malicious_gpo`,
`wip_irregular_service_tgs`, `lsass_handle_access`, `account_access_removal`,
`psexec_lateral`, `remote_scheduled_task`, `share_enumeration`, `malicious_service_install`.

Attack scenarios also use these scenario events:

| Scenario event | Sends |
|---|---|
| `LOGIN`, `LOGIN_FAILURE`, `LOGOFF`, `LOCKOUT` | 4624 type 2, 4625, 4634, 4740 |
| `NETWORK_LOGON` | 4624 type 3 with a fixed source IP, which ties an IP to a user so IP-based alerts can name the user |
| `KERBEROS_TGT` | 4768 |
| `PROCESS_TREE` | Four 4688s: `WINWORD.EXE` → hidden PowerShell → `cmd.exe` → `certutil` download or shadow-copy deletion |
| `SERVICE_INSTALL` | 4697, a service installed from a suspicious path |
| `CLEAR_LOGS` | 1102, the Security log cleared |
| Any threat key | That threat, for example `DCSYNC` |

## Volume

- One worker runs for each active workstation, plus one for the domain controllers and one
  for threats. `endpoint_cap` (`active: 800`, `core: 500`) sets how many workstations are
  active: 500 core hosts every day, and 300 more that rotate daily. If you turn on
  `user_behavior.onboarding`, a new hire's machine stays idle until their `start_date`.
- `wks_interval_multiplier` (default 10.0) sets how often each workstation sends. See
  [Configuration](../configuration.md).
- Events go out at their own timestamps, so a process's 4689 exit arrives when the process
  exits, and record IDs rise with time on each host, as on a real machine. Scenario and
  on-demand fires are sent at once.
- Each threat is queued whole and sent before normal traffic, so a multi-event sequence is
  never cut short.
- Nothing is dropped. A slow broker pauses only the Windows module (`wec_max_pending`).
  Failed sends are retried, and anything that still can't be delivered shows under "WEC
  delivery" in the health check.

## Format notes

- `_raw_log` is the event XML, not JSON. Extract a field with
  `regextract(_raw_log, "Name='<Field>'>([^<]+)<")`.
- The XML matches real Windows output: single-quoted attributes, lowercase GUIDs, nanosecond
  timestamps and `%%` message codes. Directory changes use the real add and delete pairs
  (`%%14674`, `%%14675`).
- The event message uses real CRLF line endings, because analytics such as *Possible
  Kerberos relay attack* match on them.
- User SIDs come from `user_profiles.*.sid_rid`. A domain controller event names the DC at
  the user's site.
