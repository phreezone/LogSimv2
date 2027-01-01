# Changelog

Notable changes to LogSim, newest first.

## Browser and OS Versions Follow the Calendar

- **One answer per device.** `modules/device_versions.py` works out each device's macOS, iOS, Android and
  browser version from the date. Okta, Entra ID, Microsoft 365, Duo, Zscaler, Fortinet, Palo Alto, GCP,
  Proofpoint and Firepower all show the same browser for a user's device.
- **The logs match the vulnerability scan.** A device's version changes on the day the scanner says it was
  patched, so the Chrome in its sign-ins is the Chrome the scan reports.
- **Current for years, without a restart.** Versions come from the daily CVE sync, or from the vendors'
  release calendars when the sync is off. They were fixed at Chrome 118-154 and macOS 13 and 14.
- **The browser fits the computer.** A Windows laptop no longer sends a Linux or Safari user agent, and
  frozen user-agent parts follow the vendors: macOS `10_15_7`, `Android 10; K`, `iPhone OS 18_7`.
- **Expect one change.** Nearly every device gets a new user agent when this version first runs.

## Vulnerability Scanner

- **Simulated scans.** `modules/vuln_scanner.py` reports what a vulnerability scan finds on LogSim's
  servers, workstations, IoT devices and out-of-support machines, through XSIAM's Vulnerability
  Ingest API (new transport `vuln_api`). Server findings follow the software each role runs.
- **Current CVEs, daily, without a restart.** `modules/vuln_feed.py` has its own timer that starts
  with LogSim and downloads only what changed at NVD and CISA KEV since the last sync, all
  severities. The next scan includes what arrived. An offline seed covers machines with no
  internet access.
- **Fixes show up.** Devices are patched as the calendar moves, some sooner when a CVE is being
  exploited. Each scan logs what is new and what was fixed since the previous one.
- **Small scans through every day.** With `schedule.enabled` each device is scanned once a week in its own
  slot, five scans a day, and old machines with thousands of findings join two a week.
- **Fixes close their XSIAM issue.** In live mode the issue of a fixed CVE used in real attacks is set to
  `Resolved - Fixed` after a later scan, once it has been open for at least 14 days
  (`integrations/vuln_issues.py`, `resolve_fixed_issues`).
- **Critical, exploited findings keep coming.** Each week a few patched machines are restored from an old
  image and have a critical CVE used in real attacks again (`restored_systems`).
- **Rapid7 InsightVM as a second source.** LogSim can stand in for a Rapid7 console, so XSIAM's own Rapid7
  integration collects assets and findings from it through an engine (`integrations/rapid7_server.py`,
  `rapid7_server`, off by default).
- **Tenable, collected by XSIAM's own integration.** LogSim can stand in for Tenable Vulnerability Management
  (`integrations/tenable_server.py`, `tenable_server`, off by default). The import API stays.
  Both servers name the product, version, path, evidence and fix of a finding, as the real tools do.
- **Only what the integration asks for.** Rapid7's proof is plain text, and Tenable's `software_vulns` and `ssvc`
  are sent only on request, as at the vendors.
- **Duplicate findings for Exposure Management.** All simulated scanners report the same CVEs on the same
  devices from one record (`state/vuln.db`), and also confirm what the connected tenant's real scanners
  report on its real machines (`integrations/real_assets.py`, `real_assets`).
- **Vulnerability scanning has its own screen, under Simulate.** Rapid7, Tenable and Greenbone are switched on one by
  one, and the choice survives a restart. Each has its own box with health checks and setup details, with the address and sign-in details to
  enter in XSIAM (`integrations/scanner_control.py`).
- **A device is new in one scanner at a time.** XSIAM only merges findings on a device it already knows, so the
  second scanner follows two days later (`coverage.second_scanner_after_days`).
- **An internet-facing server.** Every scanner covers a simulated server with a public address. Set
  `LOGSIM_PUBLIC_SERVER_IP` in `.env` to use one you own.
- **The import API plays Greenbone OpenVAS**, a scanner XSIAM has no integration of its own for.
- **Every field of the import API is sent**, including FQDN, MAC address, IPv6 and evidence.
- **Real attacks told apart from proof of concept.** Every finding states its CVE's exploit status.
- **Years of missed patches.** Out-of-support machines report every CVE since their last update,
  with no cap per device.
- **Preview by default.** Nothing is sent until `vulnerability_scanner_config.mode` is `"live"`.
  See `docs/modules/vuln-scanner.md`.

## GCP "API Access From External" Rule Excludes Corporate Egress

- **The rule no longer fires on an employee's own home/phone.** `GCP — API Access From
  External / Non-Corporate IP (v2)` (live id 1809) alerts on a public caller IP that is
  new-this-hour and unique to one principal. In this estate every user's residential (WFH)
  and mobile egress is a *public* IP unique to them, so it passed the unique-IP test and
  re-fired whenever it churned back into the 7-day window on a work-from-home or mobile day —
  dozens of benign alerts/day on a benign-only run. The rule's **main** query now also excludes
  the estate's 47 corporate-egress `/24` blocks (office NAT, residential WFH, mobile carrier)
  derived from `modules/azure_common.py` OFFICES / HOME_POOLS / MOBILE_POOLS. A 6,000-event
  benign sample dropped from 91 unique-per-principal external IPs to 0.
- **Attack detection preserved.** The exclusion is added to the main query only, not the
  `principal_first_seen` sub-query, so employees keep their ≥24h external history and the GCP
  Cloud Pentest scenario's roster attacker still clears the history gate; its Tor IP is outside
  the corporate blocks and still fires (2,000/2,000 attacker IPs survive the exclusion).
- **Kept in sync.** `_local_validation/gcp_corp_egress_exclusions.py` is the single source for
  the block (`--print` emits the XQL fragment, `--check` diffs it against the rule). Re-run
  `--check` after editing any egress pool. Push with the usual correlation-rule deploy.

## Storyboard Follows Each Alert's ATT&CK Mapping (ATT&CK v20.1)

- **Techniques come from the detection.** A threat now lights the techniques its detection
  reports first: the Cortex analytic it targets (as Palo Alto's analytics docs map it) and
  every LogSim correlation rule that catches it (the rule's `mitre_defs`). Its own keyword
  tags follow. 872 of 1,452 threats are now mapped by their detection.
  `modules/detection_mitre.json` holds both maps; `integrations/attack_mitre_sync.py`
  rebuilds it (`--analytics` re-reads the docs; run it with no flags after editing a rule).
- **ATT&CK v20.1.** The board moves from v18 to the release the Cortex docs use: 15 tactic
  columns, with Defense Evasion split into Stealth and Defense Impairment, and Resource
  Development added. `modules/attack_catalog.json` is built from MITRE's STIX data. A revoked
  ID resolves to its replacement wherever it appears (a rule still saying T1562.008 lights
  T1685.002), including events already stored in `state/events.jsonl`.
- **Every fire path reaches the board.** Scenarios, identity campaigns and Bad User fires used
  to be missing from the storyboard; only the module loop and on-demand fire were recorded.
  They now report through `modules/threat_events.py`. Scenario steps that aren't a module
  threat (`LARGE_EGRESS`, `C2_EGRESS`) map through `attack_tags.SCENARIO_STEPS`.
- **Rules on ATT&CK v20.1.** Every correlation rule's `mitre_defs` now uses current IDs,
  names and tactics: 57 rules changed (47 enabled). Revoked IDs are replaced (T1562.008 →
  T1685.002 under Defense Impairment), techniques are filed under a tactic they belong to
  (T1090 Proxy moves from Defense Evasion to Command and Control), and each alert
  description's "MITRE ATT&CK:" line matches. The rule generators build both from one
  `mitre_defs` (`rule_generator_common.mitre_defs_for` / `mitre_text`), and a rule spanning
  tactics declares `mitre_defs`. The four Infoblox DHCP rules had no mapping and now do
  (T1498, T1200, T1557). Push the rules to the tenant with the usual deploy.
- **Every enabled correlation rule is now linked to the threats and scenario steps that raise it** (71 more). AWS, GCP, Okta,
  Cisco ASA, Firepower, Zscaler and Windows now list the rules one fire raises in
  `CORRELATION_RULES`, each checked against a generated fire and the rule's threshold; links
  that fire only some of the time are left out and say why. Alerts the tenant raised for a
  threat (`ANALYTIC_ALERTS_SECONDARY`) now count too. `attack_tags.SCENARIO_STEP_RULES` links
  rules to scenario steps: steps a scenario shapes (an insider's office sign-in, a delivered
  rather than quarantined attachment) and multi-source chains (AWS and GCP kill chains, VPN
  compromise, ransomware precursor, phishing click → Okta sign-in, DNS → firewall C2), each on
  the step that completes it. An entry can name the Nth time a step is recorded in a run, for
  scenarios that resolve a benign domain before the C2 one. `--check` lists the enabled rules
  still unlinked; there are none now.
- **Five new threats for rules nothing could raise** (each `wip_` until it alerts in the
  tenant): Firepower `wip_ips_critical_exploit` (an IPS hit rated severity 9-10; plain `ips`
  is critical on ~40% of fires), ASA `wip_vpn_slow_guessing` (3-9 VPN auth failures from one
  IP, under the brute-force bar), Okta `wip_residential_proxy_rotation` (sign-ins through
  3-5 home-broadband exits in one country, kept inside one 30-minute bin), Proofpoint
  `wip_targeted_phishing_repeat` (3-5 quarantined phishing mails to one user) and
  `wip_repeat_link_clicks` (one user clicking 2-3 threat links). Each raised its rule on 20 of
  20 local fires; they are in the config mixes and Bad User's outside-source lists.
- **Seven rules linked to threats that already raised them:** Zscaler anomalous firewall
  denies (port scan, brute force, port sweep, VPN brute force, RDP lateral), Proofpoint high
  volume of blocked mail (spam campaign), Okta two countries (the two SSO travel threats),
  GCP external IP (the two Tor threats), and the Check Point, Firepower and FortiGate web
  beacon rules (the beaconing-implant scenario's callbacks).
- **Three scenario chains now complete.** The AiTM scenario's Okta sign-ins come from the
  QR phishing mail's sending IP (`aitm_phishing` takes the scenario's attacker IP), which is
  the Okta victim-login rule's join. The phishing kill chain resolves real XTI phishing and
  malware domains instead of three fixed keyword names the XTI version of the Infoblox rule
  never matched, and sends its egress through Firepower as well as ASA, as the victim
  (`LARGE_EGRESS` now takes the scenario's user and host), which the click → Firepower hunt
  joins on.
- **CI.** `python -m modules.attack_tags --check` now also fails on an enabled rule without a
  technique, a revoked ID or a technique under the wrong tactic in a rule, a revoked tag, and
  a stale `detection_mitre.json`, a `CORRELATION_RULES` key that is not a threat, a linked
  rule that is not enabled, and a scenario step entry naming a scenario that does not exist.

## A New Dashboard: ATT&CK Storyboard, Run Control and Plans

The web UI at `/` is now a React + TypeScript app (`dashboard/ui`). The old page is still
available at `/classic`, and it remains the only place that offers training mode.

- **Storyboard.** ATT&CK technique tiles light up as threats fire and fade when they
  haven't been seen recently. Event lanes span 15 minutes to 24 hours. Each technique's
  detail panel shows the last log line LogSim sent for it, and has a button to fire it
  again. Technique tags are in `modules/attack_tags.py`, and a CI check keeps them valid.
  24 hours of history are kept in `state/events.jsonl`.
- **Sources.** Each source has its own on/off switch, level and rate. You can start a group
  of sources from one sheet, run sources for a set number of minutes, reset counters or
  stop everything. A run log (`state/run_log.jsonl`) records who changed what (dashboard,
  classic or MCP), and you can undo changes from it.
- **Plans and schedule.** Saved plans (`state/plans.json`) either add to what's already
  running or replace it. There's a week view, an Up next list, and every job type the
  classic page could schedule. The schedule now survives restarts
  (`state/schedule.json`), and a one-off job that was missed while LogSim was down is
  skipped instead of running late.
- **Ported from the classic page.** Scenarios, Bad User (with a banner on every screen
  while it runs), XDR Attack (runs across several workstations, with a scorecard and
  re-score) and Health (worst areas first, with How to fix links into the docs). Health
  alerts and source errors also appear as toasts.
- **Overview.** A chart line per sending source, with dots marking threats. Each source's
  threat count opens a breakdown by threat type.
- **Docs in the app.** A searchable docs panel opens beside any screen, and each screen
  links to its own docs. There's a light/dark toggle, and a new radar logo.
- **Shipping.** Docker images include the built UI. For installs that run with plain
  Python, each release attaches `logsim-dashboard-ui-<tag>.zip`, which
  `dashboard/ui_fetch.py` downloads on first start. `dashboard/ui/PARITY.md` lists where
  every classic action lives in the new UI. OpenAPI and the MCP server cover the new
  `/api/v1` routes.

## One Threat Budget for the Tenant, Dealt in Rotation

The threat level now sets a budget for the whole tenant instead of a timer for each module
(`modules/threat_scheduler.py`, `threat_scheduler` in `config.json`).

- **No more pile-ups.** Realistic is about 48 threats a day across all running modules,
  shared in proportion to how many detections each feeds and fired at random times. Each
  module used to fire on its own fixed clock, so modules started together fired together,
  and every new module added more threats.
- **Every detection gets a turn.** Threats are dealt by the detection they target: never-fired
  first, then the longest-waiting, never the same one twice within 24 hours. Random draws
  had left some detections unfired for months (Azure Activity's catalog took about three
  years to come round on Realistic); now every detection comes round about every 20 days.
- **Survives restarts.** The rotation is saved in `state/threat_scheduler.json`.
- `GET /api/threat_scheduler` shows each module's share and how much of its rotation has
  fired. Insane, Bad User runs, scenarios and on-demand fires are unchanged, and
  `threat_scheduler.enabled: false` restores the old per-module timers.
- PAN-OS Vulnerabilities and Entra ID Protection had no background threats; while they run
  they now get a share of the budget too.

## Microsoft Entra ID & Office 365 — Seven Native Feeds over the Cribl Receiver

New modules emit Microsoft records in the shapes XSIAM's own collectors store:
- Graph sign-ins and Graph directory audit.
- O365 Management Activity for the Azure AD, Exchange Online, SharePoint/OneDrive, DLP
  and General workloads.

All share LogSim's user model, so an Entra sign-in, a Windows logon and a Zscaler session
belong to the same person. Details: [Entra](docs/modules/microsoft-entra.md) and
[Microsoft 365](docs/modules/microsoft-365.md).

- **New transport `cribl`.** Records post straight into XSIAM's integrated Cribl receiver
  (`integrations/cribl_direct.py`), each under its feed's catalog Source-Identifier, and
  land *parsed* in the native dataset. They're eligible for analytics once the Microsoft
  content packs are installed. No Cribl Stream instance or Microsoft tenant is involved;
  set `CRIBL_COLLECTOR_URL` and `CRIBL_TOKEN` from XSIAM's free Cribl integration (see
  `.env.example`).
- **Episode-based threat rate.** Microsoft threats fire as wall-clock Poisson episodes
  after a benign warmup, so rate doesn't depend on poll frequency or burst size.
- **Identity Threat Campaigns** (Threats & Scenarios → Run Attack Scenario): 21 cross-feed kill chains (BEC, ransomware,
  OAuth abuse, golden SAML, AiTM token theft, hybrid on-prem→cloud, and more) that span
  the Graph, O365 and Windows datasets. They're sent over Cribl and WEC together.

## Firewall Management Plane — Device Administration on All Four Firewalls

ASA, FortiGate, Check Point and Firepower now carry a device-administration baseline
from one shared operations team (`modules/mgmt_plane.py`): admins on an admin subnet,
jump hosts, a nightly config-backup job and an SNMP poller. On top of that are five
threats from the management-plane detection patterns:
- admin login from an unexpected source;
- configuration or route change (rogue next hop, permit-any, capture/tunnel);
- logging suppressed for a window — the device really goes silent, then re-enables;
- scripted config harvesting across several devices;
- SNMP from anything but the poller.

The vendor message IDs and where each lands in XSIAM are in
[docs/firewall-management-plane.md](docs/firewall-management-plane.md).

## Windows — SMB Remote Execution, and Record IDs That Follow Time

- **New events:** share access 5140/5145, scheduled task created/deleted 4698/4699, and
  System-channel service install 7045, alongside 4697.
- **New threats:** PsExec / Impacket smbexec lateral movement, atexec remote scheduled
  task, SMB share enumeration, malicious service install.
- **New baseline:** server-side share audit on every file-server logon, plus updater
  scheduled tasks and service installs a few times a month per host, with stable
  per-host task names.
- **Time-ordered release.** Workers schedule events and a release thread hands each one
  out when its timestamp arrives, assigning its `EventRecordID` at that moment. Per host
  and channel, IDs now rise with time as on a real machine; about 16% of consecutive IDs
  used to run backwards. A sequence arrives over its own duration: a process's 4689 exit
  lands when the process exits.
- **Single-threaded mode removed.** The per-host workers are the only ambient path, and
  `parallel_hosts` is no longer read. The subscription filter must now include the
  System and PowerShell/Operational channels (see
  [Windows events setup](docs/setup/4-connect-your-tenant.md#windows-events)).

## Timing — Nothing Is Stamped in the Future

A debug pass found multi-event sequences built as "start now, add gaps", which shipped
their tails ahead of wall clock:
- Windows process exits and AdminSDHolder chains: ~9 minutes ahead.
- Okta MFA bombing: ~90 seconds ahead.
- Okta "SSO at an unusual time": hours ahead between 00:00 and 05:00 UTC.

Every generator now ends at or before now, and training packs keep time-of-day events
inside their window. Rates were also corrected:
- FortiGate's legacy admin login: from ~3,500 to ~40 a day.
- Windows software-install registrations: from ~1,300 to a few a month per host.

## Okta — Break-Glass Account Use

`break_glass_login`: an emergency-access account (`okta_config.break_glass_accounts`)
signs in password-only from a non-corporate address, opens the Admin Console, then
grants Super Administrator to a regular user or creates an API token. These accounts
exist only for an IdP outage, so any authentication by one is the finding.

## On-Demand Threats — Analytics Only

The dashboard's **Fire Individual Threat** panel, the MCP `list_module_threats` /
`fire_event` tools and the CLI "specific threat" menu now offer only threats that are built
to trigger an XSIAM analytics alert (XDR Analytics or Analytics BIOC). Everything else —
signature and policy blocks, correlation-rule and hunt-only patterns, benign baselines —
keeps running in long-running module sessions, just not on demand.

- **One mapping per module.** Each threat either names the analytic it targets or is
  background-only: `ANALYTIC_ALERTS` in AWS, GCP, Okta and Windows; the existing
  `analytic` / `xsiam_alert` fields in the firewall modules, which ASA now shares via
  `get_threat_info()`. `modules/threat_catalog.py` reads both. Mappings follow
  the published Cortex analytics list for each data source, using the alert names XSIAM raises.
- **The dropdown groups threats by target analytic**, lists only modules with at least one
  (with a count), and a successful fire reports the alert to look for.
- **Proofpoint, Infoblox and Apache httpd offer nothing on demand.** Cortex publishes no
  analytics for those data sources; their alerts come from correlation rules and threat intel.
- **`POST /api/modules/<name>/fire` rejects** a threat with no analytic (HTTP 400).
  `GET /api/modules/<name>/threats` still returns `threats` (event names) and adds
  `options` (`[{event, alert}]`).
- **The `[Non-Analytic] ` prefix is retired.** It was only a dropdown hint. Old prefixed
  names are still accepted. Removing it also fixes ASA's threat counter, which never
  counted its non-analytic threats because the generator returned the unprefixed name.
- **Renamed:** Windows `wip_as_rep_roasting`, `wip_dmsa_privesc` and
  `wip_sensitive_password_reset` became `as_rep_roasting`, `dmsa_privesc` and
  `sensitive_password_reset`, dropping the work-in-progress prefix. The old names still dispatch.
- **Reclassified:** `ftp_large_exfil` (Firepower, Check Point, FortiGate) now targets
  *Large Upload (FTP)*. ASA `ldap_recon` is background-only,
  matching Firepower and Check Point: LDAP enumeration is an XDR-agent detection.

Coverage: 310 of 457 threats are offered on demand.

## Value Cardinality — Generated Domains, Files, Cloud IDs and User-Agents

Long runs previously recycled a small number of values, which quietly defeats every
detection that reasons about novelty ("never-seen host", "rare destination", "new C2
infrastructure", "uncommon user-agent"). Rarity cannot come from weighting a 25-entry
list, only from cardinality. Details and the full rationale in
[docs/value-cardinality.md](docs/value-cardinality.md).

- **Threat domains are composed, tokens preserved** — `modules/threat_domains.py` builds
  domains around 28 threat families (`command-control-relay.top`,
  `cdn.credential-stealer-api.icu`). Nine tokens are matched as literal substrings of
  these names by five correlation rules, so the family token is reproduced verbatim and is
  a **contract** — the token leads and everything else varies. ~850 distinct domains per
  1,000 draws, versus 25 fixed.
- **Four detections that could never fire now can** — the shipped pools had
  `phish-kit-host.ru` where the rules match `phishing-kit`, and
  `ransomware-payment-page.biz` where they match `ransomware-payload`. Near misses,
  two rules each.
- **File names and attachment types** — `modules/threat_files.py` composes business
  document names and malware lures with the content type always matching the extension.
  The malicious extension mix now spans the whole OR-chain the Proofpoint malware rule
  matches, including `.lnk` and `.iso` container delivery, which the old macro-document
  templates never produced.
- **Cloud identifiers** — `modules/cloud_ids.py` generates correctly-shaped AWS/GCP ids
  (`i-` + 17 hex, `AKIA`/`ASIA` keys, 12-digit accounts) and grows the `aws_config` pools
  at startup: instances 26 → 400, volumes 26 → 600, snapshots 26 → 900, GCP service
  accounts 5 → 60. VPCs deliberately stay in the low tens, because a real estate has few.
  Your own AWS account ID never changes — only *foreign* accounts vary.
- **Browser user-agents** — `modules/user_agents.py` composes agents with a realistic
  version spread. **Okta now reports each user's own device agent** instead of a random
  one per event, which previously made every user look like they owned 33 browsers —
  backwards for "new device for this user".
- **File-sharing destinations** — the shared `exfiltration_destinations` pool used by
  every network module grew from 25 to **60 real services**. They stay real rather than
  generated because the Infoblox unsanctioned-cloud-storage rule matches them as literals;
  three of its literals (`filebin`, `transfer.sh`, `send.now`) were absent from the
  project until now. Firepower's large upload/download generators moved onto this pool
  from a separate four-entry list, which also fixed a destination IP that was unrelated to
  the domain and invented hosts like `upload.pastebin.com`.
- **Per-host Windows LSASS PID** — was `584` on every host in the estate; now derived per
  host (stable across restarts, multiples of 4 as Windows allocates).
- **`infoblox_threats.generated_share`** (default `0.75`) tunes how much threat traffic is
  generated versus drawn from the curated pools. Set it to `0` to pin everything back to
  `config.json`. See [docs/configuration.md](docs/configuration.md).
- **Correctness fixes found while auditing** — `Windows NT 11.0` does not exist (Windows 11
  reports `NT 10.0`); Safari and macOS versions are now paired (Sequoia ships Safari 18,
  not 17); and a benign business sender can no longer be an adult or gambling domain.

## Correlation Rules — Replacements in `XSIAM imports/`

Five rules in `XSIAM imports/` are **replacements** for rules that could never fire. If you
have imported the originals into a tenant, the new versions are additive — import them,
confirm they fire, then disable or delete the originals.

| New rule | Replaces | Why the original could not fire |
|---|---|---|
| `Cisco Firepower - IPS Event with Critical Severity (v2)` | rule id **72** | Filtered `cefName = "Intrusion Detected"`. Real FTD/FMC CEF carries the eStreamer eNcore name `INTRUSION EVENT`. |
| `Cisco Firepower - Malicious File Transferred (v2)` | rule id **75** | Filtered `cefName = "Malicious File Detected"`. FTD emits `FireAMP Event`. |
| `Cisco ASA - High Volume of Failed Inbound Connections from One IP (v2)` | `... Denied Inbound Connections ...` | ANDed a `106023` raw match with `xdm.observer.action = "Deny"`. The ASA parser never sets that value; it produces only `Built`, `Teardown` and null. |
| `DNS C2 Kill Chain - NXDOMAIN Storm + Outbound Firewall Activity (v2)` | same name | Suppression named a column its own `fields` stage dropped, so it errored on every run; and it matched ASA `dst_interface = "inside"`, i.e. traffic *inbound* to the host, in a rule about outbound activity. |
| `GCP - API Access From External / Non-Corporate IP (v2)` | same name | Same suppression defect, plus it grouped by event description rather than by the caller, so the alert carried no address entity at all. |

Also corrected in the replacements: direction on the Firepower IPS rule (`src` is the
external attacker, so it maps to `action_remote_ip`, not `action_local_ip`), username
normalisation so `EXAMPLECORP\\user` and `user@examplecorp.com` group into one case, and
`cs3`/`cs4` no longer mapped as interfaces on FireAMP rows where they mean disposition.

Later fixes to the live rules cover the issue's URL field, ASA rules that read connections
backwards, substring private-IP tests, and fields mapped to nothing.

Two authoring notes, learned the hard way and worth knowing if you write your own:

- A **CUSTOM-mapped rule needs an explicit `| fields` stage**. Without one it saves,
  validates, runs — and produces nothing, with no error.
- **`suppression_fields` must name output columns**, not `xdm.*` columns the query aliases
  away, or the rule fails every run.

## Advanced Linked Kill Chains & Enrichment
- **6 new advanced scenarios** (18–23), each built around a single pivot entity for clean case stitching: Domain Dominance, Beaconing Implant, Server Breach → Cloud, Cloud Ransomware, Perimeter Intrusion, and Identity Attack → Cloud — see [docs/attack-scenarios.md](docs/attack-scenarios.md)
- **New telemetry:** Windows 4697 (service install), 1102 (log cleared), and 4688 process trees; Zscaler web-layer C2 beacon (`zscaler_nssweblog_raw`); AWS KMS key destruction, IMDS/SSRF credential theft, and `AssumeRoleWithSAML` federation
- **Full alert-field enrichment** — IP-keyed DNS/SMB detections resolve the user via a 4624 network-logon binding (`actor_effective_username`); AWS identity-scenario stages pin the victim principal; user-less external-attacker rules left correctly user-less
- **Single-pivot pinning** — firewall (port scan / denied inbound / VPN brute force) and AWS (ransomware, SAML) generators honor a pinned attacker IP / principal so all stages of a chain group into one case
- **Cross-identity pre-staging** — Okta↔AWS and on-prem↔cloud chains carry the matching identity value on both sides, ready for XSIAM's identity-unification feature to merge them automatically

## Windows Events Module
- New module generating native Windows Security Event XML for XSIAM UEBA/Identity Analytics detection testing
- **WEC transport** — delivers events directly to the Broker VM via WS-Management (HTTPS/mutual TLS), bypassing the need for Filebeat/XDRC
- Multi-hostname simulation — generates events from 500+ simulated hostnames on a single machine, each with a unique `<Computer>` field
- Parallel internal threading — separate DC, workstation, and threat workers with output queue for consistent delivery
- 20 benign generators covering interactive logon, network share, RDP, service, cached, unlock, logoff, process creation, DC Kerberos, DC directory service, LDAP, NTLM, SQL, and web app access patterns
- 21 threat generators targeting 14+ XSIAM UEBA detections
- Event XML validated field-by-field against real Windows events from production DCs (single quotes, lowercase GUIDs, `%{GUID}` ObjectName format, nanosecond timestamps, correct `%%` code rendering in message fields)
- 5136 directory service events use proper delete/add pairs (`%%14675`/`%%14674`) matching real AD modification patterns
- Filebeat transport removed — WEC is the primary transport for Windows events

## XSIAM Detection Completeness
- All brute force generators (10 across Okta, ASA, Check Point, Fortinet) now end with a successful login
- All password spray generators (3 in Okta) now end with one successful auth from a random target user
- All port scan generators (5 across ASA, Check Point, Firepower, Fortinet, Zscaler) now include 1-2 successful connections after blocked probes
- RDP lateral generators (Firepower, Zscaler) converted from all-blocked to blocked-then-success sequences

## Flask Dashboard
- Full web UI with real-time module control, metrics, event timeline, and threat breakdown
- Per-module and global rate sliders (logarithmic scale: 0.1/sec to 10,000/sec)
- Per-module and global threat level controls with live updates (no restart needed)
- Job scheduler for timed module start/stop, rate changes, and scenario execution
- Health check system validating all transport connections and credentials
- "Start All" correctly propagates both threat level and event rate to all modules
- Per-card threat level dropdowns stay in sync with backend state

## Performance
- **Batched HTTP collector and Cribl sends** — many events per request (newline-delimited / gzip NDJSON, ≤1,000 events and ≤1 MiB per request) instead of one request per event. Against a 50 ms-latency collector: HTTP 145 → ~19,000 events/s, Cribl 143 → ~9,400 events/s. One event per request also could never exceed the collector's 400 requests/s limit.
- **Per-transport sender lanes** — HTTP and Cribl have their own queues and sender pools (`BATCH_SEND_WORKERS`), so a slow collector no longer holds syslog behind it (1,500 syslog events beside an HTTP backlog: 10.4 s → 0.2 s)
- **Hot-path caches** — memoised identity-cohort lookups (Exchange generation 1,000 → 20,000 events/s; other Microsoft feeds 2.5–3×) and a once-per-session AWS IAM pool merge (1.5×)
- **Batched syslog writes** — syslog has its own sender lane and writes many newline-framed lines per TCP `sendall` (≤256 KB, lines never split), with a lock per (host, port) instead of one global lock. Local sink: 1 module 8,000 → ~170,000 events/s, 4 modules on 4 ports 7,000 → ~190,000 events/s
- Persistent TCP syslog connections — reuses a single socket per (host, port) instead of connect/send/close per message
- Cached boto3 S3 client — reuses HTTPS connection pool instead of creating a new session per upload
- Rate-aware worker loop subtracts elapsed time from sleep interval so generate + send latency doesn't inflate cycle time

## GCP Cloud Audit Logs
- @type proto annotations auto-injected into request/response bodies via centralized lookup table
- Long-Running Operation (LRO) support — async operations produce paired first/last audit entries with shared operation IDs
- 6 new benign generators (Dataproc, Cloud Scheduler, Cloud Tasks, Firestore)
- New threat generators: OAuth consent screen abuse, budget alert deletion
- Workspace login failures diversified to 6 variants (wrong password, invalid TOTP, security key timeout, SAML failure, account suspended, device compliance)
- Benign permission denied generator with 6 denial variants across storage, compute, bigquery, secretmanager, iam, cloudkms

## Threat Classification
- Removed benign events that were incorrectly registered as threats: AWS `ASSUME_ROLE_WITH_SAML`, GCP `WORKSPACE_LOGIN_SUCCESS`/`WORKSPACE_LOGIN_FAILURE`, Okta `benign_retry`/`mfa_factor_update`/`policy_rule_update`/`device_assigned`/`new_device_enrolled`/`zone_update`
- Threat names now indicate Tor involvement when it's the primary detection signal (e.g., `tor_zone_bypass_access`, `tor_admin_app_pivot`)
