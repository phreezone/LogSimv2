# Feedback on your LogSim fork

Thanks for the work in the fork. We reviewed the new modules against current LogSim `main`
(reviewed 2026-12-04). This note says what we are taking forward, what we are not, and why.
None of the fork's code is being merged directly. The modules we keep will be rewritten on
top of the current shared helpers, because `main` has moved since you forked:

- monthly user rotation and onboarding across 5,000 users
- `env_placeholders`
- a larger Windows module
- XDR orchestration activities

## Taking forward

### Linux Auth: strongest module in the fork
It reads like real `auth.log`:
- sshd, PAM, sudo, su, cron and `useradd`
- audisp SYSCALL/PATH pairs
- correct syslog facilities

It also follows the existing ESXi conventions: the threat table, `get_threat_info()`, and
interval pacing from `threat_generation_levels`. Seeded attacker IPs, so the same brute
forcer recurs, and admin SSH from the management-plane jump hosts are both good calls.

What we will change:
- **Hosts.** The default host table reuses `10.0.10.50/51`, which are already other servers
  in `config.json`. Hosts will come from the config estate.
- **People.**
  - `_person()` sends 22% of events to one fixed "story" user through `ac.actor()`. That
    helper is fork-only.
  - It also falls back to invented names (`jsmith`, `achen`).
  - We will use the shared session pickers, so rotation, the activity bus and Bad User
    focus all apply.
- **Timing.** Multi-line bursts are stamped at one second. They need to be spread out and
  end at or before now.
- **Recurrence.** `user_backdoor` always creates `svc_update`. A fixed name will be learned
  as normal.
- **Threat keys.** They will carry the `wip_` prefix until they are validated in the tenant.

### Windows DHCP and Windows DNS: good wire formats, good idea
- **DHCP.** The DhcpSrvLog CSV columns and the `MSFT 5.0` vendor class are right.
- **DNS.** The PACKET debug-line layout is right, with a Rcv/Snd pair on one XID and
  `(n)label` names.
- **Joins.** Joining both to the same endpoint as the other feeds, with `host_mac()`, is
  exactly the value we want for correlation rules.

What we will change:
- **Per-call context build.**
  - `get_random_host()` and the fallbacks call `build_session_context(config)` on every
    event.
  - At 5,000 users that is the main cost in the module. The session context must be passed
    in.
- **Overlap with Infoblox.** Infoblox already emits DNS and DHCP. The Windows servers will
  serve their own sites (the branch-site DCs), so no query or lease appears twice.
- **DHCP realism.**
  - Leases should follow a lifecycle: assign at first activity, renew at half-lease, release
    at end of day.
  - Transaction IDs should be per transaction, not stable per host.
  - The rogue server should be internal, not a public IP.
  - The event IDs need checking against Microsoft's table.
- **DNS realism.**
  - The response flags word should change with the rcode (NXDOMAIN is not `8081`).
  - The timestamp should be server local time.
- **Pacing.** A per-call probability gives far more threats at a high call rate than at a
  low one. We will use the interval gate the other non-Microsoft modules use.
- **Alert names.**
  - The DNS module maps its threats to Cortex analytics, but its own docstring notes that
    generic-UUID sources get no built-in analytics.
  - "Failed DNS" is not a confirmed alert name.
  - The TXT tunnel is mapped to the rare-domain alert.
  - These will be background threats for correlation rules, not on-demand analytics.
- **Rare domains.** `rare_pair_for_host()` forgets its pairs on restart. Recurring
  detectors need the same pair across days, so we will use the existing persisted
  `beacon_targets()`.

### Cisco Duo: right source, needs a rebuild
Duo is worth having, because authentication data feeds analytics. Supporting both JSON over
HTTP and CEF is also right, since Duo's own log-sync tool emits both. The generator itself
has problems:
- **No pacing.** Unless `benign_only` is set, every call returns a threat burst, at every
  threat level, so there is no benign baseline.
- **Identity.** `_user()` passes `config` into `get_random_user`, which expects a session
  context. Users will most likely come out as the literal `"user"`.
- **Addresses.**
  - Each event gets a new random public IP.
  - Benign traffic comes from a random `10.x` address; Duo sees a public address.
  - The location is always Chicago whatever the IP.
- **Values.**
  - Duo v2 results are `success`, `denied` or `fraud`, so `failure` is not one.
  - `txid` should be a UUID.
- **Missing logs.** There are no administrator or telephony logs. Device enrolment and
  bypass codes live there.
- **Alert names.** The four names in `ANALYTIC_ALERTS` are not Cortex alerts.

The real list is
[Alerts by data source → Duo](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-data-source/duo):
- 25 Identity Analytics SSO alerts, such as SSO Brute Force, SSO Password Spray, IP
  Rotation Pattern in SSO Spray, Impossible traveler - SSO, and SSO with abnormal user agent.
- Each needs a 14-day activation period and a 30-day training period.
- Each fires on behaviour outside a learned baseline: stable OS, browser, ASN, country,
  apps and hours per user.

A Duo generator therefore lives or dies on its benign baseline, which the fork's module
doesn't have.

We will rebuild it on the same design as the existing Okta module, which already targets
19 of those 25 alerts. Duo will be the second factor for ASA VPN, Linux SSH and a few SaaS
apps, with Okta staying as the main SSO.

## Not taking forward

### Template modules
These modules share one template:
- AWS GuardDuty and AWS Security Hub
- Box, GitHub, Salesforce, Slack and Zoom
- Kubernetes Runtime and Database Audit
- NetFlow, Prisma Browser and Vulnerability Scanners

The source list is a useful roadmap. The modules themselves are not close to the real
products:
- **Fake source IDs.** Twelve `SOURCE_IDENTIFIER`s are placeholder hex (`a3b4c5d6e7f8…`,
  `b8c9d0e1f2a3…`). They are not catalog UUIDs, so anything sent over Cribl would be
  rejected or misrouted.
- **Threats can't trigger detectors.** Each threat is one record with an answer-key field
  instead of the activity itself: `"flow_type": "beacon"`, `"downloads_in_window": 50`,
  `"previews_in_hour": 80`. No detector reads those fields. A download burst has to be many
  download events.
- **Invented schemas.** Most use generic field names rather than the vendor's real schema.
  Database Audit is not SQL Server audit format, and Vulnerability Scanners is not a
  Tenable export. GuardDuty is the closest to real.
- **Addresses.** Many use a new random external IP per event, and fall back to
  `10.0.20.50`, which is our print server.

### Other modules
Cisco Umbrella, Cloud Identity Engine, Defender for Identity, Defender for Office 365, Graph
Security Alerts, Microsoft Teams, Idira Vault, Prisma Access, Cloudflare DNS and EDR Agents
are out of scope for this release. Two notes in case you take them further:
- **EDR Agents** writes synthetic telemetry into the real EDR datasets (`msft_defender_raw`,
  `crowdstrike_fdr_raw`). In a tenant with real agents, that blurs real and synthetic data.
- **Prisma Access** writes into the same `panw_ngfw_*_raw` datasets as the PAN NGFW module,
  with a placeholder source ID.

### Shared changes
- **`log_simulator.py`.**
  - CEF-to-JSON conversion on the HTTP path changes the wire format of every module with
    two transports.
  - `also_syslog` sends every event over both pipes.
  - `route_event` swaps module-wide vendor, product and collector settings during a send,
    so two modules sending at once can pick up each other's settings.
  - The correlation-pack scenario entries are tied to a rule pack that differs from the
    tenant's rules.
- **`scenario_orchestrator`** overlaps the existing campaigns and activity bus.
- **`issue_text`** writes explanatory prose into log bodies, which real devices never do.

## If you keep building

What makes a module easy to take:
- Users from the shared session pickers, hosts from the `config.json` estate, and no
  hard-coded IPs or names.
- Real vendor field names, checked against a real sample or the vendor's schema doc.
- A threat is the activity itself (many records) and never an answer-key field.
- Attacker IPs come from seeded `rare_external_ip()` when the same actor should recur.
- Threat pacing from `threat_generation_levels`, with a benign baseline at every level.
- No event stamped after now.
- Alert names only where they are confirmed in Cortex; otherwise `ANALYTIC_ALERTS = {}`.
- Source IDs only from the Cortex data-source UUID list, or the generic UUID plus
  vendor/product.

[docs/extensibility.md](../extensibility.md) covers the module contract.
