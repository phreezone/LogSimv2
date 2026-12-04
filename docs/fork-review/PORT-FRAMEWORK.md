# Port framework: Linux Auth, Cisco Duo, Windows DHCP, Windows DNS

How the four fork modules we decided to keep come into LogSim: the gates every port must
pass, the order to port in, a plan for each source, and the decisions still open.

**Ground rule.** We do not copy the fork's code. Each port is a new module written against
our helpers, our estate and our conventions. The fork serves as a reference for wire format
and threat ideas only.

---

## 1. Where the fork stands against our tree

The fork branched from our code at roughly the 5,000-user-estate point, before the monthly
rotation landed. Since then the two trees have drifted:

- **We have, and the fork lacks:** `integrations/env_placeholders.py`; monthly user rotation
  and onboarding in `session_utils` (`pickable_users`, `rotation_pool`, `is_new_hire`,
  `user_office`, `site_dc`, `on_trip`, `ip_owner` and others); `xdr_orchestration/activities.py`;
  about 1,100 more lines of `windows_events.py`.
- **The fork has, and we lack:** fork-only helpers that the four modules call:

| Fork helper | Used by | What it does | Our replacement |
|---|---|---|---|
| `azure_common.actor()` / `story_stage()` | Linux (`_person`) | Sends 22% of events to one fixed "story employee" | `correlated_or_random_user`, `get_random_user`; `focus_*` under Bad User |
| `session_utils.get_random_host()` | DHCP, DNS | Calls `build_session_context(config)` **on every call** | Require `context["session_context"]`; use `get_random_user` / `correlated_or_random_user` |
| `session_utils.rare_pair_for_host()` | DNS | Rare (domain, IP) per host, kept in a dict that is lost on restart | `beacon_targets(module)` / `stable_beacon_pairs()` (persisted), `rare_domain()`, `rare_external_ip(seed)` |

A git merge is therefore off the table. Every port is a fresh module on top of current
`main`.

The fork also changed `log_simulator.py`. **None of these changes come across:**

- `cef_to_json` on the HTTP path. It silently changes the wire format of every module that
  offers two transports.
- `also_syslog`, which sends every event over both pipes.
- `route_event`, which swaps module-wide `XSIAM_VENDOR`/`PRODUCT` and `collector_id` during a
  send. Two modules sending in parallel can pick up each other's settings.
- The correlation-pack scenario entries. The tenant is our source of truth for rules.

---

## 2. Port gates

A ported module merges only when it passes every gate. Use this as the PR checklist.

### G1. Module contract
Follow [docs/extensibility.md](../extensibility.md):
- `NAME`, `DESCRIPTION`, `CONFIG_KEY`, `XSIAM_VENDOR`/`XSIAM_PRODUCT`, `NATIVE_TRANSPORT`,
  `SOURCE_IDENTIFIER`.
- `generate_log(config, scenario=None, threat_level="Realistic", benign_only=False, context=None, scenario_event=None)`.
- It returns `(logs, event_name)` for threats.

### G2. Identity comes from our pickers only
- Users come from `get_random_user` / `correlated_or_random_user` on
  `context["session_context"]`. They then respect rotation, onboarding and lifecycle
  cohorts.
- Under Bad User, the `focus_user` / `focus_host` / `focus_source_ip` / `focus_egress_ip`
  helpers win.
- Logon-type events publish to the activity bus (`publish_activity`). Follow-on events
  consume from it.
- **Never invent users.** The fork falls back to names such as `jsmith`, `achen` and
  `user`. Never fall back to a hard-coded IP: the fork's `10.0.20.50` is our `print01`.
- **No module may call `build_session_context` per event.** At 5,000 users this is the
  biggest performance risk in the fork's DHCP and DNS modules.

### G3. Hosts and addresses come from the estate
Hosts and addresses come from `config.json`: `sites`, `domain_controller_hosts`,
`server_roles`, `management_plane`, and per-user devices.
- No hard-coded host tables. The fork's Linux `_DEFAULT_HOSTS` reuses `10.0.10.50/51`,
  which are already `internal_servers` with other identities.
- External attacker IPs come from `rare_external_ip(seed)` or `beacon_targets()`.
  A recurring actor uses a seeded value. One random IP per event is the bug the 2026-11-09
  noise audit removed.
- Cloud-side or NAT source fields use `ac.office_egress(user)`, not a private IP.

### G4. Transport
- **Native first, Cribl fallback.** That means `NATIVE_TRANSPORT`, plus the generic UUID
  with vendor/product when the native pipe is unset (see `integrations/transport.py`).
- **Syslog modules get their own port.** Taken today: 514, 1514, 1515, 1516, 1518.
- **Fire a canary per source before relying on it.** Query `<vendor>_<product>_raw` and
  confirm the content pack parsed the event, not just that it landed.

### G5. Threat pacing
- These four are non-Microsoft modules, so they follow the **ESXi pattern**:
  `_get_threat_interval()` reads `threat_generation_levels` seconds, and
  `last_threat_event_time` keeps the gap.
- The fork's Linux module already does this correctly.
- The fork's DHCP/DNS modules (a per-call probability) and Duo (no gate at all) do not.
- Benign Traffic Only and `benign_only` must return benign traffic and nothing else.
- Run `_local_validation/threat_level_alignment_check.py`.

### G6. Timing
- No event may be stamped after wall clock.
- A multi-line threat (brute force, push fatigue, NXDOMAIN storm) is spread across seconds
  and **ends** at or before now.
- Run `_local_validation/mgmt_timing_cardinality_audit.py`.

### G7. Threat keys and on-demand alerts
- New threat keys carry the `wip_` prefix until each is validated in the tenant.
- `ANALYTIC_ALERTS` / `get_threat_info()` name only Cortex alerts confirmed in the
  "Alerts by name" index, or observed in the tenant.
- Anything else stays background-only, with `ANALYTIC_ALERTS = {}`. It still runs in
  long sessions and feeds correlation rules.

### G8. Bad User
- Classify every new threat with `_local_validation/baduser_threat_classifier.py`.
- Add outside-in threats (external brute force, sprays, rogue servers, pool exhaustion) to
  `bad_user_policy.EXCLUDED`.
- Run `_local_validation/baduser_threat_audit.py <repo> <out.json> <user> 1 <module>`.

### G9. Baseline and rare pools
- Whatever a rarity rule should find (rare domain, new device, new country, new account)
  never appears in benign traffic.
- Benign traffic draws from small, stable, per-entity subsets.
- Run `_local_validation/cardinality_pools.py`.

### G10. Rule compatibility and isolation
- Run `_local_validation/detection_compat_check.py` before and after the port.
- For dashboard-level tests, follow the dry-run and import-first isolation recipe: importing
  the dashboard reloads modules, and the parent `.env` is live.

### G11. Docs
- Add `docs/modules/<source>.md`.
- Add a `config.json` section and update `docs/configuration.md` and `docs/transports.md`.
- Document threat keys exactly as the code spells them, `wip_` included.
- Tenant results (fired or not) stay out of committed files.

---

## 3. Priority and order

| # | Source | Why this position | Size | Depends on |
|---|---|---|---|---|
| 0 | **Duo Step 0 + benign baseline** | The 25 Duo alerts are Identity Analytics with a 30-day training period. Start the benign clock first. | S–M | Tenant check (Identity Analytics on), D3 |
| 1 | **Linux Auth** | Closest to our conventions (built on our ESXi pattern) and stands alone. Opens up SSH and sudo stories. | M | D2 |
| 2 | **Windows DHCP** | Small. Gives the IP→host→MAC binding that DNS and the correlation rules join on. | S–M | D1 |
| 3 | **Windows DNS** | Needs the DHCP site split and our recurring rare-domain machinery. | M | D1, #2 |
| 4 | **Cisco Duo threats** | The SSO-analytic set, mirroring Okta's 19 matching keys, plus Duo-only background threats. Lands once the baseline has trained. | M–L | #0 trained ≥30 days, #1 for the SSH tie-in |

---

## 4. Plan for each source

### 4.1 Linux Auth → `linux_linux_raw`

**Keep from the fork, as reference:**
- **Wire format.** BSD-syslog `auth.log` lines (sshd, `pam_unix`, sudo, su, CRON,
  `useradd`/`usermod`/`passwd`) and `audispd` SYSCALL+PATH pairs, with the correct `<PRI>`
  facilities (authpriv 86/85, cron 78).
- **Structure.** The ESXi-style threat table with `get_threat_info()` and `_THREATS` weights,
  and seeded `rare_external_ip()` brute-force sources, so the same attacker recurs.
- **Admin sources.** SSH from `mgmt_plane.admin_source()` jump hosts.
- **Threat set.** `ssh_brute_force` (failures then success), `ssh_user_spray`,
  `root_ssh_external`, `sudo_brute`, `sudo_shell`, `authorized_keys`, `cron_persistence`,
  `user_backdoor`.

**Change:**
1. **Hosts.**
   - Drop `_DEFAULT_HOSTS`.
   - Add a Linux server inventory to `config.json`, either as `linux_auth_config.hosts` or as
     `server_roles` entries with an OS (D2). Put it in site server subnets on addresses not
     already in use.
   - Optionally add the 945 Ubuntu user devices (650 workstations, 180 home, 115 laptops)
     for user-side `sudo` and `ssh` noise.
2. **People.**
   - Replace `_person()`, which uses the 22% story-pair and invented names, with
     `correlated_or_random_user`.
   - Service accounts come from config `service_accounts`.
   - Under Bad User, use `focus_source_ip`.
3. **Timing.** Brute-force and spray bursts get backdated per-line timestamps (G6). Today
   every line is stamped at the same second.
4. **Recurrence.** `user_backdoor` always creates `svc_update`. Draw it from a rare,
   per-episode name pool instead, or one rule will learn it.
5. **Keys and policy.**
   - All eight threats become `wip_` keys with `ANALYTIC_ALERTS = {}` (Cortex publishes no
     analytic for this dataset).
   - Bad User excludes `ssh_brute_force`, `ssh_user_spray` and `root_ssh_external`.
   - `authorized_keys` and `user_backdoor` end in an external login, so classify them, then
     decide.
6. **Transport.**
   - Syslog on port **1520**; the Cribl fallback is generic UUID, vendor `linux`,
     product `linux`.
   - Canary-check that the Linux Events Collection pack parses it.

**Stories it enables:**
- ASA/PAN inbound 22 allowed → Linux brute force success.
- Duo SSH approval (after #4) → sudo.
- The same `netadmin.*` admins that touch firewalls and ESXi.

### 4.2 Windows DHCP → `microsoft_dhcp_raw`

**Keep from the fork, as reference:**
- **Wire format.** The DhcpSrvLog audit CSV with 19 columns: event ID, MM/DD/YY, time,
  description, IP, FQDN, MAC, `DOMAIN\user`, xid, QResult, vendor class `MSFT 5.0`, and so on.
- **Joins.** MACs from our `host_mac()`, so the same host has the same MAC as in Infoblox.

**Change:**
1. **Which server leases.** Windows DHCP runs on the site DCs (`domain_controller_hosts`,
   `site_dc`) for the sites assigned to Windows in D1. It never covers addresses Infoblox
   already leases.
2. **Which devices.** Office workstations and laptops only. No `home` devices, no servers,
   no mobile devices unless they are on corporate Wi-Fi.
3. **Lease lifecycle instead of random rows.**
   - Assign when the device is first active that day, published before the Windows 4624
     through the activity bus.
   - Renew at half the lease time; Release at end of day.
   - A transaction ID per transaction, not one per host.
4. **Threats.**
   - `rogue_server` must be an **internal** address (today it uses an external IP).
   - Check the event IDs for rogue detection and conflict against Microsoft's DhcpSrvLog
     ID table before shipping.
   - All threats are `wip_` keys with `ANALYTIC_ALERTS = {}`.
   - Pool exhaustion and rogue server are excluded from Bad User.
5. **Pacing.** Replace the per-call probability with the ESXi interval gate.
6. **Transport.** Cribl generic, vendor `microsoft`, product `dhcp`. Canary-check against
   the Microsoft DHCP pack.

**Stories it enables:**
- The IP→host binding at the time of a firewall or proxy event.
- A new MAC on a known hostname.
- A host that changed IP shortly before a beacon.
- Correlation rules can join DHCP to Windows, firewall and Zscaler records on IP + time
  window.

### 4.3 Windows DNS → `microsoft_dns_raw`

**Keep from the fork, as reference:**
- **Wire format.** Single-line `DNS.log` PACKET debug lines: a Rcv query and a Snd response
  sharing an XID, with `(n)label` names.
- **Threat shapes.** Rare-domain repeats, NXDOMAIN storm (DGA), C2 beacon, TXT tunnel.

**Change:**
1. **Resolver split (D1).** Windows DNS on the site DCs answers for the Windows sites only,
   so a query never appears in both `infoblox_infoblox_raw` and `microsoft_dns_raw`.
   Client IP and host come from the same session pickers as DHCP.
2. **Fidelity.**
   - The response flags word must follow the rcode (`8183` for NXDOMAIN, not a fixed
     `8081`).
   - The timestamp is DC local time, not UTC.
   - Use one thread ID per server, not one per process.
3. **Rare and recurring.**
   - Use `beacon_targets("windows_dns")` / `stable_beacon_pairs()` and `rare_domain()`, so a
     beacon survives restarts and repeats across days.
   - Drop the fork's process-local `rare_pair_for_host`.
   - Benign traffic uses `weighted_dns_domain()` (the fork already does).
4. **Alerts.**
   - The fork maps its four threats to Cortex alert names. Its own docstring notes that
     generic-UUID sources get no built-in analytics.
   - "Failed DNS" is not a confirmed alert name.
   - `dns_txt_tunnel` is mapped to the rare-domain alert.
   - So: `ANALYTIC_ALERTS = {}` and `wip_` keys. Value comes through correlation rules.
5. **Pacing.** Replace the per-call probability with the interval gate.
6. **Transport.** Cribl generic, vendor `microsoft`, product `dns`. Canary-check against
   the Microsoft DNS pack.

**Stories it enables:**
- The same (host, rare domain, answer IP) triple seen in Windows DNS, then on the
  firewall or Zscaler.
- An NXDOMAIN storm followed by a successful beacon.
- A DHCP-bound host resolving a domain first seen that day.

### 4.4 Cisco Duo → `duo_duo_raw` (rebuild)

**Assessment of the fork module.** It is a sketch, not a port candidate:
- **No pacing.** In normal running, every call that is not benign-only emits a threat
  burst, at every threat level.
- **Identity.** `_user()` passes `config` where a session context belongs, so identity very
  likely falls back to the literal `"user"`. Confirm this in the port's first test.
- **Addresses.**
  - One random public IP per event.
  - Benign traffic comes from a random `10.x` address.
  - The location is fixed to Chicago whatever the IP.
- **Values.** `result: "failure"` is not a Duo v2 result (`success` / `denied` / `fraud`).
  `txid` is not a UUID.
- **Structure.** Nested objects are JSON-stringified. There are no admin or telephony logs,
  and device and app are the same for every user.
- **Alert names.** "Failed Authentication", "MFA Push Bombing", "Rare IP Authentication"
  and "MFA Bomb then Success" are not Cortex alerts. None of the real Duo alerts (below)
  is MFA-specific.

**What we keep:** the idea of a JSON auth-log feed over the HTTP collector, plus an optional
CEF form (Duo's own log-sync tool emits both).

**The real Duo analytics.**
- The Cortex list [Alerts by data source → Duo](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-data-source/duo)
  has 25 alerts. All are the **SSO family** that Okta, Entra, OneLogin, PingOne and Idira
  also feed.
- They are **Identity Analytics** detections. Each has a **14-day activation period and a
  30-day training period**, with a one-day dedup. The checked pages (abnormal OS, IP
  rotation spray, first resource access) all show this.
- So a Duo feed must run **benign-only for weeks** before any of its threats can fire.
  Identity Analytics must also be on for the tenant. Entra credential attacks have the same
  dependency.

Our `okta_sso.py` already targets 19 of the 25 by exact name. The Duo port mirrors that
design (our own code, not the fork's):

| Duo alert | Okta key we already have | Duo needs from the generator |
|---|---|---|
| SSO Brute Force · Intense SSO failures | `sso_brute_force`, `intense_sso_failures` | One user, many `denied` from one IP, optionally ending in `success` |
| SSO Password Spray · IP Rotation Pattern in SSO Spray | `sso_password_spray`, `ip_rotation_sso` | Many users; few attempts each; one IP versus rotating IPs in one ASN |
| A successful SSO sign-in from TOR · Suspicious SSO access from ASN · tunnel-operator alerts (2) | `sso_tor`, `sso_suspicious_asn` | `access_device.ip` from Tor or VPS/tunnel ranges (`rare_asn_loc`, the Tor pool) |
| Impossible traveler · Possible Impossible Travel Pattern | `sso_impossible_travel`, `sso_possible_imp_travel` | Two successes, far apart, close in time; location consistent with the IP |
| A user connected from a new country · First connection from a country in organization · User attempted to connect from a suspicious country | `sso_suspicious_country` | Countries outside each user's stable baseline; benign traffic stays in the home country (`user_office`, `on_trip`) |
| First SSO access from ASN for user / in organization | (no key; matched by name in Okta) | A narrow, stable ASN baseline per user; threats use the rare pool |
| SSO with abnormal / new operating system · SSO with abnormal user agent | `sso_abnormal_ua` | Stable `access_device.os` and browser per user; threat uses an OS or browser outside it |
| First SSO Resource Access in the Organization · A user accessed multiple unusual resources via SSO | `sso_multi_unusual` | `application.name` from a small per-user app baseline; the threat touches never-seen apps |
| A user logged in at an unusual time via SSO | — | A working-hours baseline per user; the threat is off-hours, using the run clock when hermetic |
| SSO authentication attempt by a honey user · by a machine account · by a service account | `honey_sso`, `service_account_login_abuse` | The username is a honey account, a `HOST$` account or a `svc_*` account |
| A disabled user attempted to authenticate via SSO | — | A departed lifecycle-cohort user (`lifecycle_cohort`) attempting auth |

**Step 0: research, no code (smaller now).**
1. Confirm Identity Analytics is enabled and already scores Okta SSO.
2. Confirm the dataset name and the XDM mapping that marks a Duo row as an SSO
   authentication. In particular, which field carries the "resource" (`application.name`?)
   and the OS (`access_device.os`?).
3. Capture one real `duo_duo_raw` row shape: nested objects versus strings.

**Order consequence.** Duo needs a 30-day training period, so the **benign baseline ships
first, as a small early PR**, then the threats. That way the clock starts while Linux and
the Windows DNS/DHCP work proceeds.

**Design.**
- **Where Duo sits.**
  - Duo is the second factor for **ASA AnyConnect VPN**, through the RADIUS/Duo
    Authentication Proxy on `server_roles.radius` (10.1.5.21).
  - It also covers **Linux SSH** on the hosts from 4.1.
  - Okta stays the SSO MFA, so there is no duplicate push for the same login.
  - A Duo auth lines up with the ASA VPN session: same user, same public IP, within seconds.
- **Benign traffic.**
  - Push approvals from the user's home or office egress, with a stable phone per user
    (`auth_device.name`) and a stable laptop (`access_device.hostname`).
  - Location follows `user_office` / `on_trip`.
  - The occasional `denied` (timeout or user mistake) stays below spray volume.
- **Benign traffic must also build the baselines in the table above.** That means a stable
  OS, browser, ASN, country, app set and working hours per user, because every analytic is
  "outside that user's or the organization's baseline".
- **Threats.** The SSO-analytic set in the table goes in `ANALYTIC_ALERTS` with the exact
  Cortex names. Keys stay `wip_` until each is seen in the tenant.
- **Duo-only threats**, background (no Cortex analytic):
  - push fatigue (repeated `denied`/`fraud`, then `success`)
  - a user-reported `fraud`
  - a new device enrolled, then used
  - a bypass code generated, then used
  - telephony to a new number

  They feed correlation rules and stories.
- **Two identity providers, one person.** Under Identity Analytics, a Duo threat episode
  must not reuse the same IP/time as an Okta episode for that user. Otherwise the two
  vendors' alerts merge into one case by accident rather than by design.
- **Logs.** Authentication v2 is primary. The administrator and telephony logs carry the
  device-enrol and bypass threats.
- **Transport.** HTTP collector (vendor `duo`, product `duo`) with a generic-UUID Cribl
  fallback.

**Stories it enables:**
- Duo push fatigue → ASA VPN success → internal scan.
- Duo approval → Linux SSH → sudo backdoor.
- A rare-country Duo auth beside a normal Okta sign-in: an impossible-travel story across
  two identity providers.

---

## 5. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| D1 | Infoblox already emits DNS **and** DHCP. How do Windows DNS/DHCP coexist? | **Split by site.** Infoblox serves the Columbus HQ subnets; Windows DNS/DHCP on the site DCs serves branch sites (Austin, Seattle, New York, Chicago, Fremont, Atlanta, London, Dublin, Toronto). This gives no duplicate rows and keeps the existing Infoblox baselines. |
| D2 | Linux host inventory | Add a small fixed server set to `config.json` in site server subnets. Add Ubuntu user devices later, as a second pass. |
| D3 | What Duo protects. This sets `application.name`, which drives the "first or unusual resource" alerts. | ASA VPN and Linux SSH, plus a handful of SaaS apps behind Duo SSO, so "unusual resource" has something to be unusual against. Okta stays the main SSO. |
| D4 | What happens to this branch | Merge the docs into `main` as the design record, or keep the branch as the feedback package and delete it after the ports. |

## 6. Done means

For each source:
- [ ] Its own `feature/port-<source>` branch from `main`.
- [ ] Gates G1–G11 pass.
- [ ] A canary has landed and the pack has parsed it.
- [ ] One long Realistic run, checked against the per-day rate and timing audits.
- [ ] Bad User audit clean.
- [ ] Results recorded privately, not in the repo.
- [ ] `wip_` dropped only per key, after validation.
