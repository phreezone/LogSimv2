# Vulnerability Scanner

What the company's weekly scan finds on its servers, workstations, IoT devices and
out-of-support machines, sent to XSIAM as **vulnerability findings** rather than logs.

| | |
|---|---|
| Lands in | `findings`, `uvm_findings` and `asset_inventory` (source `THIRD_PARTY_SCANNER`) |
| Sent by | XSIAM Vulnerability Ingest API, "Bring Your Own Scanner" (transport `vuln_api`) |
| Needs | Exposure Management add-on; an API key whose role has Manage Vulnerabilities |
| Settings | `vulnerability_scanner_config` in `config.json`; `XSIAM_API_*` in `.env` |
| Module | `modules/vuln_scanner.py`, `modules/vuln_feed.py`, `integrations/vuln_api.py`, `integrations/vuln_issues.py` |

## Choosing the scanners

Open **Vulnerability scanning** in the dashboard, under **Simulate**, and switch on the scanners LogSim should play:

| Scanner | How its data reaches XSIAM |
|---|---|
| Rapid7 InsightVM | XSIAM's own integration collects it through an engine |
| Tenable | XSIAM's own integration collects it through an engine |
| Greenbone OpenVAS | LogSim uploads it. **Preview only** writes files, **Send to XSIAM** uploads, after you confirm |

A scanner works as soon as it is on. **Pause scanning** stops them all and keeps the choices. These are saved in `state/vuln_scanners.json` and go before `enabled`,
`mode` and `schedule.enabled` in `config.json`; after a restart of LogSim the scanners start by themselves.

Each scanner's box shows whether it is listening, whether XSIAM signed in and when the last collection was. Its setup details list what to enter in XSIAM, with the address, the sign-in details and a copy button for each.
The same boxes are on the **Health** screen. Plans, **Stop all** and scheduled jobs for all sources leave the scanners alone.

- The sign-in details only open LogSim's simulated data. Without `LOGSIM_API_KEY` in `.env`, anyone who can open the
  dashboard can read them. The Health API itself, which needs no key, never contains them.
- If the address shown is not the one your engine can reach, set `vulnerability_scanner_config.address`.
  In Docker, open the dashboard by the host's name or address, not `localhost`, and it is filled in.
- With `devices` lists in `config.json` only those devices are reported ([coverage](#which-scanner-covers-what)).

## Preview and live

To have uploads begin by themselves later, stop LogSim and set `"import": "live"` and `"live_from"` (seconds since 1970) in
`state/vuln_scanners.json`. Until then they are off; choosing a mode on the screen cancels the date.

`mode` starts as `"preview"`: each import request is written to `state/vuln_scans/` and nothing
is sent. Set it to `"live"` to submit. Findings can open issues and cases through your
vulnerability policies, and XSIAM documents no way to delete them, so read a preview first.

XSIAM allows 10 submissions an hour; LogSim sends at most `max_submissions_per_hour` (8),
counted across restarts, and holds the rest in a queue until the hour allows (keep LogSim running;
the queue is not saved). A request holds at most `max_assets_per_request` devices and about
`max_request_mb`. A request that times out is not repeated, because XSIAM may have taken it.

## Running a scan

Fire one from the dashboard's **Fire** panel: `scan_sample` (one device of each kind),
`scan_servers`, `scan_workstations`, `scan_iot`, `scan_legacy` or `scan_full`.

**On a schedule.** Set `schedule.enabled` and leave the module running. Every device is scanned once
a week, but not all at once: the week is cut into slots, `scans_per_day` (5) a day at varying times,
and each device has its own. Workstations are scanned on weekdays in US office hours, everything
else around the clock. The import API covers
about half of all devices ([coverage](#which-scanner-covers-what)), some 40 on a weekday.

- **First week:** every device is new to XSIAM, so expect thousands of findings a day. The old machines,
  with thousands each, join `new_legacy_per_week` (2) at a time.
- **After that** most findings are refreshed rather than new. A replay of three real weeks gave a median
  (with every device covered) of about 260 new and 200 fixed a day, and up to 1,800 new a day after a Patch Tuesday.
- **LogSim switched off:** missed scans are made up one an hour, up to a week back. No restart is needed
  and nothing arrives as one block.

The scheduled scans go on for as long as the module runs; nothing else is produced in that time.

## Where the findings come from

There is no built-in list of findings. Each scan works them out from today's data.

**Current CVEs.** `modules/vuln_feed.py` keeps a copy of two public lists:

- [NVD](https://nvd.nist.gov/developers/vulnerabilities): the CVEs of each product, every
  severity, with the affected versions, the fixed version, CVSS and whether exploit code is public.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): CVEs used in real
  attacks, since when, and whether ransomware groups use them.

A timer starts with LogSim (dashboard or command line) and keeps running by itself: every
`feed.refresh_hours` (24) it downloads only the CVEs added, changed or withdrawn since the last
sync. It needs no restart, and the scanner module does not have to be running. If LogSim was off,
the next sync covers the days it missed; a failed one is retried within the hour. The next scan
uses whatever has arrived. NVD often takes days to list which products a new CVE affects; the CVE
is picked up when it does.

The copy is `state/vuln_feed.json.gz`; with no internet access the seed in
`modules/vuln_feed_seed.json.gz` is used. A sync request carries only dates. `NVD_API_KEY` is
optional. For the Linux kernel, a tenth of the CVEs is kept, plus all critical and exploited ones.

```powershell
python modules/vuln_feed.py --status
```

**Exploit status.** Each finding's raw output says whether its CVE is *used in real attacks*
(with ransomware use, when CISA reports it), has only a *published proof of concept*, or neither.

**Patch age.** Each device belongs to a tier in `patch_tiers` (20% current, 40% 1–2 months
behind, 25% 3–6 months, 15% longer) and moves through that range day by day: it falls further
behind, is patched, and starts again. Applications trail the operating system by up to two
months. IoT firmware has its own, much slower tiers (`iot_patch_tiers`): half of it is 4–9 years
old. A product past its end of support stops at that date.

**Installed version.** A program's version is the newest fixed release that existed when the
device was last patched, on its release line (Tomcat 9.0, PostgreSQL 14). The findings are the
CVEs published since that still affect that version. Linux distribution packages keep their
version number when a fix is backported, so for those the patch date decides.

**Fixes.** A CVE disappears from a device's results when the device is patched: within days for
the current tier, weeks or months for the others. Some devices rush out the fix for an exploited CVE
3 to 21 days after it becomes known (`urgent_share`). Each scan is compared with the device's
previous one: the log gives the number of new and fixed findings, and the fixes are listed in
`state/vuln_scans/*-fixed.json` with the day each was first found.

**Showing a fix in XSIAM.** Leaving a CVE out of a later scan does not close its finding: XSIAM
gives each finding an expiry date 30 days after it was last seen, and the import API cannot report a
fix. So in live mode the scanner closes the *issue* instead (`integrations/vuln_issues.py`): after XSIAM
accepts a scan, the issue of each fixed CVE is set to `Resolved - Fixed`. The finding itself can
stay listed until it expires.

- `resolve_fixed_issues` chooses which: `"exploited"` (default, CVEs used in real attacks),
  `"all"` (thousands a week, one call each) or `"off"`.
- An issue stays open for at least 14 days after XSIAM raised it (`MIN_OPEN_DAYS`). A fix found
  sooner is held, and its issue is closed after the first scan accepted once the 14 days are over.
- Only the scanner's own issues are touched: the exact CVE and device name, raised by a
  vulnerability policy, from a third-party scanner.
- If the CVE comes back on that device, its issue is set to `New` again.
- What fails, or has no issue yet, is kept in `state/vuln_issues.json`, tried twice more within
  about three hours and again after the next scan accepted, and dropped after 30 days.
- The API key's role must be allowed to edit issues. A device's first live scan only sets
  the starting point; its fixes are closed from the second one on.

**Critical issues that stay open.** Fixing never empties the list. Only a device that was really
updated has its issue closed, legacy machines are never patched, and most others lag by months. Each
week `restored_systems.per_week` (7) servers or workstations also get an old copy of a program back,
as after a restore from an old image. That brings back a real CVE with a CVSS score of 9 or more that
is known to be exploited, for 14 to 45 days (`restored_systems.days`), until the machine is updated
again. The log of each scan gives the number of critical, exploited findings still open and how many
are new.

New Windows 11 releases are picked up by date (`26H2`, `27H2`, ...).

## What is scanned

| Group | Devices |
|---|---|
| Servers | Domain controllers, the Windows servers in `server_roles`, the Linux hosts in `linux_auth_config`, and `public_servers`: servers with an address on the internet, which every scanner covers from the start |
| Workstations | `workstations` (250) of the laptops and desktops in `user_profiles`; home PCs and phones are out of a network scan's reach, and about 10% are offline each week |
| IoT | The cameras and door controllers that lease addresses in the Infoblox logs, plus `iot_devices` |
| Legacy | `legacy_devices`: Windows 7 and XP, Server 2003, 2008 R2 and 2012 R2, CentOS 6 and 7 |

Servers carry the software their role implies (`APP_STACKS` in the module): SQL Server, Oracle and
MySQL on database servers; Tomcat, WebLogic, Struts, ActiveMQ and TeamCity on application servers;
Apache, nginx and PHP on web servers; Exchange, SharePoint, Veeam, Jenkins, Bitbucket, Grafana and
Elasticsearch on theirs. Three of the web servers the firewall modules attack with Log4j exploits
really do run a vulnerable Log4j (`log4j_web_servers`).

The IoT devices and old machines listed in the config appear only in scan results for now, not in
firewall or DHCP logs.

There is no cap per device. Legacy and IoT devices are reported in full, so a machine unpatched
for 3 to 7 years shows hundreds to thousands of findings. On servers and workstations all software
is reported in full except products with hundreds of CVEs a month (Windows, browsers, Office,
macOS): of those, `report_share` sets the share reported by severity, and exploited CVEs and a
selection from each daily sync are always included. The choice is made once per CVE, so a CVE that
is gone from a device has been fixed there.

## What is sent for each device and finding

Every field the API documents is used. The names and addresses are the ones the other modules log.

| Field | Content |
|---|---|
| `vendor`, `product`, `version` (request) | The scanner, Greenbone OpenVAS: XSIAM collects Tenable, Rapid7, Qualys and CrowdStrike through integrations of their own. XSIAM shows the source as "Third Party Scanner" whatever is named here. `version` is `product_version` in the config, left out when empty |
| `os_name` | The operating system, or what the equipment runs (AXIS OS, HP FutureSmart 5); its model is in `origin_tags` |
| `description` | NVD's text, up to about 1,000 characters, ending at a whole sentence |
| `fqdn` | The name the simulated DNS holds, on the shared internal domain |
| `mac_address` | As in the DHCP, firewall and Linux logs; other equipment gets its maker's prefix |
| `ipv4` | The address scanned; for `public_servers` the public address first, then the internal one |
| `ipv6` | Workstations only: the address their DNS queries come from in the Infoblox logs |
| `vendor`, `product`, `version` (device) | The API takes one product per device: a server's main application, a device's firmware, otherwise the operating system. `version` is left out when the feed gives none |
| `evidence` | What the scanner saw: the version found and the fixed one, or the last update and the CVE's date |
| `confidence` | `Potential` when the scanner could not sign in (IoT, Windows XP, Server 2003) and there is no version to compare; otherwise `Confirmed` |

The API has no field for severity, exploit status, an available fix or a fixed finding. XSIAM adds
its own scores from the CVE; LogSim's values are in `raw_output`, on one line, because XSIAM
stores a line break there as the characters `\n`.

## Checking the result

```
dataset = findings
| filter xdm.finding.category = "VULNERABILITY" and xdm.finding.normalized_fields contains "THIRD_PARTY_SCANNER"
```

An import takes some minutes. `uvm_findings` can lag `findings` by half an hour or more.

---
This product uses the NVD API but is not endorsed or certified by the NVD.

## Several scanners, one result

XSIAM compares what different tools report on an asset and merges what agrees. That needs the same
CVE on the same machine from more than one tool, so LogSim produces duplicates on purpose.

**Simulated devices.** Each is scanned once and the result is kept in `state/vuln.db` (SQLite, part of
Python; nothing to install). The import API (Greenbone) and the Rapid7 and Tenable servers all report from that
record, so they agree on what is open and show a patch from the same scan on. The record also holds the
device as it was at that scan, so a report is read back, not worked out again.

### Which scanner covers what

No company points every scanner at everything. Each one covers its own share of every kind of device
(`coverage`), always the same ones. With 481 simulated devices and the shares below, 143 are covered by all three, 209
by two, 107 by one and 22 by none: the blind spots a real company has too.

| `coverage` | `server` | `workstation` | `iot` | `legacy` | Devices |
|---|---|---|---|---|---|
| `rapid7` | 0.90 | 0.70 | 0.60 | 0.80 | 369 |
| `tenable` | 0.85 | 0.60 | 0.50 | 0.75 | 322 |
| `import` | 0.70 | 0.35 | 0.90 | 0.90 | 263 |

- **Rapid7 and Tenable** take on `coverage.new_devices_per_day` (25) devices a day, and
  `schedule.new_legacy_per_week` (2) old machines a week. A device that has joined stays.
- A device starts with one scanner and joins the next one `coverage.second_scanner_after_days` (2) later. XSIAM
  recognises a device it already has and merges the findings. One that is new in two scanners at once becomes
  two assets, and they never merge.
- With a list in `rapid7_server.devices` or `tenable_server.devices` they report exactly those.
- `scan_sample` ignores the coverage: it always has one device of each kind.
- To simulate more devices, raise `workstations`; every scanner takes its share of the new ones.

**Real assets, in any tenant.** `integrations/real_assets.py` reads from the connected tenant which CVEs
its real scanners report on its machines (Cortex agent, network scanner, or another vendor's), and
LogSim's scanners report the same ones there. Nothing has to be listed by hand.

| `real_assets` | |
|---|---|
| `enabled` | Default `true`. It has no effect until the Rapid7 server or live scans are switched on |
| `scanners` | Which confirm them: `"rapid7"`, `"tenable"`, `"import"` |
| `max_assets`, `new_assets_per_day` | Machines at most (25), and how many join per day (5) |
| `share` | Part of a machine's CVEs the second scanner finds too (0.8); always the same ones |
| `max_per_asset` | Findings per machine at most (150). It lowers the share for machines with thousands |
| `exclude` | Names of machines never to report on |

- **Nothing is invented** on a real machine. A CVE is reported only while a real scanner reports it. What
  LogSim's own scanners reported does not count as proof.
- **Patches follow.** When the real scanner drops a CVE, so does LogSim: at the next collection for
  Rapid7, at the machine's weekly scan when the import API reports it too.
- If XSIAM cannot be read, a machine keeps its last known findings; nothing looks patched by mistake.
- LogSim never closes an issue on a real machine.
- It needs the API key in `.env` (read only here), and machines with an IP address in the asset inventory.
  Cloud instances, containers and websites are not covered.
- Machines of one tenant are never reported to another. For a new tenant start with an empty `state/`,
  so that the record of earlier scans starts over too.

## As Tenable Vulnerability Management

XSIAM's own Tenable integration (Tenable Vulnerability Management, formerly Tenable.io) can collect from
LogSim. Its Server URL is a setting; `integrations/tenable_server.py` answers there in Tenable's published
export format, through an XSIAM engine that can reach this computer. The import API stays as it is: this is
a second, separate way.

| `tenable_server` | |
|---|---|
| `enabled` | Default `false` |
| `listen`, `port` | `0.0.0.0` and 8834. In Docker, `docker-compose.yml` opens this port |
| `devices` | Simulated devices it reports, by name. Without this key: its share of all of them ([coverage](#which-scanner-covers-what)) |

**Setting it up**

1. Switch Tenable on ([above](#choosing-the-scanners)), or run `python integrations/tenable_server.py` by itself.
2. In XSIAM add an instance of *Tenable Vulnerability Management* that runs on the engine, with
   `http://<address of this computer>:8834` as Server URL, and the two keys from the setup details (kept in `state/tenable_login.json`).
3. Turn on *Fetch assets and vulnerabilities*. One hour is the shortest interval.

The data arrives in `tenable_io_assets_raw` and `tenable_io_vulnerabilities_raw`.

- All assets come with every fetch, but the integration asks only for findings of the last 3 days. A simulated
  device is scanned once a week, so its findings appear after its next scan. Real assets are there at once.
- A fixed CVE is no longer in the exports; the integration does not ask for fixed ones.
- Plugin numbers are LogSim's own and above Tenable's range. One plugin covers all CVEs that the same update fixes:
  a product's new version, or Microsoft's updates of one month.
- Findings name the product (CPE), installed and fixed version, path, evidence and solution. On a real asset all of
  that is what the tenant's own scanners recorded; what they did not record is left out. EPSS is sent for real assets only.
- `software_vulns` and `ssvc` are sent only when an export asks for them, as at Tenable. XSIAM's integration does not.
- VPR and the CVSS details are worked out from the base score and can differ from the published ones.
  CVSS v4 and Microsoft bulletins are not known and left out, as Tenable does with empty fields.

## As Rapid7 InsightVM

`integrations/rapid7_server.py` stands in for a Rapid7 console. XSIAM's own **Rapid7 InsightVM**
integration signs in to it from an XSIAM engine and collects assets and findings, as it would from a
real one. Devices, CVEs and patching are the same as above. It is separate from `mode` and `schedule`.

| `rapid7_server` | |
|---|---|
| `enabled` | Start it with LogSim. Default `false` |
| `listen`, `port` | Address and port to listen on. Default all addresses, 3780 |
| `devices` | Simulated devices it reports, by name. Without this key: its share of all of them ([coverage](#which-scanner-covers-what)) |

The columns come from the integration's own query, in its order. The values follow Rapid7's published
reporting data model (codes, types, sort order). The CVE list has only the base score, so the CVSS v2
rating and the exploit and impact scores are worked out to fit it and can differ from the published ones.

In Docker, `docker-compose.yml` already opens port 3780. If you change `port`, change it there too.


**Setting it up**

1. Switch Rapid7 on ([above](#choosing-the-scanners)), or run it by itself with
   `python integrations/rapid7_server.py`. The first start makes up a user name and password and
   keeps them in `state/rapid7_login.json`. They open nothing else.
2. Let the engine reach the port through this computer's firewall.
3. In XSIAM add the Rapid7 InsightVM integration: server URL `http://<this computer>:3780`, the
   user name and password from the setup details, no 2FA token, your engine, and **Fetch Assets** ticked.

**What it sends.** The integration asks for two reports, every 24 hours by default. Each is a full
snapshot: every listed device as of its last weekly scan. A fixed CVE is missing from the next one.
Raw data should land in `rapid7_nexpose_assets_raw` and `rapid7_nexpose_vulnerabilities_raw`.

- Traffic is plain HTTP, so keep it on an internal network.
- Rapid7's names for its checks are used where they follow from the CVE (`msft-cve-...`); others have
  the same form. CVSS v2 and sub-scores are left empty.
- All 484 devices would be about 75,000 findings (48 MB) in one collection, ready in about 20 seconds.
