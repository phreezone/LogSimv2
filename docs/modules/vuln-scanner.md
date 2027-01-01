# Vulnerability scanners

LogSim can play the vulnerability scanners a company runs. It works out which current CVEs affect
its simulated servers, workstations, IoT devices and out-of-support machines, and reports them to
XSIAM as if Rapid7, Tenable or Greenbone had scanned them.

| Scanner | How its data reaches XSIAM | What you need |
|---|---|---|
| Rapid7 InsightVM | XSIAM's own integration collects it | An XSIAM engine that can reach LogSim on port 3780 |
| Tenable | XSIAM's own integration collects it | An XSIAM engine that can reach LogSim on port 8834 |
| Greenbone OpenVAS | LogSim uploads it | The `XSIAM_API_*` values in `.env`, with a key that may manage vulnerabilities |

XSIAM needs the Exposure Management add-on.

## Before you start

- **Findings stay.** XSIAM documents no way to delete them, and they can open issues and cases
  through your vulnerability policies. Start with one scanner and check the result.
- **Keep LogSim running.** Devices are scanned a few at a time through the week, and XSIAM can only
  collect while LogSim is on. Uploads missed while it was off are made up gradually.
- **Use an internal network.** The engine reaches LogSim over plain HTTP.

## Connect Rapid7 or Tenable

1. Open **Vulnerability scanning** in the dashboard and switch the scanner on.
2. Open its setup details. They list the server URL and the sign-in values, each with a copy button.
3. Allow the engine to reach the port through this computer's firewall. Docker already opens both ports.
4. In XSIAM, add the integration with those values:

| Setting in XSIAM | Rapid7 InsightVM | Tenable Vulnerability Management |
|---|---|---|
| Sign-in | Username and password | Access key and secret key |
| Run on | Your engine | Your engine |
| Turn on | Fetch Assets | Fetch assets and vulnerabilities |
| Leave alone | 2FA token (empty) | Fetch events (off) |
| Fetch interval | 1 hour | 1 hour |

5. Press **Test** in XSIAM. The sign-in appears in the scanner's box in LogSim.

If the server URL shown is not one your engine can reach, set `vulnerability_scanner_config.address`
in `config.json` to this computer's name or address.

## Use Greenbone

1. Choose **Preview only**. Each upload is written to `state/vuln_scans/` and nothing is sent.
2. When the files look right, choose **Send to XSIAM** and confirm.

XSIAM shows this source as **Third Party Scanner**.

## Pause or stop

- **Pause scanning** stops all scanners and keeps your choices. **Resume scanning** continues.
- Switch one scanner off to stop only that one.
- Your choices survive a restart. **Stop all** on the Sources screen does not affect the scanners.

## What to expect

| When | What you see |
|---|---|
| First hour | The integration signs in and the first devices arrive as raw data |
| First days | New devices join gradually. Assets and findings appear some hours after the raw data |
| After two days | A second scanner starts to report devices the first one already has, so XSIAM can show several sources on one finding |
| After a week | Every device that has joined has been scanned. From then on, most findings are refreshed rather than new |

- **CVEs are current.** LogSim downloads new and changed CVEs from NVD and CISA every day.
- **Patching varies.** Some devices are up to date, most lag by months, and the oldest are never patched.
- **Fixes show up.** A patched CVE is missing from the device's next scan. With Greenbone uploads on,
  LogSim also resolves the XSIAM issues of fixed CVEs used in real attacks, after at least 14 days.
- **Critical issues keep coming.** A few machines each week get an old, exploitable program back.
- **Your real machines are confirmed too.** LogSim also repeats some findings that the tenant's real
  scanners report on its real machines, so XSIAM can match them up. It invents nothing on them. To turn
  this off, set `real_assets.enabled` to `false`; to skip some machines, name them in `real_assets.exclude`.

## Check the result

In XSIAM, open Exposure Management and filter by finding source, or run:

```
dataset = uvm_findings
| arrayexpand finding_sources
| alter source = to_string(finding_sources)
| comp count() as findings by source
```

Choose a time range of 10 days or more: findings are dated by when they were last seen.

## Common changes

These are under `vulnerability_scanner_config` in `config.json`. Restart LogSim after a change.

| Setting | What it does |
|---|---|
| `workstations` | How many laptops and desktops are scanned (250) |
| `coverage` | The share of each kind of device a scanner covers, and how many new devices join a day |
| `schedule.scans_per_day` | How many Greenbone uploads a day (5) |
| `legacy_devices`, `iot_devices` | The old machines and equipment to include |

Two optional values go in `.env`: `NVD_API_KEY` makes CVE downloads faster, and
`LOGSIM_PUBLIC_SERVER_IP` gives the simulated internet-facing server a public address you own.

## If something is wrong

| You see | Do this |
|---|---|
| Connection refused or timed out in XSIAM | Check that the scanner is on, scanning is not paused, and the firewall lets the engine in |
| Sign-in refused | Copy the values again from the setup details. They belong to this LogSim's `state/` folder |
| Port in use | Another program, or a second LogSim, has the port. Close it, or change `port` under `rapid7_server` or `tenable_server` |
| Raw data arrives but no findings | Wait some hours, then check with a time range of 10 days or more |
| Connected to a new tenant | Start with an empty `state/` folder, so that earlier scans are not carried over |

---
This product uses the NVD API but is not endorsed or certified by the NVD.
