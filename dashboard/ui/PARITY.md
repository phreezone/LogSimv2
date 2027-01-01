# Classic dashboard parity checklist

Every action in the classic dashboard (`templates/index.html`, served at `/classic`),
and where it lives in the new dashboard. `/classic` can be removed when every row is
ticked and the open questions at the end are settled.

"Checked" means:

- covered by a Vitest test in `src/test/`, and
- clicked through in a browser against the stubbed server, which sends nothing to a tenant.

## Header (every classic tab)

| Classic action | New dashboard | Done |
|---|---|---|
| **Start All** with the global level and rate | Sources: tick all (header box), **Start…**, pick level and rate | [x] |
| **Stop All** | Sources: **Stop all…**, then confirm | [x] |
| **All modules** threat level | Sources: tick all, **Set level** | [x] |
| Global **Rate** slider | Sources: tick all, **Set rate**, or **Scale running rates** ×½ ×2 ×10 | [x] |
| Live indicator and last-update time | Sidebar **Live** status | [x] |
| Bad User banner on every tab | `BadUserBanner` on every screen, with an **Open** link | [x] |
| Toast after each action | In-place notices on each screen | [x] |

## Modules tab

| Classic action | New dashboard | Done |
|---|---|---|
| Totals: running, logs, rate, threats, session time | Overview tiles; **Logs sent** shows "in <session time>" | [x] |
| Per-module **Start** and **Stop** | Sources: the **Run** switch on each row | [x] |
| Per-module threat level | Sources: the level picker on each row | [x] |
| Per-module rate slider | Sources: the rate box on each row | [x] |
| Per-module threat breakdown bars | Overview: click a source's threat count | [x] |
| Event timeline chart: a line per module, red dots on threats | Overview: **Events per second by source**, a line per sending source, threat dots with names on hover, a legend to hide lines, and an optional total line | [x] |
| Metrics table (status, level, logs, rate, threats) | Overview: **Sources** table | [x] |
| Per-module **Reset** | Sources: tick it, **Reset counters** | [x] |
| **Reset all** counters | Sources: tick all, **Reset counters** | [x] |
| Desktop notification when a module errors | `Alerts`: an in-app alert, plus a desktop one if allowed | [x] |

## Threats & Scenarios tab

| Classic action | New dashboard | Done |
|---|---|---|
| Fire one threat: module, threat grouped by detection, **Fire** | Scenarios: **Fire one threat** | [x] |
| **Run** an attack scenario | Scenarios: **Attack scenarios**, **Run** on each row | [x] |
| Scenario run status | Scenarios: status on each row and **Recent runs** | [x] |
| Random identity campaigns on and off | Scenarios: **Random identity campaigns**, **Turn on** / **Turn off** | [x] |
| Training mode (pack, variant, bulk stage, stream, stop) | Dropped from the new UI on purpose; the code and API stay | n/a |

## Schedule tab

| Classic action | New dashboard | Done |
|---|---|---|
| Add a job: module start or stop, global start or stop, scenario, rate change | Plans & schedule: **Schedule a job** | [x] |
| When: in N minutes, or at a time | **Schedule a job**: **In** / **At** | [x] |
| Repeat | **Schedule a job**: **Repeat**, once, daily or weekdays | [x] |
| List of pending jobs | **Up next** and the week view | [x] |
| **Cancel** a job | **Up next**: **Cancel**, or **Skip** for one run of a repeating plan | [x] |
| **Clear Pending** | **Up next**: **Clear schedule…**, then confirm | [x] |

## Health tab

| Classic action | New dashboard | Done |
|---|---|---|
| Run the health check when the tab opens | Health: shows the server's last result, then **Check again** | [x] |
| Checks grouped by area | Health: one card per area, worst first, with a **How to fix** guide | [x] |
| Desktop notification for health alerts | `Alerts`, and Health's **Desktop alerts** button | [x] |

New here, not in the classic dashboard: **Vulnerability scanning**, to choose the scanners and connect them. The scanner is no longer a row under Sources, in Overview or in plans.

## Bad User tab

| Classic action | New dashboard | Done |
|---|---|---|
| Department, then user | Bad User: **Who and what** | [x] |
| Use case, with steps that will be skipped | Bad User: **Use case**, step preview with skip reasons | [x] |
| Duration, threat level, rate | Bad User: **How hard and how long** | [x] |
| Module list with **All** / **None** | Bad User: **Sources** list with **All** / **None** and tags for sources that don't fit the user | [x] |
| **Start Bad User Mode** | **Start Bad User** | [x] |
| Live status: time left, logs, threats, steps | Bad User: tiles, use-case steps, and a per-source table | [x] |
| **Stop Bad User Mode** | **Stop Bad User** | [x] |

## XDR Attack tab

| Classic action | New dashboard | Done |
|---|---|---|
| Preflight checks, and re-check | XDR Attack: **Preflight**, **Check again** | [x] |
| Agent picker for preflight | XDR Attack: the workstation picker in **Preflight** (shown when there are several) | [x] |
| **Generate workstation installer** | XDR Attack: **Workstation installer** | [x] |
| Story picker with tactics and techniques | **Run a story**: **Story** | [x] |
| Workstations to run on | **Run a story**: one box per workstation | [x] |
| Network log vendors | **Run a story**: **Network logs sent with the techniques** | [x] |
| Timing, domain override, skip steps | **Run a story**: the same three fields | [x] |
| Dry run, fresh C2, prevention probe, scorecard, resolve open cases | **Run a story**: the same five boxes | [x] |
| **Run story** | **Run story** / **Run dry run** | [x] |
| Per-workstation result and scorecard | One result card per workstation | [x] |
| **Re-score** | **Re-score** on each result card | [x] |

## Before removing `/classic`

These still need a decision:

1. **Training mode.** `/classic` is the only UI for training mode. Removing it leaves
   training mode reachable only through the API.
2. **Installs without the built UI.** A plain-Python install that hasn't downloaded or
   built `dashboard/static/app/` falls back to the classic page. Removing it means those
   installs need the UI download to work.
3. **MCP.** The MCP server's tools call the API, not the classic page, so removing
   `/classic` doesn't affect them.
