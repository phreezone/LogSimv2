# Run sources

Each source (a module) sends one product's logs, for example Cisco ASA or Okta. A running
source always sends normal background traffic, and mixes in threats at the threat level
you choose. Open the **Sources** screen to control them.

![The Sources screen](../images/dashboard-sources.jpg)

Sources are grouped by kind: Identity, Email & SaaS, Cloud, Network, Endpoint &
servers, and Vulnerability scanning. Type in **Filter sources** to find one, or click **Running** or **Needs attention**
to narrow the list. A source needs attention when it could not send its logs. Check the
**Health** screen to find out why.

## Start and stop a source

Click a source's switch under **Run**. It starts at its own threat level and rate. Click
the switch again to stop it. **Stop all…** stops every running source after you confirm.

The **Vulnerability Scanner** has no threat level or rate. Instead you switch on the scanners it plays, in the rows
below it: see [Choosing the scanners](../modules/vuln-scanner.md#choosing-the-scanners).

## Start several at once

1. Tick the sources, or tick a group's heading to take the whole group.
2. Click **Start…**.
3. Choose the threat level, the rate, how long they run and when they start. Leave a
   choice on **Keep each** to keep every source's own setting.
4. Click **Start _N_ sources**.

| To | Choose |
|---|---|
| Run for a set time | **A set time** or **Until a time**. For sources already running, tick them and use **Run for…** |
| Start later | **At a time**. A restart of LogSim before then cancels it |

**Runs for** in each row shows when a timed source stops.

## Set the threat level

Pick a level in the source's row. A running source changes at once, without a restart.

| Level | Threats across all running sources |
|---|---|
| Benign Traffic Only | None |
| Realistic | About 48 a day |
| Elevated | About 144 a day |
| High | About 480 a day |
| Extreme | Up to 1,440 a day |
| Insane | As often as possible, per source (for stress testing only) |

The level sets a budget for the whole tenant, not for each source. The running sources
share it in proportion to how many detections each one feeds, at random times, so
starting more sources spreads the same number of threats more thinly instead of adding
more.

Threats are dealt in rotation by the detection they target (an XSIAM analytic or one of
LogSim's correlation rules). Detections that have never fired go first, then the one that
has waited longest, and no detection repeats within 24 hours. At Realistic every detection
comes round about every 20 days. A few clock-keyed threats (the recurring beacons and the
daily new-country VPN login) still fire once a day on top of the budget.

The rotation is saved in `state/threat_scheduler.json`, so a restart carries on where it
left off. `GET /api/threat_scheduler` shows each source's share and how much of its
rotation has fired. To change the budget, or turn the scheduler off and go back to each
source's own timer, see `threat_scheduler` in [Configuration](../configuration.md).

## Set the event rate

Type the events per second in the source's row, from 0.1 to 10,000, and press **Enter**.
The small line under it shows the rate the source is actually sending now. **Scale running rates** (×½, ×2,
×10) changes every running source at once.

## Read the numbers

- **Sent · Threats** in each row counts the logs and threats the source has sent.
- The **Overview** screen adds the live rate per source, threats by type, and the last
  threat each source fired.

## Undo a change

The **Run log** lists every start, stop and change, whether it came from this dashboard,
the classic dashboard, the MCP tools or the schedule. Click **Undo** next to a change to
put things back. The run log is kept across restarts in `state/run_log.jsonl`.

## Build a baseline first

XSIAM's analytics compare new activity with what is normal. Run on **Benign Traffic Only**
for at least a day before you raise the threat level. Without that baseline, many
detections will not fire.

**Next:** [Fire threats, run scenarios and watch the storyboard](3-threats-and-scenarios.md)
