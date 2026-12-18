# Run modules

Each module sends one product's logs, for example Cisco ASA or Okta. A running module
always sends normal background traffic, and mixes in threats at the threat level you choose.

## Start and stop a module

1. Open the **Modules** tab.
2. On the module's card, click **Start**. Click **Stop** to end it.

To run everything, click **Start All** in the header.

![A module card: threat level, Start and event rate](../images/dashboard-module-card.png)

## Set the threat level

Pick a level from the drop-down on the card, or from **All modules** in the header.

| Level | Threats across all running modules |
|---|---|
| Benign Traffic Only | None |
| Realistic | About 48 a day |
| Elevated | About 144 a day |
| High | About 480 a day |
| Extreme | Up to 1,440 a day |
| Insane | As often as possible, per module (for stress testing only) |

The level sets a budget for the whole tenant, not for each module. The running modules
share it in proportion to how many detections each one feeds, at random times, so
starting more modules spreads the same number of threats more thinly instead of adding
more.

Threats are dealt in rotation by the detection they target (an XSIAM analytic or one of
LogSim's correlation rules). Detections that have never fired go first, then the one that
has waited longest, and no detection repeats within 24 hours. At Realistic every detection
comes round about every 20 days. A few clock-keyed threats (the recurring beacons and the
daily new-country VPN login) still fire once a day on top of the budget.

The rotation is saved in `state/threat_scheduler.json`, so a restart carries on where it
left off. `GET /api/threat_scheduler` shows each module's share and how much of its
rotation has fired. To change the budget, or turn the scheduler off and go back to each
module's own timer, see `threat_scheduler` in [Configuration](../configuration.md).

## Set the event rate

Drag **Event Rate** on the card to anywhere from 0.1 to 10,000 events a second. The
**Rate** slider in the header sets every module at once.

## Read the numbers

- Each card shows the logs sent, the current rate, the threats fired and the last threat.
- **Threat Breakdown** on the card lists which threats have fired.
- **Event Timeline** shows the last two minutes. A red dot marks a threat.
- **Live Metrics** lists every module in a table. **Reset All Counters** sets the counts back
  to zero.

A red message on a card means that module could not send its logs. Check the **Health** tab.

## Build a baseline first

XSIAM's analytics compare new activity with what is normal. Run on **Benign Traffic Only**
for at least a day before you raise the threat level. Without that baseline, many
detections will not fire.

## In the new dashboard (preview)

The new dashboard's **Sources** screen does the same jobs, plus a few the classic page
can't do.

| To | Do |
|---|---|
| Start or stop one source | Click its switch. It starts at its own level and rate |
| Change a level or rate | Edit it in the source's row. Running sources change at once, with no restart |
| Start several at once | Tick them, click **Start…**, and choose a level, rate, run time and start time. Leave a choice on **Keep each** to keep every source's own setting |
| Run for a set time | In **Start…**, pick **A set time** or **Until a time**. For sources already running, tick them and use **Run for…** |
| Start later | In **Start…**, pick **At a time**. A restart of LogSim before then cancels it |
| Speed everything up or down | Use **Scale running rates** (×½, ×2, ×10) |
| Undo a change | Click **Undo** next to it in the **Run log** |

The run log lists every start, stop and change, from the new dashboard, the classic
page, the MCP tools or the schedule, and keeps it across restarts.

**Next:** [Fire threats and run scenarios](3-threats-and-scenarios.md)
