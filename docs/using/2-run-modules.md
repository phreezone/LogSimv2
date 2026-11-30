# Run modules

Each module sends one product's logs, for example Cisco ASA or Okta. A running module
always sends normal background traffic, and mixes in threats at the threat level you choose.

## Start and stop a module

1. Open the **Modules** tab.
2. On the module's card, click **Start**. Click **Stop** to end it.

To run everything, click **Start All** in the header.

![TODO: screenshot — a module card with threat level, Start and rate slider](../images/dashboard-module-card.png)

## Set the threat level

Pick a level from the drop-down on the card, or from **All modules** in the header.

| Level | Threats per module |
|---|---|
| Benign Traffic Only | None |
| Realistic | About 1 every 2 hours |
| Elevated | About 1 an hour |
| High | About 1 every 30 minutes |
| Extreme | About 1 every 10 minutes |
| Insane | As often as possible (for stress testing only) |

The Microsoft modules (Entra ID and Office 365) pace their threats differently, but their
levels run from quiet to busy in the same order.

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

**Next:** [Fire threats and run scenarios](3-threats-and-scenarios.md)
