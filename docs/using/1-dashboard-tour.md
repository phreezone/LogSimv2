# Tour the dashboard

![The Overview screen](../images/dashboard-overview.jpg)

## The sidebar

The sidebar on the left lists every screen.

| Screen | Use it to |
|---|---|
| **Overview** | See the current event rate, sources running, threats and logs sent, a rate line per source, and a table of every source |
| **Storyboard** | Watch fired threats as MITRE ATT&CK techniques, and fire a technique on demand |
| **Sources** | Start, stop and tune each log source, and undo changes |
| **Plans & schedule** | Save sets of sources as plans, launch them now or on a schedule, and queue jobs |
| **Scenarios** | Fire one threat, run a multi-step attack scenario, or turn on random identity campaigns |
| **Bad User** | Point suspicious activity at one user for a set time |
| **XDR Attack** | Run real attack techniques on a lab workstation with a Cortex XDR agent |
| **Vulnerability scanning** | Choose which vulnerability scanners LogSim plays, and connect them to XSIAM |
| **Health** | Check every connection in your `.env`, worst first |

At the bottom of the sidebar:

- **Live** means the dashboard gets updates from LogSim as they happen. **Polling every
  2 s** means it fell back to asking every two seconds, which works just as well.
- **Classic dashboard** opens the previous dashboard in a new tab.
- **Light** and **Dark** switch the theme.

## Overview

- **Events per second**, **Sources running**, **Threats sent** and **Logs sent** sum up
  the whole run.
- **Events per second by source** draws a line per sending source over the last two
  minutes. Dots mark threats. The busiest sources get their own colour and the rest fold
  into **Other**. Click **All sources** in the legend to add the total.
- The **Sources** table lists every source with its status, threat level, rate, logs,
  threats and last threat. Click a source's threat count to see its threats by type.

## Alerts

When a health check gets worse or a source stops sending, an alert pops up on
whatever screen you're on. Turn on desktop alerts on the **Health** screen to get them
from your browser too.

## Docs and search

- **Docs** in the top right opens these guides in a panel beside the screen. Every
  screen has a link, such as **How starting and pacing works**, that opens the guide for
  that screen.
- **Search screens and docs** (press **/**) finds a screen or a guide by name.

**Next:** [Run sources](2-run-modules.md)
