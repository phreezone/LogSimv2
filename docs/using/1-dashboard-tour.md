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
  threats and last threat. Threats from attack scenarios and Bad User count too (identity campaigns appear only on the Storyboard). The counts start from zero when LogSim restarts. Background threats begin after a source has run for 10 minutes. Click a source's threat count to see its threats by type. The last threat links to its alert in XSIAM once the alert exists (needs `XSIAM_API_BASE`, `XSIAM_API_KEY_ID` and `XSIAM_API_KEY` in `.env`; matched by alert name and time, checked every minute).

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

On the Storyboard, a selected technique links to the newest XSIAM alert for what LogSim sent under it (under **Last seen**; if none has an expected name, the newest alert tagged with the same technique, marked as such; needs the `XSIAM_API_*` settings).

**Log Viewer** (under System) shows the logs as they are sent, newest on top and rolling down: a running count, time (with your UTC offset), log source, target dataset and the log. Scroll down to hold the view; **Jump to newest** resumes. Lines that are part of an attack are red. It keeps the newest 20,000 lines in memory and saves nothing. Command-line runs outside the dashboard don't appear there.

The **Bad User** screen lists the XSIAM alerts that name the targeted user or their computer since the run started, each with the events XSIAM attached to it (**Show**).
