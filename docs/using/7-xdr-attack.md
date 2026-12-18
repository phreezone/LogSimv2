# Run a real endpoint attack (XDR Attack)

Everywhere else, LogSim sends simulated logs. The **XDR Attack** tab is different. It runs
real attack techniques on a Windows workstation that has the Cortex XDR agent, and sends
matching network logs for that same machine. XSIAM joins both into one incident.

You need a lab workstation that you are allowed to attack, with the Cortex XDR agent
installed and WinRM turned on. Never point this at a production machine.

## Set it up once

1. Add the workstation to `.env`:

   ```bash
   XDR_TARGET_HOST=<workstation IP or hostname>
   XDR_TARGET_WINRM_USER=<local admin user>
   XDR_TARGET_WINRM_PASSWORD=<local admin password>
   ```

2. Restart LogSim and open the **XDR Attack** tab.
3. If any **Preflight** check is not green, click **Generate workstation installer**, run
   the installer on the workstation, then click **Re-check preflight**.

To see which expected alerts fired after a run, also set the XSIAM API settings
`XSIAM_API_BASE`, `XSIAM_API_KEY_ID` and `XSIAM_API_KEY`. They are listed in `.env.example`.

## Run a story

1. Pick a story.
2. The first time, tick **Dry-run**. A dry run sends only the network logs and runs nothing
   on the workstation.
3. Under **Network logs**, tick the firewall and DNS products you have connected.
4. Click **Run story**.

![XDR Attack with preflight green and a story picked](../images/dashboard-xdr.png)

When **Scorecard** is ticked, the run result lists which expected alerts fired. Detections
can take several minutes to appear. Click **Re-score** later to check again without
rerunning the story.

## In the new dashboard

The **XDR Attack** screen has the same settings:

- **Workstation installer** downloads the installer.
- **Preflight** has **Check again**. When `.env` names more than one workstation, pick the
  one to check.
- **Run a story** shows each story's tactics and techniques. Tick more than one workstation
  to run the same story on each at the same time.
- The run button names the workstations that will run real techniques, unless **Dry run**
  is ticked.

Each workstation gets its own result card with the techniques that ran, the scorecard, and
**Re-score**. A result card stays when you move to another screen and come back.

See [XDR attack orchestration](../modules/xdr-orchestration.md) for every setting and the
full list of stories.

**Next:** [Run without the dashboard](8-without-the-dashboard.md)
