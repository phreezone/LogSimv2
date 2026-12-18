# Run a real endpoint attack (XDR Attack)

Everywhere else, LogSim sends simulated logs. The **XDR Attack** screen is different. It runs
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

2. Restart LogSim and open the **XDR Attack** screen.
3. If any **Preflight** check is not green, click **Workstation installer**, run the
   installer on the workstation, then click **Check again**. When `.env` names more than
   one workstation, pick the one to check.

To see which expected alerts fired after a run, also set the XSIAM API settings
`XSIAM_API_BASE`, `XSIAM_API_KEY_ID` and `XSIAM_API_KEY`. They are listed in `.env.example`.

## Run a story

1. Pick a **Story**. Its tactics and techniques show below it.
2. The first time, tick **Dry run**. A dry run sends only the network logs and runs nothing
   on the workstation.
3. Under **Network logs sent with the techniques**, tick the firewall and DNS products you
   have connected.
4. When `.env` names more than one workstation, tick the boxes to run on. Each ticked box
   runs the same story at the same time.
5. Click **Run story**. Unless **Dry run** is ticked, the note beside it names the
   workstations that will run real techniques.

Each workstation gets its own result card with the techniques that ran. When **Scorecard**
is ticked, the card lists which expected alerts fired. Detections can take several minutes
to appear. Click **Re-score** later to check again without rerunning the story. A result
card stays when you move to another screen and come back.

The other options, such as **Timing**, **Domain override**, **Skip steps** and
**Prevention probe**, are explained in the guide below.

See [XDR attack orchestration](../modules/xdr-orchestration.md) for every setting and the
full list of stories.

**Next:** [Run without the dashboard](8-without-the-dashboard.md)
