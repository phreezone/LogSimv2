# Schedule jobs

Use the **Schedule** tab to set things to happen later. For example, you can start every
module at 8:00 and run a scenario at 10:00.

1. Pick a **Job Type**: Module Start, Module Stop, Global Start, Global Stop, Run Scenario or
   Change Rate.
2. Fill in the fields for that job, such as the module, threat level or scenario.
3. Under **When**, enter a number of minutes from now, or an exact time.
4. Click **Add to Schedule**.

![Adding a scheduled scenario run](../images/dashboard-schedule.png)

Queued jobs are listed under **Scheduled Jobs**. Click **Cancel** on a job to remove it, or
**Clear Pending** to remove every job that hasn't run yet. Scheduled jobs are saved in
`state/schedule.json`, so a restart keeps them. A one-off job whose time passed while LogSim
was down is marked missed and does not run late; a repeating job moves on to its next run.

## Plans (new dashboard preview)

On the new dashboard's **Plans & schedule** screen, a plan is a saved set of sources with
their threat level, rate and how long they run (`state/plans.json`).

- **Launch…** shows what will change before anything starts: **+** start, **~** change,
  **=** leave, **−** stop, and **!** for a running source the plan would turn down.
- **Layer on top** changes only the plan's sources. When the plan ends or you click
  **Stop**, they go back to what they were. **Replace** also stops every other source.
- **Edit → On a schedule** launches the plan on chosen days at a time, such as weekdays
  08:00. A scheduled launch layers the plan and keeps any source someone turned up higher.
- **Up next** lists the coming runs: **Skip** passes one run of a repeating plan, and
  **Cancel** removes a one-off job.
- **Schedule a job** adds any of the classic job types without a plan: start or stop one
  source or every source, run a scenario, or change a rate. It can repeat daily or on
  weekdays.
- **Clear schedule…** removes every pending job, repeating plan launches included, after
  you confirm.

**Next:** [Run a real endpoint attack (XDR Attack)](7-xdr-attack.md)
