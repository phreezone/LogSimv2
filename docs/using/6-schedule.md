# Plans and schedule

Use the **Plans & schedule** screen to save the sources you run together and to set things
to happen later. For example, you can launch a baseline every weekday at 08:00 and run a
scenario at 10:00.

## Plans

A plan is a saved set of sources with their threat level, rate and how long they run, such
as a quiet baseline, a demo day or a stress test. Plans are kept in `state/plans.json`.

1. Click **New plan**. It starts with the sources running now.
2. Name it, and add, remove or change its sources.
3. Click **Create plan**.

To run a plan, click **Launch…** on its card. **What will change** lists every source
before anything starts: **+** start, **~** change, **=** leave, **−** stop, and **!** for a
running source the plan would turn down. Then choose:

- **Layer on top** changes only the plan's sources. When the plan ends or you click
  **Stop**, they go back to the settings they had before.
- **Replace** stops everything not in the plan, then starts the plan.

A plan can ask you to confirm before it launches, which helps for heavy plans.

## Run a plan on a schedule

Click **Edit** on the plan and choose **On a schedule**: every day or weekdays, at a time in
LogSim's local time. A scheduled launch layers the plan on top, and keeps any source
someone turned up higher.

**This week** shows when each plan runs, as a week or a list. **Up next** lists the coming
runs: **Skip** passes one run of a repeating plan (**Unskip** brings it back), and
**Cancel** removes a one-off job.

## Schedule a job

**Schedule a job** adds a single job without a plan: start or stop one source or every
source, run a scenario, or change a rate. Run it once, every day or on weekdays.

**Clear schedule…** removes every pending job, repeating plan launches included, after
you confirm.

Scheduled jobs are saved in `state/schedule.json`, so a restart keeps them. A one-off job
whose time passed while LogSim was down is marked missed and does not run late; a
repeating job moves on to its next run.

**Next:** [Run a real endpoint attack (XDR Attack)](7-xdr-attack.md)
