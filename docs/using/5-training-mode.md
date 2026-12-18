# Run a training class

Training mode gives every student the same attack story, each under their own user name and
IP range, so one student's detection rule never matches another student's data. The same
seed produces the same story every time.

Training mode is only in the classic dashboard, at `http://localhost:5000/classic` (or
**Classic dashboard** at the bottom of the sidebar). The new dashboard doesn't offer it.

Stop all sources before you start. A training run can't share LogSim with running sources.

1. In the classic dashboard, open **Threats & Scenarios** and scroll down to **Training Mode**.
2. Pick a **Pack** and set **# Students**.
3. Leave **Variant / seed** empty to get the pack's usual story, or click **New variant** to
   get a different one.
4. Choose how to send it:
   - **Bulk stage (backfill 4h)** sends four hours of history at once, so students can start
     hunting straight away.
   - **Stream now (4h live)** sends the same story live over four hours, so students' rules
     fire while it happens.
5. Click **Stop** to end a run early.

![Training Mode with a pack picked](../images/dashboard-training.png)

Students are named `EXAMPLECORP\student1`, `EXAMPLECORP\student2` and so on. See
[Training mode](../training-mode.md) to write your own packs.

**Next:** [Schedule jobs](6-schedule.md)
