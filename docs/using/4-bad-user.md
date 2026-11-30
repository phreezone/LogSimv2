# Focus on one user (Bad User)

Bad User mode sends suspicious activity for a single user, for a set time, so that user
rises to the top of XSIAM's user risk scores. Keep your other modules running. The user
only stands out if everyone else looks normal.

1. Open the **Bad User** tab.
2. Pick a **Department**, then a **User**.
3. Pick a **Use case**, or leave it on **Random mix of threats**. A use case runs one attack
   story in order, for example a phishing click that ends in data theft.
4. Set the **Duration**, **Threat Level** and **Event Rate**.
5. Tick the **Modules** to include.
6. Click **Start Bad User Mode**.

![TODO: screenshot — Bad User form filled in](../images/dashboard-bad-user.png)

While Bad User mode runs, a banner shows at the top of every tab, and the **Bad User** tab
lists each step of the use case as it fires. The run stops on its own when the time is up.
To end it early, click **Stop Bad User Mode**.

A step is skipped if it needs a module you did not tick, or one that doesn't fit the user,
such as AWS for a user with no AWS account. The tab shows which steps will be skipped
before you start.

See [Bad User use cases](../bad-user-playbooks.md) for what each use case does.

**Next:** [Run a training class](5-training-mode.md)
