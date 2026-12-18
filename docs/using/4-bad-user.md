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

![Bad User with a user and use case picked](../images/dashboard-bad-user.png)

While Bad User mode runs, a banner shows at the top of every tab, and the **Bad User** tab
lists each step of the use case as it fires. The run stops on its own when the time is up.
To end it early, click **Stop Bad User Mode**.

A step is skipped if it needs a module you did not tick, or one that doesn't fit the user,
such as AWS for a user with no AWS account. The tab shows which steps will be skipped
before you start.

## In the new dashboard

The **Bad User** screen works the same way. Pick the user and use case under **Who and
what**, and the duration, threat level, events per second and sources under **How hard
and how long**. Then click **Start Bad User**.

Before you start, the screen warns when the user can't give a full case. For example, a
macOS user gets no Windows or Active Directory events. Sources that don't fit the user are
tagged in the source list.

While it runs, a banner with an **Open** link shows on every screen. The Bad User screen
shows the time left, logs and threats sent, each use-case step as it fires, and what each
source sent. Click **Stop Bad User** to end it early.

See [Bad User use cases](../bad-user-playbooks.md) for what each use case does.

**Next:** [Run a training class](5-training-mode.md)
