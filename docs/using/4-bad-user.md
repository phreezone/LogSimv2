# Focus on one user (Bad User)

Bad User mode sends suspicious activity for a single user, for a set time, so that user
rises to the top of XSIAM's user risk scores. Keep your other sources running. The user
only stands out if everyone else looks normal.

![The Bad User screen](../images/dashboard-bad-user.jpg)

1. Open the **Bad User** screen.
2. Under **Who and what**, pick a **Department**, then a **User**.
3. Pick a **Use case**, or leave it on **Random mix of threats**. A use case runs one attack
   story in order, for example a phishing click that ends in data theft.
4. Under **How hard and how long**, set the duration (1 to 480 minutes), **Threat level**
   and **Events per second**.
5. Tick the **Sources** to include.
6. Click **Start Bad User**.

Before you start, the screen warns when the user can't give a full case. For example, a
macOS user gets no Windows or Active Directory events. Sources that don't fit the user,
such as AWS for a user with no AWS account, are tagged in the source list, and the use
case's steps show which will be skipped.

While Bad User mode runs, a banner with an **Open** link shows on every screen. The Bad
User screen shows the time left, logs and threats sent, each use-case step as it fires,
and what each source sent. The run stops on its own when the time is up. Click **Stop Bad
User** to end it early.

See [Bad User use cases](../bad-user-playbooks.md) for what each use case does.

**Next:** [Run a training class](5-training-mode.md)
