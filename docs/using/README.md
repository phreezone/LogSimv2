# Use LogSim

These pages assume you finished the [setup guide](../setup/README.md) and data is reaching
your tenant. Everything here is done from the dashboard at `http://localhost:5000`.

1. [Tour the dashboard](1-dashboard-tour.md)
2. [Run sources](2-run-modules.md): start and stop log sources, set threat level and rate
3. [Fire threats, run scenarios and watch the storyboard](3-threats-and-scenarios.md)
4. [Focus on one user (Bad User)](4-bad-user.md)
5. [Run a training class](5-training-mode.md)
6. [Plans and schedule](6-schedule.md)
7. [Run a real endpoint attack (XDR Attack)](7-xdr-attack.md)
8. [Run without the dashboard](8-without-the-dashboard.md)
9. [Play vulnerability scanners](../modules/vuln-scanner.md): Rapid7, Tenable and Greenbone

**A good first session:** start every source on **Benign Traffic Only** and leave it
running for a day so XSIAM learns what normal looks like. Then switch to **Realistic**,
fire a few threats, and watch them light up on the **Storyboard**.

The previous dashboard is still at `http://localhost:5000/classic`. It is the only place
that offers [training mode](5-training-mode.md).
