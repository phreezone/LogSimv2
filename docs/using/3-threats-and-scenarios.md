# Fire threats and run scenarios

Use the **Threats & Scenarios** tab when you want a detection now, instead of waiting for
the threat level to produce one.

## Fire one threat

1. Under **Fire Individual Threat**, pick a **Module**.
2. Pick a **Threat Event**. The list is grouped by the XSIAM detection each threat is built
   to trigger.
3. Click **Fire**.

The module does not need to be running.

![Fire Individual Threat with Okta SSO and a threat picked](../images/dashboard-fire-threat.png)

[Detections](../detections.md) lists every threat you can fire and the XSIAM detection it targets.

## Run an attack scenario

A scenario is an attack in several steps across several products. Every step uses the same
user, host and IP addresses, so XSIAM can link the steps into one incident.

1. Under **Run Attack Scenario**, find the scenario you want.
2. Click **Run**.

The scenario runs once in the background. Each scenario needs the modules it uses to be
connected. See [Attack scenarios](../attack-scenarios.md) for which modules each scenario
uses and what to look for in XSIAM.

Scenarios marked **requires target box** are the XDR Attack stories. They need the setup on
[Run a real endpoint attack](7-xdr-attack.md).

![The attack scenario list](../images/dashboard-scenarios.png)

## Random identity campaigns

Click **Enable** next to **Random identity campaigns**, at the top of the scenario list.
LogSim then runs a random identity attack across Entra ID, Office 365 and Windows about
every 12 hours. The setting turns itself off every time LogSim restarts.

**Next:** [Focus on one user (Bad User)](4-bad-user.md)
