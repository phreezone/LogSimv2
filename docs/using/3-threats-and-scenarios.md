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

## In the new dashboard

The new dashboard's **Scenarios** screen has the same three parts:

- **Fire one threat**: pick a **Source** and a **Threat**, then click **Fire**. The
  answer says how many logs went out and which XSIAM detection to expect.
- **Random identity campaigns**: **Turn on** or **Turn off**. While it is on, the card
  shows roughly when the next campaign runs.
- **Attack scenarios**: type in the filter to find one, then click **Run**. **Recent runs**
  lists each run with its status and how many events it sent from how many sources.

## Watch threats on the storyboard (new dashboard preview)

The new dashboard's **Storyboard** screen shows every threat LogSim fires as a
MITRE ATT&CK technique.

| Part | What it shows |
|---|---|
| Technique tiles | One tile per technique, in kill-chain columns from Reconnaissance to Impact. A tile lights up when one of its threats fires and fades as time passes. **Fade after** sets how fast |
| Seen in 24h / All | **Seen in 24h** shows techniques that fired in the last day. **All** adds every technique LogSim can produce, so you can fire one that hasn't run yet |
| Unmapped | Threats that are a whole feed rather than one behaviour, such as an IPS hit, a blocked URL or a risk score |
| Event lanes | One lane per source. Each dot is one fired threat: hover it for its technique, click it to select the technique. Pick 15 minutes to 24 hours, or type hours in **Custom**. When a window holds too many to draw, lanes show bars instead |
| Selected technique | Which sources produce it, how often it fired, the last log line LogSim sent for it, and **Fire this technique now** |

**Fire this technique now** and **Fire random threat** send real events to your
tenant, the same as **Fire Individual Threat**. They prefer a source that is
running, and a threat tied to an XSIAM analytic. When a technique has none, they
fire one that a LogSim correlation rule catches.

The storyboard keeps 24 hours of history in `state/events.jsonl`, so a restart keeps it.

Techniques are tagged against Enterprise ATT&CK v18 in `modules/attack_tags.py`.
A new threat must get a tag there, or be marked Unmapped, or the check fails:

```bash
python -m modules.attack_tags --check
```

**Next:** [Focus on one user (Bad User)](4-bad-user.md)
