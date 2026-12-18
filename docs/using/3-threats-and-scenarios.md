# Fire threats, run scenarios and watch the storyboard

Use the **Scenarios** screen when you want a detection now, instead of waiting for the
threat level to produce one. Everything on it sends real events to your tenant straight
away. The **Storyboard** screen then shows what fired.

![The Scenarios screen](../images/dashboard-scenarios.jpg)

## Fire one threat

1. Under **Fire one threat**, pick a **Source**.
2. Pick a **Threat**. The list is grouped by the XSIAM alert each threat is built to raise,
   and only lists threats built to raise one.
3. Click **Fire**.

The source does not need to be running. The answer says how many logs went out and which
alert to expect.

[Detections](../detections.md) lists every threat you can fire and the XSIAM detection it
targets.

## Run an attack scenario

A scenario is an attack in several steps across several sources. Every step uses the same
user, host and IP addresses, so XSIAM can link the steps into one incident.

1. Under **Attack scenarios**, type in **Filter scenarios** to find one.
2. Click **Run**.

The scenario runs once in the background. **Recent runs** lists each run with its status
and how many events it sent from how many sources. Each scenario needs the sources it uses
to be connected. See [Attack scenarios](../attack-scenarios.md) for which sources each
scenario uses and what to look for in XSIAM.

Attacks that run real techniques on a lab workstation are on the **XDR Attack** screen
instead. See [Run a real endpoint attack](7-xdr-attack.md).

## Random identity campaigns

Click **Turn on** under **Random identity campaigns**. LogSim then runs a random identity
attack across Entra ID, Office 365 and Windows about every 12 hours, at least 2 hours
apart. While it is on, the card shows roughly when the next campaign runs. The setting
turns itself off every time LogSim restarts.

## Watch threats on the storyboard

The **Storyboard** screen shows every threat LogSim fires as a MITRE ATT&CK technique.

![The Storyboard screen](../images/dashboard-storyboard.png)

| Part | What it shows |
|---|---|
| **Techniques seen** | One tile per technique, in tactic columns from Reconnaissance to Impact. A tile lights up when one of its threats fires, then shows **Recent** and **Going stale** as time passes. **Fade after** (1, 5, 15 or 60 minutes) sets how fast |
| **Seen in 24h** / **All** | **Seen in 24h** shows techniques that fired in the last day. **All** adds every technique LogSim can produce, so you can fire one that hasn't run yet |
| **Unmapped** | Threats that are a whole feed rather than one behaviour, such as an IPS hit, a blocked URL or a risk score |
| **Event lanes** | One lane per source. Each dot is one fired threat: hover it for its technique, click it to select the technique. Pick 15 minutes to 24 hours, or type hours in **Custom**. The quietest sources are left out when there are many. When a window holds too many to draw, lanes show bars instead |
| **Technique fires per 5 minutes** | How many techniques fired in each 5 minutes of the last hour |
| **Most frequent · 24h** | The techniques that fired most in the last day. Click one to select it |
| **Selected technique** | How often it fired in the last 24 hours and when it last fired, which sources fired it and which can produce it, **Fire this technique now**, the last log line LogSim sent for it under **Sample event**, and a link to its page on attack.mitre.org |

**Fire this technique now** and **Fire random threat** send real events to your
tenant, the same as **Fire one threat**. They prefer a source that is running, and a
threat tied to an XSIAM analytic. When a technique has none, they fire one that a LogSim
correlation rule catches.

The storyboard keeps 24 hours of history in `state/events.jsonl`, so a restart keeps it.

### How threats map to techniques

The storyboard uses Enterprise ATT&CK v20.1, which has 15 tactics: v20 replaced Defense
Evasion with **Stealth** and **Defense Impairment**. A threat lights the techniques its
detection reports, so the tile matches the alert XSIAM raises:

- for a threat aimed at an XSIAM analytic, the techniques Palo Alto's analytics docs give
  that analytic;
- for a threat a LogSim correlation rule catches, the rule's MITRE techniques.

Where the detection is too broad to say what the threat is, the threat's own tags in
`modules/attack_tags.py` add the specific technique. A threat with neither shows as
**Unmapped**. A new threat must resolve to a technique or be marked Unmapped, or the
check fails:

```bash
python -m modules.attack_tags --check
```

`integrations/attack_mitre_sync.py` rebuilds the ATT&CK catalog and the detection
mapping (`modules/attack_catalog.json` and `modules/detection_mitre.json`). Run it with no
options after you change a correlation rule.

**Next:** [Focus on one user (Bad User)](4-bad-user.md)
