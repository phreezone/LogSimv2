# Terminal menu and run modes

The dashboard covers everything here. This page is for running LogSim from the terminal
menu instead.

## Start it

```bash
python log_simulator.py
```

On Docker, the menu is on the container's console: `docker compose attach logsim`, and
leave with **Ctrl+P** then **Ctrl+Q**.

At startup LogSim loads `.env` and `config.json`, and loads every module in `modules/`. It
fetches the current Tor exit list, falling back to `tor_exit_nodes` in `config.json`. It
also builds one set of users, devices and IP addresses that every module shares for the
whole run.

## Menu choices

| Choice | What it does | Use it for |
|---|---|---|
| **1. Product logs** | Runs the modules you pick, at the threat level you pick, until you stop it | Analytics baselines, parsing checks, rule tuning |
| **2. Attack scenario** | Runs one multi-product attack, then returns to the menu | Correlation rules, playbooks, training |
| **3. Specific threat** | Fires one threat from one module, once or until Ctrl+C | Checking that one detection fires |
| **q** | Quits LogSim, including the dashboard | |

**Product logs** asks three things:

1. Which modules to run, for example `1,3,5` or `all`.
2. The threat level. See [Threat levels](using/2-run-modules.md).
3. **Serial** runs the modules one after another. **Parallel** gives each module its own
   thread, which gives a denser stream and suits many modules at once.

**Attack scenario** lists every scenario. A step whose module isn't connected is skipped,
and the rest still run. The scenarios are described in
[Attack scenarios](attack-scenarios.md).

**Specific threat** lists each module's threats. The ones that trigger a detection are
listed in [Detections](detections.md).

## Threat levels

The threat level applies to **Product logs** only. Scenarios and specific threats always
run in full.

- Each module counts its own time between threats.
- The Microsoft modules fire threats as episodes after a 500-record benign warmup. See
  [Threat model](modules/microsoft-entra.md#threat-model).
- A firewall's `mgmt_logging_suppressed` threat turns that device's logging off for 10–40
  minutes. At high threat levels this can look like a stalled module; logging comes back
  on its own.

Run **Benign Traffic Only** for a while before adding threats. XSIAM's analytics need a
baseline of normal activity first.
