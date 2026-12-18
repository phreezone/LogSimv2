# Adding a module

A module is one Python file in `modules/`. LogSim loads every file there at startup, so a
new module shows up in the dashboard and the terminal menu with no other registration.

## 1. Declare the module

At the top of `modules/my_firewall.py`:

```python
NAME = "My Firewall"
DESCRIPTION = "Simulates My Firewall syslog."
CONFIG_KEY = "my_firewall_config"        # its section in config.json
XSIAM_VENDOR = "MyVendor"                # the dataset becomes myvendor_myproduct_raw
XSIAM_PRODUCT = "MyProduct"
NATIVE_TRANSPORT = "syslog"              # syslog, http, s3, pubsub, wec or cribl
SOURCE_IDENTIFIER = "af01292940d7426594d3d3e55ae17ee0"  # Cribl fallback route (generic UUID)
```

`NATIVE_TRANSPORT` and `SOURCE_IDENTIFIER` decide how logs reach XSIAM. See
[Transports](transports.md).

## 2. Write `generate_log`

```python
def generate_log(config, scenario=None, threat_level="Realistic",
                 benign_only=False, context=None, scenario_event=None):
    if scenario_event:          # a named threat: on-demand fire or a scenario step
        return _threat(config, scenario_event, context), scenario_event
    if benign_only:
        return _benign(config)
    ...
```

Return one log, a list of logs, or a `(logs, event_name)` tuple. Return the threat's name
with a threat so the dashboard counts it. `context` carries a scenario's shared user, host
and addresses; use it when present so every step names the same people.

## 3. List the threats

```python
def get_threat_names():
    return ["port_scan", "c2_beacon"]

ANALYTIC_ALERTS = {"port_scan": "Port scan"}   # threat -> the XSIAM alert it triggers
```

All threats run in long-running sessions. Only those in `ANALYTIC_ALERTS` are offered on
demand on the dashboard's **Fire Individual Threat** list.

## 4. Add its settings

Add a section to `config.json` for the module's non-secret settings:

```json
"my_firewall_config": {
  "transport": "syslog",
  "syslog_port": 1520,
  "hostname": "MY-FW-01"
}
```

Put URLs, keys and passwords in `.env`, never in `config.json`. An HTTP module names its
collector through `http_collectors`. See [Configuration](configuration.md#transports).

Draw users from the shared pickers in `modules/session_utils.py`, not your own list, so your
module's users and addresses match every other feed.

## 5. Run it

Start LogSim. The module appears on the **Sources** screen under **Other** until you add it to `dashboard/ui/src/screens/sources/catalog.ts` (a UI test fails until you do).
