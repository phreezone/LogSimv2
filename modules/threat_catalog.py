"""Which threats can be fired on demand, and the XSIAM analytic each one targets.

Every module keeps generating ALL of its threats during long-running sessions; that is
what gives XSIAM a realistic mix. On-demand firing (the dashboard's Fire Individual
Threat panel, the MCP fire_event tool, the CLI "specific threat" menu) is narrower: it
offers only threats built to trigger a native XSIAM analytics alert (XDR Analytics or
Analytics BIOC), because firing anything else on demand gives the operator nothing to
look for.

A module declares its mapping in one of two ways:

  get_threat_info()   list of {"event", "analytic", "xsiam_alert", ...} — the firewall
                      modules, whose threat tables already carry these fields
  ANALYTIC_ALERTS     {threat_key: "alert name"} — every other module; a threat absent
                      from the dict is background-only

A module with neither (or an empty ANALYTIC_ALERTS) offers no analytic threats. Proofpoint,
Infoblox and Apache httpd are in that position: Cortex publishes no analytics for those
data sources, so their on-demand threats are the correlation-only ones below.

Alert names are the ones the tenant actually raises where that has been observed (the
tenant often fires a named variation, e.g. "Suspicious port scan" for Port Scan), and
the published Cortex name otherwise.

Correlation-only threats (added 2026-12-16). A threat no Cortex analytic covers but one of
LogSim's own correlation rules does is offered too, with the RULE as its target, so its
rule can be fire-tested in minutes instead of waiting for a long-running session to draw
it. Two sources:

  generator-owned rules   Linux, ESXi and Microsoft DNS/DHCP rule specs name the threat
                          they catch (`threats`, `threat`, else `event`), so the mapping
                          comes from integrations/*_correlation_rules.py and cannot drift
  CORRELATION_RULES       {threat_key: [rule name, ...]} on a module, for hand-written
                          rules (Infoblox, Apache httpd, Proofpoint); several names mean
                          tiered rules, of which one fires

An analytic target wins when a threat has both. Each entry carries `kind`: "analytic"
or "correlation". Correlation-only threats are offered to the MCP tools only: the
dashboard's Fire panel and the CLI menu list analytic threats, and the dashboard API
adds the correlation ones only when the caller asks (include=correlation).
"""

import importlib

_NON_ANALYTIC_PREFIX = "[Non-Analytic] "


def analytic_threats(module):
    """[{"event": key, "alert": name}, ...] for the module's on-demand threats,
    in the module's own threat order."""
    info_fn = getattr(module, "get_threat_info", None)
    if callable(info_fn):
        return [{"event": i["event"], "alert": i["xsiam_alert"]}
                for i in info_fn() if i.get("analytic") and i.get("xsiam_alert")]
    table = getattr(module, "ANALYTIC_ALERTS", None) or {}
    names_fn = getattr(module, "get_threat_names", None)
    names = names_fn() if callable(names_fn) else list(table)
    return [{"event": n, "alert": table[n]} for n in names if n in table]


def canonical_name(module, name):
    """Map a legacy threat name to its current key: strips the retired
    '[Non-Analytic] ' display prefix and applies a module's rename table."""
    if not name:
        return name
    if name.lower().startswith(_NON_ANALYTIC_PREFIX.lower()):
        name = name[len(_NON_ANALYTIC_PREFIX):]
    renamed = getattr(module, "_RENAMED_THREATS", None) or {}
    new = renamed.get(name.upper())
    if new:
        return new.lower() if name == name.lower() else new
    return name


# module file name -> (generator module, rule-spec filter) for generator-owned rules.
_RULE_GENERATORS = {
    "linux_auth":  ("integrations.linux_correlation_rules", None),
    "vmware_esxi": ("integrations.esxi_correlation_rules", None),
    "ms_dhcp":     ("integrations.msft_dns_dhcp_correlation_rules", "dhcp"),
    "ms_dns":      ("integrations.msft_dns_dhcp_correlation_rules", "dns"),
    "azuread_identity_protection": ("integrations.entra_risk_correlation_rules", None),
}
_GENERATED = {}


def _module_key(module):
    return getattr(module, "__name__", "").rsplit(".", 1)[-1]


def _threat_names(module):
    fn = getattr(module, "get_threat_names", None)
    try:
        return list(fn()) if callable(fn) else []
    except Exception:
        return []


def _generated_rules(module):
    """{threat_key: [rule names]} from the module's rule generator, if it has one."""
    key = _module_key(module)
    if key in _GENERATED:
        return _GENERATED[key]
    out = {}
    spec = _RULE_GENERATORS.get(key)
    if spec:
        try:
            gen = importlib.import_module(spec[0])
            for r in gen.RULES:
                if spec[1] and r.get("module") != spec[1]:
                    continue
                name = gen.build(r)["name"]
                for t in r.get("threats") or [r.get("threat") or r["event"]]:
                    out.setdefault(t, []).append(name)
        except Exception as exc:
            # Offer nothing rather than break the Fire API, but say why: a silent {} hid
            # a pythonw import failure (sys.stdout is None there) on 2026-12-17.
            out = {}
            import sys
            if sys.stderr:
                print(f"[threat_catalog] {spec[0]} unavailable, no correlation threats for "
                      f"{key}: {type(exc).__name__}: {exc}", file=sys.stderr)
    _GENERATED[key] = out
    return out


def correlation_threats(module):
    """[{"event", "alert", "kind": "correlation"}] for threats one of LogSim's correlation
    rules catches, in the module's own threat order. `alert` names the rule (or the tiered
    rules, "A or B")."""
    table = {t: list(rules) for t, rules in _generated_rules(module).items()}
    for t, rules in (getattr(module, "CORRELATION_RULES", None) or {}).items():
        table.setdefault(t, []).extend(r for r in rules if r not in table.get(t, []))
    out = []
    for n in _threat_names(module):
        # Rule specs use the bare key; the module may still carry a wip_ prefix.
        rules = table.get(n) or (table.get(n[4:]) if n.lower().startswith("wip_") else None)
        if rules:
            out.append({"event": n, "alert": " | ".join(rules), "rules": list(rules),
                        "kind": "correlation"})
    return out


def on_demand_threats(module, correlation=False):
    """What is offered on demand: analytic threats, then (with correlation=True, the MCP
    path only) correlation-only ones."""
    out = [dict(t, kind="analytic") for t in analytic_threats(module)]
    if correlation:
        seen = {t["event"].lower() for t in out}
        out += [t for t in correlation_threats(module) if t["event"].lower() not in seen]
    return out


def resolve_on_demand(module, name, correlation=False):
    """(event_key, alert, kind) if `name` may be fired on demand, else None. `event_key`
    is the module's own spelling, ready to pass as scenario_event. Matching is
    case-insensitive (modules differ: aws uses UPPER keys, okta lower). Correlation-only
    threats resolve only with correlation=True."""
    want = (canonical_name(module, name) or "").lower()
    for t in on_demand_threats(module, correlation=correlation):
        if t["event"].lower() == want:
            return t["event"], t["alert"], t["kind"]
    return None
