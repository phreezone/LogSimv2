"""Check every correlation-rule generator against the committed JSON in XSIAM imports.

Exit 1 when a generator's output and its rule files or bundle.json copies disagree, which
means someone edited the JSON by hand (the next generator run would undo it) or changed a
generator without rewriting the JSON. Run before committing rule changes:
    python integrations/correlation_rules_generators_check.py
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from integrations import esxi_correlation_rules, linux_correlation_rules  # noqa: E402
from integrations import entra_risk_correlation_rules, msft_dns_dhcp_correlation_rules  # noqa: E402
from integrations.rule_generator_common import report  # noqa: E402

# Modules whose hand-kept CORRELATION_RULES table (on-demand fire targets, read by
# modules/threat_catalog.py) names rules in XSIAM imports.
_HAND_TABLES = ("httpd", "infoblox_dns", "proofpoint_email")


def on_demand_targets():
    """Problems with the on-demand correlation targets: a CORRELATION_RULES entry that names
    no enabled rule in XSIAM imports or no threat of its module."""
    import glob
    import importlib
    import json
    enabled = set()
    for f in glob.glob(os.path.join(_ROOT, "XSIAM imports", "*.json")):
        base = os.path.basename(f)
        if base.startswith(("bundle", "tenant_export", "reload_ledger", "rule_ids")):
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        for r in d if isinstance(d, list) else [d]:
            if isinstance(r, dict) and r.get("is_enabled") and r.get("name"):
                enabled.add(r["name"])
    problems = []
    for m in _HAND_TABLES:
        mod = importlib.import_module("modules." + m)
        threats = set(mod.get_threat_names())
        for t, rules in (getattr(mod, "CORRELATION_RULES", None) or {}).items():
            if t not in threats:
                problems.append(f"modules/{m}.py CORRELATION_RULES: '{t}' is not a threat of the module")
            problems += [f"modules/{m}.py CORRELATION_RULES['{t}']: no enabled rule named '{n}'"
                         for n in rules if n not in enabled]
    return problems


def main():
    rc = 0
    for label, mod in (("Linux rules", linux_correlation_rules),
                       ("Microsoft DNS/DHCP rules", msft_dns_dhcp_correlation_rules),
                       ("ESXi rules", esxi_correlation_rules),
                       ("Entra risk rules", entra_risk_correlation_rules)):
        rc |= report(label, mod.verify_generated())
    problems = on_demand_targets()
    for p in problems:
        print("  " + p)
    print("On-demand correlation targets: " + ("%d problem(s)" % len(problems) if problems
                                               else "every name is an enabled rule"))
    return rc | (1 if problems else 0)


if __name__ == "__main__":
    sys.exit(main())
