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
from integrations import msft_dns_dhcp_correlation_rules  # noqa: E402
from integrations.rule_generator_common import report  # noqa: E402


def main():
    rc = 0
    for label, mod in (("Linux rules", linux_correlation_rules),
                       ("Microsoft DNS/DHCP rules", msft_dns_dhcp_correlation_rules),
                       ("ESXi rules", esxi_correlation_rules)):
        rc |= report(label, mod.verify_generated())
    return rc


if __name__ == "__main__":
    sys.exit(main())
