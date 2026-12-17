"""Build the Microsoft Entra ID Protection correlation rules (risk detections left at risk).

    python integrations/entra_risk_correlation_rules.py           # write XSIAM imports/entra_risk_*.json + bundle
    python integrations/entra_risk_correlation_rules.py --check [--minutes N]   # run each rule's query on tenant data
    python integrations/entra_risk_correlation_rules.py --apply   # create missing rules, update changed ones

Cortex ships no analytic that reads Entra ID Protection risk detections. The Azure analytics
read sign-ins and directory audit. Their one risk-aware detector, "A possible risky login to
Azure", reads the sign-in record's risk level, not the UserRiskEvents /
ServicePrincipalRiskEvents categories. Checked 2026-12-17 against Alerts by data source
(AzureAD, AzureAD Audit Log). So every threat in modules/azuread_identity_protection.py
needs a correlation rule. These two rules cover all of them: one for users, one for service
principals.

The categories are modelled (Microsoft Entra ID modeling rule on msft_azure_raw), so the rules
filter on XDM fields:
    xdm.event.original_event_type  category          (UserRiskEvents / ServicePrincipalRiskEvents)
    xdm.alert.description          riskState         (atRisk / dismissed / remediated / confirmedSafe)
    xdm.alert.severity             riskLevel         (low / medium / high)
    xdm.alert.subcategory          riskEventType     (leakedCredentials, anonymizedIPAddress, ...)
    xdm.observer.type              source            (IdentityProtection, MicrosoftCloudAppSecurity, ...)
    xdm.source.user.upn            userPrincipalName (user detections)
    xdm.source.application.name    servicePrincipalDisplayName (service-principal detections)
    xdm.source.ipv4 / xdm.source.location.country  where the risky activity came from
"""

import argparse
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
from integrations.rule_generator_common import merge_into_bundle, report, verify  # noqa: E402
if hasattr(sys.stdout, "reconfigure"):   # None under pythonw (the dashboard imports these)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_IMPORTS = os.path.join(_ROOT, "XSIAM imports")
_PREFIX = "Microsoft Entra — "

# The threats each rule covers (keys of modules/azuread_identity_protection.SCENARIOS).
_USER_THREATS = [
    "wip_leaked_credentials", "wip_malicious_ip_signin", "wip_anonymous_ip_signin",
    "wip_impossible_travel_risk", "wip_password_spray_risk", "wip_new_country_risk",
    "wip_malware_ip_risk", "wip_token_issuer_anomaly_risk", "wip_suspicious_browser_risk",
    "wip_inbox_manipulation_risk", "wip_threat_intel_risk", "wip_anomalous_token_risk",
    "wip_unfamiliar_features_risk", "wip_admin_confirmed_compromised_risk",
    "wip_mcas_impossible_travel_risk", "wip_anomalous_user_activity_risk",
    "wip_aitm_token_theft_risk", "wip_suspicious_inbox_forwarding_risk", "wip_risky_ip_risk",
    "wip_user_reported_suspicious_risk", "wip_suspicious_api_traffic_risk",
    "wip_suspicious_sending_patterns_risk", "wip_inbox_manipulation_rules_risk",
    "wip_generic_risk",
]
_SP_THREATS = [
    "wip_sp_leaked_credentials", "wip_sp_malicious_application", "wip_sp_suspicious_signins",
    "wip_sp_anomalous_activity", "wip_sp_admin_confirmed_compromised", "wip_sp_threat_intel",
]

# event (file name), title, category, the identity column, threats, severity, what, why
RULES = [
    dict(
        event="user_risk_at_risk",
        title="Medium or High User Risk Detection Left At Risk",
        category="CREDENTIAL_ACCESS", tactic="TA0001 - Initial Access",
        techniques=["T1078.004 - Valid Accounts: Cloud Accounts"],
        severity="SEV_030_MEDIUM", sev_word="Medium",
        category_value="UserRiskEvents",
        entity="user_upn", entity_expr="xdm.source.user.upn",
        threats=_USER_THREATS,
        what="Microsoft Entra ID Protection raised a medium or high risk detection for a user, "
             "and it is still at risk: nobody dismissed it and the user did not remediate it "
             "(no MFA-backed password change or reset).",
        why="ID Protection detections cover leaked credentials, sign-ins from anonymizers or "
            "malicious IPs, token theft and inbox manipulation. Low-risk detections in a "
            "healthy tenant are dismissed or remediated within minutes. A medium or high "
            "detection that stays at risk is an account an attacker may control, with no "
            "conditional-access block on it.",
        investigate=[
            "Read risk_types and risk_sources for what Microsoft detected; leakedCredentials, "
            "attackerinTheMiddle, anomalousToken and adminConfirmedUserCompromised need action "
            "at once.",
            "Check risk_ips and risk_countries against the user's usual sign-in locations.",
            "Pivot on user_upn to Entra sign-ins, the directory audit and the mailbox audit in "
            "the same window: new MFA methods, inbox rules, OAuth consents.",
            "Revoke the user's sessions and require a password reset; if the detection is a "
            "known false positive, dismiss it in ID Protection.",
        ],
        tune="exclude a test or break-glass account on user_upn, or a riskEventType "
             "(risk_types) your tenant always triages as benign",
        provenance=dict(
            corroborated="Microsoft's risk-based Conditional Access guidance blocks or forces "
                         "remediation at medium and high user risk; Microsoft Sentinel raises "
                         "incidents from ID Protection alerts.",
            observed="Microsoft's risk-detection reference lists these types (leakedCredentials, "
                     "anonymizedIPAddress, attackerinTheMiddle...) as signs that an account is "
                     "compromised.",
            measured="2026-12-17, 7 days of tenant data: 22,942 benign UserRiskEvents, all low "
                     "and dismissed/remediated, 0 medium/high at risk; all 23 medium/high "
                     "at-risk rows were fired threats. >= 1."),
    ),
    dict(
        event="sp_risk_at_risk",
        title="Medium or High Workload Identity Risk Detection Left At Risk",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1098.001 - Account Manipulation: Additional Cloud Credentials",
                    "T1078.004 - Valid Accounts: Cloud Accounts"],
        severity="SEV_040_HIGH", sev_word="High",
        category_value="ServicePrincipalRiskEvents",
        entity="sp_name", entity_expr="xdm.source.application.name",
        threats=_SP_THREATS,
        what="Microsoft Entra ID Protection raised a medium or high risk detection for a "
             "service principal (workload identity), and it is still at risk.",
        why="A service principal has no MFA and no user to notice; a leaked secret, a "
            "malicious-app verdict or anomalous activity on one means an attacker can act as "
            "the app with every permission it was granted, and nothing remediates it on its "
            "own.",
        investigate=[
            "Read risk_types for what Microsoft detected (leakedCredentials, "
            "maliciousApplication, adminConfirmedServicePrincipalCompromised...).",
            "List the app's credentials and API permissions; remove any secret or certificate "
            "you cannot account for.",
            "Pivot on sp_name to the directory audit (credential added, consent granted, owner "
            "added) and to Graph activity by the app in the same window.",
            "Rotate the app's credentials, or disable the service principal until it is "
            "understood.",
        ],
        tune="exclude a lab or test application on sp_name",
        provenance=dict(
            corroborated="Microsoft documents workload-identity risk detections as needing "
                         "manual remediation (credential rotation or disabling the app).",
            observed="Malicious OAuth apps given new credentials were the persistence in the "
                     "Midnight Blizzard intrusion of Microsoft (2024).",
            measured="2026-12-17, 7 days of tenant data: 4,125 benign ServicePrincipalRiskEvents, "
                     "all low and dismissed, 0 medium/high at risk; all 6 medium/high at-risk "
                     "rows were fired threats. >= 1."),
    ),
]


def _wrap(prefix, text):
    import textwrap
    return "".join(f"//   {ln}\n" for ln in textwrap.wrap(prefix + text, 92, subsequent_indent="  "))


def _query(r):
    p = r["provenance"]
    e = r["entity"]
    return (
        "// Provenance (gocortexio Correlation Rule Author method):\n"
        + _wrap("Corroborated: ", p["corroborated"])
        + _wrap("Observed: ", p["observed"])
        + _wrap("Measured: ", p["measured"])
        + f"// One alert per {e} and risk type; suppressed on {e} + risk_type. "
          f"Exclude on: {e}, risk_type (surfaced).\n"
        "datamodel dataset = msft_azure_raw\n"
        f'| filter xdm.event.original_event_type = "{r["category_value"]}"\n'
        '| filter xdm.alert.description = "atRisk"\n'
        '| filter xdm.alert.severity in ("medium", "high")\n'
        f"| alter {e} = {r['entity_expr']}, risk_type = xdm.alert.subcategory\n"
        f"| filter {e} != null\n"
        "| bin _time span = 1h\n"
        "| comp count() as detections,\n"
        "       values(xdm.alert.severity) as risk_levels,\n"
        "       values(xdm.observer.type) as risk_sources,\n"
        "       values(xdm.source.ipv4) as risk_ips,\n"
        "       values(xdm.source.location.country) as risk_countries\n"
        f"       by _time, {e}, risk_type\n"
        "| filter detections >= 1\n"
        "| alter risk_ip = arrayindex(risk_ips, 0),\n"
        '        risk_level = if(arraystring(risk_levels, ",") contains "high", "high", "medium")\n'
    )


def build(r):
    name = _PREFIX + r["title"]
    e = r["entity"]
    mitre = "; ".join(r["techniques"])
    inv = "".join(f"  - {s}\n" for s in r["investigate"])
    fields = {"action_remote_ip": "risk_ip", "eventaction": "risk_type",
              "actor_effective_username": e}
    return {
        "name": name,
        "severity": r["severity"],
        "xql_query": _query(r),
        "is_enabled": True,
        "description": r["what"],
        "alert_name": f"{_PREFIX}{r['title'].split(' Left')[0]}: $risk_type ($risk_level) for ${e}",
        "alert_category": r["category"],
        "alert_type": None,
        "alert_description": (
            f"What fired: {r['what']}\n\n"
            f"Why it matters: {r['why']} Assessed severity: {r['sev_word']}.\n\n"
            f"MITRE ATT&CK: {mitre} ({r['tactic']}).\n\n"
            f"Investigate:\n{inv}\n"
            f"Tune: {r['tune']}.\n\n"
            f"Provenance: Corroborated: {r['provenance']['corroborated']} "
            f"Observed: {r['provenance']['observed']}"
        ),
        "alert_domain": "DOMAIN_SECURITY",
        "alert_fields": fields,
        "execution_mode": "SCHEDULED",
        "search_window": "1 hours",
        "simple_schedule": "10 minutes",
        "timezone": "America/New_York",
        "crontab": "*/10 * * * *",
        "suppression_enabled": True,
        "suppression_duration": "24 hours",
        "suppression_fields": [e, "risk_type"],
        "dataset": "alerts",
        "user_defined_severity": None,
        "user_defined_category": None,
        "mitre_defs": {r["tactic"]: list(r["techniques"])},
        "investigation_query_link": "",
        "drilldown_query_timeframe": "ALERT",
        "mapping_strategy": "CUSTOM",
        "action": "ALERTS",
        "lookup_mapping": [],
    }


def _file_name(r):
    return f"entra_risk_{r['event']}.json"


def verify_generated():
    """Differences between this generator's output and the committed JSON."""
    return verify([build(r) for r in RULES], _IMPORTS, [_file_name(r) for r in RULES])


def write():
    rules = [build(r) for r in RULES]
    for r, rule in zip(RULES, rules):
        with open(os.path.join(_IMPORTS, _file_name(r)), "w", encoding="utf-8") as f:
            json.dump([rule], f, indent=2)
            f.write("\n")
    total = merge_into_bundle(os.path.join(_IMPORTS, "bundle.json"), rules)
    print(f"wrote {len(rules)} rule files + bundle.json ({total} rules)")


def check(minutes):
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    bad = 0
    for r in RULES:
        try:
            rows = c.xql_query(_query(r), minutes_back=minutes, limit=100)
            print(f"  {len(rows):>3} hit window(s)  {r['event']}")
            for row in rows[:40]:
                print("        ", {k: row.get(k) for k in (r["entity"], "risk_type", "risk_level", "risk_ip")})
        except Exception as e:  # noqa: BLE001 - report every failing query, keep going
            bad += 1
            print(f"  ERROR  {r['event']}: {str(e)[:600]}")
    return 1 if bad else 0


def apply():
    diffs = verify_generated()
    if diffs:   # pushing now would deploy rules the committed JSON does not hold
        report("Entra risk rules", diffs)
        print("Refusing to apply: bring the generator and the JSON back in sync first.")
        return 2
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    live = {r["name"]: r for r in c.get_correlation_rules()}
    keys = ("description", "xql_query", "suppression_fields", "alert_name")
    failed = 0
    for rule in (build(r) for r in RULES):
        cur = live.get(rule["name"])
        if cur is not None and all(cur.get(k) == rule[k] for k in keys):
            print(f"  exists   {rule['name']}")
            continue
        rep = c.insert_correlation_rules([dict(rule, rule_id=cur["rule_id"]) if cur else rule])
        rep = rep.get("reply", rep) or {}
        now = {r["name"]: r for r in c.get_correlation_rules()}.get(rule["name"]) or {}
        ok = all(now.get(k) == rule[k] for k in keys)
        failed += not ok
        print(f"  {'updated' if cur and ok else 'created' if ok else 'FAILED '}  {rule['name']}  "
              f"{'' if ok else rep}")
        if not ok:
            break
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--minutes", type=int, default=7 * 1440, help="--check window (default 7 days)")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--verify", action="store_true",
                    help="exit 1 if the committed JSON differs from this generator's output")
    args = ap.parse_args()
    if args.verify:
        return report("Entra risk rules", verify_generated())
    if args.check:
        return check(args.minutes)
    if args.apply:
        return apply()
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
