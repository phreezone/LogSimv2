"""Build the Microsoft DHCP + Microsoft DNS correlation rules (one per threat).

    python integrations/msft_dns_dhcp_correlation_rules.py           # write XSIAM imports/msdhcp_*.json + msdns_*.json + bundle
    python integrations/msft_dns_dhcp_correlation_rules.py --check [--minutes N]   # run each rule's query on tenant data
    python integrations/msft_dns_dhcp_correlation_rules.py --apply   # create missing rules, update ones whose description changed

XSIAM ships no OOTB analytics for the Microsoft DHCP audit log (microsoft_dhcp_raw) or the
Microsoft DNS debug log (microsoft_dns_raw), so each wip_ threat in modules/ms_dhcp.py and
modules/ms_dns.py needs a custom correlation rule. Both feeds arrive as a bare raw body
through Cribl (no parsing rule), so every rule extracts its own fields from _raw_log:

  DHCP rows are the WS2012+ 19-column audit CSV
      ID,Date,Time,Description,IP,Host,MAC,User,TransactionID,QResult,...  (positional)
  DNS lines are the native single-line debug "PACKET" record
      M/D/YYYY H:MM:SS AM|PM <thread> PACKET  <ctx> <UDP|TCP> <Snd|Rcv> <ip> <xid> <qr>
        [<flags>   <chars> <RCODE>] <qtype> <length-prefixed labels>
  where flags 0001 = client query, 8081 = recursive (non-authoritative) answer,
  8481 = authoritative answer. Rules read only the server's Snd response legs so each
  query is counted once and the rcode/flags are present.

Modelled on integrations/esxi_correlation_rules.py: same build()/write()/check()/apply()
scaffolding, same SEV_020_LOW + scheduled-every-10-minutes + 1h-suppression shape.
"""

import argparse
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
from integrations.rule_generator_common import flatten_alert_host, merge_into_bundle, mitre_defs_for, mitre_text, report, verify  # noqa: E402
if hasattr(sys.stdout, "reconfigure"):   # None under pythonw (the dashboard imports these)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_IMPORTS = os.path.join(_ROOT, "XSIAM imports")


# ── Microsoft DHCP ────────────────────────────────────────────────────────────────
# Positional CSV extraction: field 1 ID, 4 Description, 5 IP, 6 Host, 7 MAC, 8 User, 9 xid.
# scope is the /24 of the lease (from the IP, or from the Host of a server-level event such
# as Pool exhausted, whose Host column carries the scope's network address).
_DHCP_COMMON = r'''| alter dhcp_event = arrayindex(regextract(_raw_log, "^(\d+),"), 0),
        dhcp_desc = arrayindex(regextract(_raw_log, "^\d+,[^,]*,[^,]*,([^,]*),"), 0),
        client_ip = arrayindex(regextract(_raw_log, "^(?:[^,]*,){4}([^,]*),"), 0),
        client_host = arrayindex(regextract(_raw_log, "^(?:[^,]*,){5}([^,]*),"), 0),
        client_mac = arrayindex(regextract(_raw_log, "^(?:[^,]*,){6}([^,]*),"), 0),
        client_user = arrayindex(regextract(_raw_log, "^(?:[^,]*,){7}([^,]*),"), 0),
        txid = arrayindex(regextract(_raw_log, "^(?:[^,]*,){8}([^,]*),"), 0)
| alter scope = coalesce(arrayindex(regextract(client_ip, "^(\d+\.\d+\.\d+)\."), 0),
                         arrayindex(regextract(client_host, "^(\d+\.\d+\.\d+)\."), 0))
'''

_DHCP_COMP = '''count() as event_count,
       values(client_host) as client_hosts,
       values(client_ip) as client_ips,
       values(client_mac) as client_macs,
       values(client_user) as client_users,
       values(dhcp_desc) as descriptions,
       values(dhcp_event) as event_ids,
       values(_raw_log) as events_seen'''

_DHCP_ALERT_FIELDS = {
    "agent_hostname": "client_hosts",
    "action_remote_ip": "client_ips",
    "actor_effective_username": "client_users",
    "eventid": "event_ids",
    "eventaction": "descriptions",
    "action_evtlog_message": "events_seen",
}


# ── Microsoft DNS ─────────────────────────────────────────────────────────────────
# Operate on the server's Snd response legs only (base filter), so each client query is
# counted once and the bracketed flags/rcode are present. flags 8081 = recursive answer
# (non-authoritative), 8481 = authoritative answer; the client query leg is 0001 (excluded).
# qname is rebuilt from the length-prefixed labels; long_label flags a single label >= 25
# chars (the encoded blob of a DNS-tunnelling query).
_DNS_RESPONSE = r'_raw_log ~= " Snd .* \[8[0-9]{3} "'

_DNS_COMMON = r'''| alter dns_proto = arrayindex(regextract(_raw_log, "PACKET\s+[0-9A-Fa-f]+ (UDP|TCP) "), 0),
        client_ip = arrayindex(regextract(_raw_log, " Snd (\S+)"), 0),
        dns_flags = arrayindex(regextract(_raw_log, "\[([0-9]{4})\s"), 0),
        dns_rcode = arrayindex(regextract(_raw_log, "\[[0-9]{4}\s+\S+\s+(\S+)\]"), 0),
        dns_qtype = arrayindex(regextract(_raw_log, "\]\s+(\S+)\s+\("), 0),
        dns_labels = arrayindex(regextract(_raw_log, "\]\s+\S+\s+(\(.*)$"), 0)
| alter dns_qname = arraystring(regextract(dns_labels, "\(\d+\)([^()]+)"), "."),
        long_label = if(dns_labels ~= "\((?:2[5-9]|[3-9][0-9]|[1-9][0-9][0-9])\)", 1, 0)
'''

_DNS_COMP = '''count() as event_count,
       values(dns_qname) as query_names,
       values(dns_qtype) as query_types,
       values(dns_rcode) as rcodes,
       values(dns_proto) as protocols,
       values(_raw_log) as events_seen'''

_DNS_ALERT_FIELDS = {
    "action_remote_ip": "client_ip",
    "action_external_hostname": "query_names",
    "eventaction": "query_types",
    "action_evtlog_message": "events_seen",
}


MODULES = {
    # Not msft_dhcp_raw: the Cortex UUIDs page names that dataset for the DHCP Cribl UUID,
    # but the tenant files those rows in microsoft_dhcp_raw and never creates msft_dhcp_raw
    # (XQL 403 "Datasets not found"; measured 2026-12-14).
    "dhcp": dict(dataset="microsoft_dhcp_raw", prefix="Microsoft DHCP — ", file="msdhcp",
                 common=_DHCP_COMMON, comp=_DHCP_COMP, base_filter=None,
                 alert_fields=_DHCP_ALERT_FIELDS),
    "dns": dict(dataset="microsoft_dns_raw", prefix="Microsoft DNS — ", file="msdns",
                common=_DNS_COMMON, comp=_DNS_COMP, base_filter=_DNS_RESPONSE,
                alert_fields=_DNS_ALERT_FIELDS),
}


# module, event, title, category, tactic, techniques, filter, alter, post_filter, extra,
# keys (group + suppression), threshold, span, what, why
RULES = [
    dict(
        module="dhcp", event="dhcp_starvation",
        title="DHCP Scope Starvation",
        category="TAMPERING", tactic="TA0040 - Impact",
        techniques=["T1498 - Network Denial of Service",
                    "T1499.002 - Endpoint Denial of Service: Service Exhaustion Flood"],
        filter=r'_raw_log ~= "^(10|14),"',
        alter='''| alter assign_mac = if(dhcp_event = "10", client_mac, null),
        exhausted = if(dhcp_event = "14", 1, 0)''',
        extra=",\n       count_distinct(assign_mac) as distinct_macs,\n       sum(exhausted) as pool_exhausted",
        keys=["scope"], threshold="distinct_macs >= 15 or pool_exhausted >= 1", span="10m",
        what="One DHCP scope handed out leases (event 10) to 15 or more distinct MAC "
             "addresses within 10 minutes, or logged a pool-exhausted event (14).",
        why="A flood of leases to many spoofed MACs on one scope is DHCP starvation: the "
            "pool is drained so legitimate clients cannot get an address, often paired with "
            "a rogue DHCP server for a man-in-the-middle.",
        provenance=dict(
            corroborated="Infoblox ships a 'DHCP Starvation' correlation rule (present in this "
                         "bundle); distinct-MAC-per-scope is a recognised detection shape.",
            observed="Documented technique with public tooling (dhcpstarv, Yersinia); pool "
                     "exhaustion precedes rogue-DHCP adversary-in-the-middle.",
            measured="2026-12-16, 7 days of tenant data: benign scopes reached at most 9 distinct MACs in 10 minutes (4,080 scope-windows); the fired threat reached 21-39. Pool exhausted (14) appeared in 11 windows, all with the threat. >= 15 sits in the gap."),
    ),
    dict(
        module="dhcp", event="dhcp_mac_spoof",
        title="DHCP Lease to Spoofed MAC with Address Conflict",
        category="TAMPERING", tactic="TA0008 - Lateral Movement",
        techniques=["T1021 - Remote Services",
                   "T1557 - Adversary-in-the-Middle"],
        mitre_defs={"TA0008 - Lateral Movement": ["T1021 - Remote Services"],
                    "TA0006 - Credential Access": ["T1557 - Adversary-in-the-Middle"]},
        # Renewals (11) are read too: they are where the host's real NIC shows up.
        filter=r'_raw_log ~= "^(10|11|13),"',
        alter='''| filter client_host != null and client_host != "" and client_mac != null and client_mac != ""
| alter is_assign = if(dhcp_event = "10", 1, 0),
        is_conflict = if(dhcp_event = "13", 1, 0)''',
        extra=",\n       count_distinct(client_mac) as distinct_macs,"
              "\n       sum(is_assign) as assigns,\n       sum(is_conflict) as conflicts",
        keys=["client_host"],
        # client_host is the key, so one scalar per alert: map it rather than the array.
        alert_fields={"agent_hostname": "client_host"},
        threshold="distinct_macs >= 2 and assigns >= 1 and conflicts >= 1", span="1d",
        window="24 hours", suppress_for="24 hours",
        what="One host name leased from two or more MAC addresses in a day, with a new lease "
             "(event 10) and an address conflict (event 13).",
        why="A host's NIC keeps one MAC. A lease for that name from a second MAC, followed by "
            "an address conflict while the genuine host is still online, is MAC/NIC spoofing "
            "— identity impersonation or an adversary-in-the-middle setup.",
        provenance=dict(
            corroborated="No vendor rule known for this exact pairing on the MS-DHCP audit "
                         "log; the DHCP/ARP-spoof family is widely recognised.",
            observed="MAC/NIC spoofing and DHCP-based AiTM are documented; the address "
                     "conflict is the host's real NIC contending for the stolen lease.",
            measured="2026-12-16, 7 days of tenant data, 14,903 host-days: a lease plus a "
                     "conflict in the same hour (the first shape) matched 629 host-days and "
                     "raised 141 alerts on 133 hosts, because ~1% of benign DHCP rows are "
                     "conflicts on the host's own MAC. Only 7 host-days showed a second MAC, "
                     "every one with a lease and a conflict (the fired threat); no benign "
                     "host used two. Exclude on: client_host (surfaced) for a laptop that "
                     "leases from both a dock and Wi-Fi NIC."),
    ),
    dict(
        module="dns", event="dns_tunneling",
        title="DNS Tunneling (Long-Label Query Burst)",
        category="EXFILTRATION", tactic="TA0010 - Exfiltration",
        techniques=["T1048.003 - Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol",
                   "T1071.004 - Application Layer Protocol: DNS"],
        mitre_defs={"TA0010 - Exfiltration": ["T1048.003 - Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol"],
                    "TA0011 - Command and Control": ["T1071.004 - Application Layer Protocol: DNS"]},
        filter=_DNS_RESPONSE,
        post_filter='dns_flags = "8081" and long_label = 1',
        keys=["client_ip"], threshold="event_count >= 15", span="10m",
        what="One client made 15 or more recursive (non-authoritative) DNS queries carrying a "
             "label of 25 or more characters within 10 minutes.",
        why="Long encoded subdomains repeated to one domain are the signature of DNS "
            "tunnelling — data or C2 smuggled in the query name past egress controls.",
        provenance=dict(
            corroborated="DNS-tunnelling detection is widely shipped (Infoblox, Cortex and "
                         "others); the long-label/high-volume shape is standard.",
            observed="Real tooling and campaigns: iodine, dnscat2, DNSMessenger, OilRig "
                     "DNS C2.",
            measured="2026-12-16, 7 days of tenant data: benign clients sent at most 1 recursive long-label query in 10 minutes; the fired threat sent 26-37. >= 15 sits in the gap."),
    ),
    dict(
        module="dns", event="dns_dga",
        title="DGA Domain Beaconing (NXDOMAIN Burst)",
        category="INFILTRATION", tactic="TA0011 - Command and Control",
        techniques=["T1568.002 - Dynamic Resolution: Domain Generation Algorithms"],
        filter=_DNS_RESPONSE,
        post_filter='dns_flags = "8081" and dns_rcode = "NXDOMAIN"',
        keys=["client_ip"], threshold="event_count >= 12", span="10m",
        what="One client received 12 or more recursive NXDOMAIN answers within 10 minutes.",
        why="Malware using a domain generation algorithm queries many algorithmic names to "
            "find its live C2 rendezvous; nearly all miss, producing an NXDOMAIN burst from "
            "a single host that no normal browsing creates.",
        provenance=dict(
            corroborated="DGA/NXDOMAIN-burst detection is widely shipped (Cortex Analytics, "
                         "Infoblox); a recognised, mature detection shape.",
            observed="Conficker, Necurs, Qakbot and many families cycle DGA domains; the "
                     "NXDOMAIN burst is the canonical artefact.",
            measured="2026-12-16, 7 days of tenant data: benign clients got at most 6 recursive NXDOMAINs in 10 minutes (3,650 client-windows); the fired threat got 14-31. >= 12 sits in the gap."),
    ),
    dict(
        module="dns", event="dns_nxdomain_recon",
        title="Internal Name Enumeration (Authoritative NXDOMAIN Burst)",
        category="DISCOVERY", tactic="TA0043 - Reconnaissance",
        techniques=["T1590.002 - Gather Victim Network Information: DNS",
                   "T1087 - Account Discovery"],
        mitre_defs={"TA0043 - Reconnaissance": ["T1590.002 - Gather Victim Network Information: DNS"],
                    "TA0007 - Discovery": ["T1087 - Account Discovery"]},
        filter=_DNS_RESPONSE,
        post_filter='dns_flags = "8481" and dns_rcode = "NXDOMAIN"',
        extra=",\n       count_distinct(dns_qname) as distinct_names",
        keys=["client_ip"], threshold="distinct_names >= 10", span="10m",
        what="One client got authoritative NXDOMAIN answers for 10 or more distinct names in "
             "the AD-integrated zone within 10 minutes.",
        why="Authoritative NXDOMAIN (not public recursion) means the client is guessing server "
            "names directly against the internal zone — brute-force enumeration of the AD "
            "namespace to map targets.",
        provenance=dict(
            corroborated="Less commonly shipped as a discrete rule; authoritative-NXDOMAIN "
                         "enumeration is a recognised discovery pattern.",
            observed="Internal DNS brute-forcing (e.g. via dnscan/gobuster-style wordlists) "
                     "is documented AD reconnaissance.",
            measured="2026-12-16, 7 days of tenant data: no benign client got an authoritative NXDOMAIN burst; the 3 fired enumerations reached 12-18 distinct names in 10 minutes. >= 10."),
    ),
    dict(
        module="dns", event="dns_zone_transfer",
        title="DNS Zone Transfer Attempt (AXFR)",
        category="DISCOVERY", tactic="TA0043 - Reconnaissance",
        techniques=["T1590.002 - Gather Victim Network Information: DNS"],
        filter=_DNS_RESPONSE + r' and _raw_log ~= "\]\s+AXFR"',
        post_filter='dns_qtype = "AXFR"',
        keys=["client_ip"], threshold="event_count >= 1", span="1h",
        what="A client requested a full zone transfer (AXFR, over TCP) of the AD zone.",
        why="AXFR dumps every record in a zone at once; the server should allow it only to "
            "its secondaries, so a request from a workstation is reconnaissance or an attempt "
            "to exfiltrate the whole internal namespace.",
        provenance=dict(
            corroborated="AXFR-from-non-secondary is a classic IDS signature (Snort/Suricata) "
                         "and a long-standing recognised detection.",
            observed="Zone-transfer recon is a textbook technique (dig axfr, dnsrecon -a).",
            measured="2026-12-16, 7 days of tenant data: AXFR requests appeared only in the 2 fired threats; nothing benign requests a zone transfer. >= 1."),
    ),
]


def _measured(p):
    """The threshold's measured basis (benign tenant data vs the fired threat), wrapped."""
    import textwrap
    if not p.get("measured"):
        return ""
    return "".join(f"//   {ln}\n" for ln in textwrap.wrap("Measured: " + p["measured"], 92,
                                                          subsequent_indent="  "))


def _provenance(r):
    """Provenance recorded inside the rule (Correlation Rule Author method): what the shape is
    CORROBORATED by (someone ships this detection) vs OBSERVED (a real incident / tooling),
    kept as distinct claims, plus the honest note that these feeds are raw-body and unmodelled."""
    mod = MODULES[r["module"]]
    p = r["provenance"]
    return (f"// Provenance (gocortexio Correlation Rule Author method):\n"
            f"//   Corroborated: {p['corroborated']}\n"
            f"//   Observed: {p['observed']}\n"
            f"{_measured(p)}"
            f"//   Source {mod['dataset']} is raw-body (unmodelled): fields are regex-extracted\n"
            f"//   from _raw_log. Retrofit to datamodel/xdm.* pending an XDM-modelling pass.\n")


def _query(r):
    mod = MODULES[r["module"]]
    q = _provenance(r)
    q += f"dataset = {mod['dataset']}\n| filter {r['filter']}\n" + mod["common"]
    q += r.get("alter", "")
    if not q.endswith("\n"):
        q += "\n"
    if r.get("post_filter"):
        q += f"| filter {r['post_filter']}\n"
    keys = r["keys"]
    by = "".join(f", {k}" for k in keys)
    q += f"| bin _time span = {r['span']}\n"
    q += "| comp " + mod["comp"] + r.get("extra", "") + f"\n       by _time{by}\n"
    q += f"| filter {r['threshold']}\n"
    return q


def _build_rule(r):
    mod = MODULES[r["module"]]
    name = mod["prefix"] + r["title"]
    keys = r["keys"]
    mitre = mitre_text(mitre_defs_for(r))
    return {
        "name": name,
        "severity": "SEV_020_LOW",
        "xql_query": _query(r),
        "is_enabled": True,
        "description": r["what"],
        "alert_name": f"{name} on ${keys[0]}",
        "alert_category": r["category"],
        "alert_type": None,
        "alert_description": (
            f"What fired: {r['what']}\n\n"
            f"Why it matters: {r['why']} Assessed severity: Low.\n\n"
            f"MITRE ATT&CK: {mitre}.\n\n"
            "Investigate:\n"
            "  - Read events_seen for the exact raw log lines (client, MAC/query name, rcode).\n"
            "  - Confirm with the network/AD owner whether the client and activity were "
            "expected (new device onboarding, a monitoring tool, an authorized scan).\n"
            f"  - Pivot on the alert's key ({', '.join(keys)}) to the firewall, proxy, Windows "
            "and identity activity from the same host in the same window.\n"
            "  - Check the host for other alerts (lateral movement, credential access) that "
            "would make this part of a chain rather than noise."
        ),
        "alert_domain": "DOMAIN_SECURITY",
        "alert_fields": dict(mod["alert_fields"], **r.get("alert_fields", {})),
        "execution_mode": "SCHEDULED",
        "search_window": r.get("window", "1 hours"),
        "simple_schedule": "10 minutes",
        "timezone": "America/New_York",
        "crontab": "*/10 * * * *",
        "suppression_enabled": True,
        "suppression_duration": r.get("suppress_for", "1 hours"),
        "suppression_fields": list(keys),
        "dataset": "alerts",
        "user_defined_severity": None,
        "user_defined_category": None,
        "mitre_defs": mitre_defs_for(r),
        "investigation_query_link": "",
        "drilldown_query_timeframe": "ALERT",
        "mapping_strategy": "CUSTOM",   # raw-dataset query + explicit alert_fields
        "action": "ALERTS",
        "lookup_mapping": [],
    }


def build(r):
    return flatten_alert_host(_build_rule(r))


def _file_name(r):
    return f"{MODULES[r['module']]['file']}_{r['event']}.json"


def verify_generated():
    """Differences between this generator's output and the committed JSON."""
    return verify([build(r) for r in RULES], _IMPORTS, [_file_name(r) for r in RULES])


def _bundle_path():
    return os.path.join(_IMPORTS, "bundle.json")


def write():
    rules = [build(r) for r in RULES]
    for r, rule in zip(RULES, rules):
        with open(os.path.join(_IMPORTS, _file_name(r)), "w", encoding="utf-8") as f:
            json.dump([rule], f, indent=2)
            f.write("\n")
    total = merge_into_bundle(_bundle_path(), rules)
    print(f"wrote {len(rules)} rule files + bundle.json ({total} rules)")


def check(minutes):
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    bad = 0
    for r in RULES:
        try:
            rows = c.xql_query(_query(r), minutes_back=minutes, limit=50)
            print(f"  {len(rows):>3} hit window(s)  {r['event']}")
            for row in rows[:2]:
                print("        ", {k: row.get(k) for k in (r["keys"][0], "event_count")})
        except Exception as e:  # noqa: BLE001 - report every failing query, keep going
            bad += 1
            print(f"  ERROR  {r['event']}: {str(e)[:600]}")
    return 1 if bad else 0


def apply():
    diffs = verify_generated()
    if diffs:   # pushing now would deploy rules the committed JSON does not hold
        report("Microsoft DNS/DHCP rules", diffs)
        print("Refusing to apply: bring the generator and the JSON back in sync first.")
        return 2
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    live = {r["name"]: r for r in c.get_correlation_rules()}
    failed = 0
    for rule in (build(r) for r in RULES):
        cur = live.get(rule["name"])
        if cur is not None:
            if all(cur.get(k) == rule[k] for k in ("description", "xql_query", "suppression_fields")):
                print(f"  exists   {rule['name']}")
                continue
            rep = c.insert_correlation_rules([dict(rule, rule_id=cur["rule_id"])])
            rep = rep.get("reply", rep) or {}
            now = {r["name"]: r for r in c.get_correlation_rules()}.get(rule["name"]) or {}
            ok = all(now.get(k) == rule[k] for k in ("description", "xql_query", "suppression_fields"))
            failed += not ok
            print(f"  {'updated' if ok else 'FAILED '}  {rule['name']}  {'' if ok else rep}")
            if not ok:
                break
            continue
        rep = c.insert_correlation_rules([rule])
        rep = rep.get("reply", rep) or {}
        ok = rule["name"] in {r["name"] for r in c.get_correlation_rules()}
        failed += not ok
        print(f"  {'created' if ok else 'FAILED '}  {rule['name']}  {'' if ok else rep}")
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
        return report("Microsoft DNS/DHCP rules", verify_generated())
    if args.check:
        return check(args.minutes)
    if args.apply:
        return apply()
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
