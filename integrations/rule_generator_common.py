"""Shared steps for the correlation-rule generators (linux_, msft_dns_dhcp_, esxi_).

The generators own their rules: XSIAM imports/<file>.json and the bundle.json copies are
their output. Edit the generator and run it without flags to rewrite the JSON; never edit
those JSON files by hand, or the next run silently undoes the edit. verify() is the guard.
"""
import json
import os
import re

def mitre_defs_for(r):
    """A rule spec's ATT&CK mapping: its own mitre_defs when it spans several tactics, else
    {tactic: techniques}. IDs and names follow the current ATT&CK (modules/attack_catalog.json;
    `python -m modules.attack_tags --check` fails on a revoked ID)."""
    return r.get("mitre_defs") or {r["tactic"]: list(r["techniques"])}


def mitre_text(mitre_defs):
    """The alert description's ATT&CK line: "T1 - a; T2 - b (TA1 - x); T3 - c (TA2 - y)"."""
    return "; ".join(f"{'; '.join(techs)} ({tactic})" for tactic, techs in mitre_defs.items())


HOST_LIST_NOTE = (
    "// host_list is the hosts as one comma-separated string: the alert's host name field is a "
    "single string, and a\n"
    "// values() array mapped to it showed as [\"HOST\"].\n")


def flatten_alert_host(rule):
    """The alert's host name is one string: a values() array mapped to agent_hostname shows
    as ["HOST"] (alert 1003473). When agent_hostname names a values() column the query has
    not already flattened, append host_list = arraystring(col, ", ") and map that instead."""
    col = (rule.get("alert_fields") or {}).get("agent_hostname")
    q = rule["xql_query"]
    if (not col or col == "host_list"
            or not re.search(rf"\bvalues\([^)]*\)\s+as\s+{re.escape(col)}\b", q)
            or re.search(rf"\barraystring\(\s*{re.escape(col)}\b", q)):
        return rule
    lines = q.split("\n")
    i = 0
    while i < len(lines) and lines[i].startswith("//"):   # the provenance header
        i += 1
    head = "".join(ln + "\n" for ln in lines[:i])
    body = "\n".join(lines[i:])
    if not body.endswith("\n"):
        body += "\n"
    rule["xql_query"] = head + HOST_LIST_NOTE + body + f'| alter host_list = arraystring({col}, ", ")'
    rule["alert_fields"] = dict(rule["alert_fields"], agent_hostname="host_list")
    return rule


def verify(rules, imports_dir, file_names):
    """Compare built rules with the committed JSON: each rule's own file and its bundle.json
    copy. Returns a list of human-readable differences (empty when in sync)."""
    with open(os.path.join(imports_dir, "bundle.json"), encoding="utf-8") as f:
        bundle = {r.get("name"): r for r in json.load(f)}
    out = []
    for rule, fn in zip(rules, file_names):
        b = bundle.get(rule["name"])
        if b is None:
            out.append(f"not in bundle.json: {rule['name']}")
        elif b != rule:
            keys = sorted(k for k in set(b) | set(rule) if b.get(k) != rule.get(k))
            out.append(f"bundle.json differs ({', '.join(keys)}): {rule['name']}")
        path = os.path.join(imports_dir, fn)
        if not os.path.exists(path):
            out.append(f"missing file {fn}")
            continue
        with open(path, encoding="utf-8") as f:
            single = json.load(f)
        if single != [rule]:
            out.append(f"{fn} differs from the generator")
    return out


def report(name, diffs):
    """Print verify() results; return a process exit code."""
    if not diffs:
        print(f"{name}: generator and committed JSON are in sync")
        return 0
    print(f"{name}: {len(diffs)} difference(s) between the generator and the committed JSON")
    for d in diffs:
        print("  " + d)
    print("  Fix the generator (not the JSON), then run it with no flags to rewrite the files.")
    return 1


def merge_into_bundle(bundle_path, rules):
    """Write rules into bundle.json: a rule already there is replaced where it stands, a new
    one is appended, and the file keeps its line endings, so a rerun leaves git clean."""
    with open(bundle_path, encoding="utf-8", newline="") as f:
        raw = f.read()
    nl = "\r\n" if "\r\n" in raw else "\n"
    bundle = json.loads(raw)
    at = {r.get("name"): i for i, r in enumerate(bundle)}
    for rule in rules:
        if rule["name"] in at:
            bundle[at[rule["name"]]] = rule
        else:
            at[rule["name"]] = len(bundle)
            bundle.append(rule)
    with open(bundle_path, "w", encoding="utf-8", newline="") as f:
        f.write(json.dumps(bundle, indent=2).replace("\n", nl) + nl)
    return len(bundle)
