"""Build the two data files behind the dashboard's ATT&CK storyboard.

  modules/attack_catalog.json    every current Enterprise ATT&CK technique (name, tactics),
                                 the tactic columns in matrix order, and old -> current IDs
                                 for revoked techniques. Built from MITRE's STIX bundle.
  modules/detection_mitre.json   the techniques each detection reports: every Cortex analytic
                                 (and variation) as Palo Alto's analytics docs publish it, and
                                 every LogSim correlation rule's mitre_defs from XSIAM imports.

A threat's storyboard techniques are its own tags plus the techniques of the detection that
catches it (modules/attack_tags.py), so a fired event lights the tile its alert will carry.

    python integrations/attack_mitre_sync.py --stix enterprise-attack-20.1.json
        Rebuild the ATT&CK catalog. The bundle is published at
        https://github.com/mitre-attack/attack-stix-data (enterprise-attack/), ~55 MB.
    python integrations/attack_mitre_sync.py --analytics [--refresh]
        Re-read the Cortex analytics docs (pages cached under state/cortex_analytics_pages).
    python integrations/attack_mitre_sync.py
        Refresh only the rules section from XSIAM imports. Run after editing a rule.
    python integrations/attack_mitre_sync.py --check
        Exit 1 when the rules section no longer matches XSIAM imports.
"""
import argparse
import concurrent.futures as cf
import glob
import json
import os
import re
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = os.path.join(_ROOT, "modules", "attack_catalog.json")
DETECTIONS = os.path.join(_ROOT, "modules", "detection_mitre.json")
RULES_DIR = os.path.join(_ROOT, "XSIAM imports")
CACHE = os.path.join(_ROOT, "state", "cortex_analytics_pages")
DOCS = "https://cortex-docs.paloaltonetworks.com"

# Analytics data sources LogSim's modules feed (Cortex docs "Alerts by data source").
DATA_SOURCES = [
    "aws-audit-log", "azure-audit-log", "azure-signin-log", "azuread", "azuread-audit-log",
    "duo", "gcp-audit-log", "kubernetes-audit-logs", "microsoft-365-emails",
    "microsoft-graph-logs", "office-365-audit", "okta", "okta-audit-log",
    "palo-alto-networks-firewall-eal-logs", "palo-alto-networks-firewall-threat-logs",
    "palo-alto-networks-firewall-traffic-logs", "palo-alto-networks-global-protect",
    "palo-alto-networks-url-logs", "third-party-firewalls", "third-party-vpns",
    "vmware-virtualization-servers-syslogs", "windows-event-collector",
]
# Rule files that are not detection rules (bundles, ledgers, tenant exports).
_SKIP = ("bundle", "tenant_export", "reload_ledger", "rule_ids")
_TID = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")


# ── ATT&CK catalog from STIX ──────────────────────────────────────────────────────────
def _ext_id(obj):
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"]
    return None


def build_catalog(stix_path):
    with open(stix_path, encoding="utf-8") as f:
        objs = json.load(f)["objects"]
    by_ref = {o["id"]: o for o in objs}
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix" and not o.get("revoked"))
    tactics = [[_ext_id(by_ref[r]), by_ref[r]["name"]] for r in matrix["tactic_refs"]]
    short = {by_ref[r]["x_mitre_shortname"]: _ext_id(by_ref[r]) for r in matrix["tactic_refs"]}
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"),
                   None)
    techniques, revoked, deprecated = {}, {}, []
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        tid = _ext_id(o)
        if not tid or not tid.startswith("T"):
            continue
        if o.get("revoked"):
            continue
        if o.get("x_mitre_deprecated"):
            deprecated.append(tid)
            continue
        tac = [short[p["phase_name"]] for p in o.get("kill_chain_phases") or []
               if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in short]
        if tac:
            order = [t for t, _ in tactics]
            techniques[tid] = [o["name"], sorted(set(tac), key=order.index)]
    # Sub-technique names read "Parent: Child", as ATT&CK shows them.
    for tid, entry in techniques.items():
        if "." in tid and tid.split(".")[0] in techniques:
            entry[0] = f"{techniques[tid.split('.')[0]][0]}: {entry[0]}"
    for o in objs:
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
            old, new = by_ref.get(o["source_ref"]), by_ref.get(o["target_ref"])
            if old and new and _ext_id(old) and _ext_id(new):
                revoked[_ext_id(old)] = _ext_id(new)
    return {"version": version, "source": "MITRE ATT&CK Enterprise STIX (attack-stix-data)",
            "tactics": tactics,
            "techniques": dict(sorted(techniques.items())),
            "revoked": dict(sorted(revoked.items())),
            "deprecated": sorted(deprecated)}


# ── Cortex analytics docs ─────────────────────────────────────────────────────────────
def _fetch(path, refresh):
    import requests
    os.makedirs(CACHE, exist_ok=True)
    fn = os.path.join(CACHE, re.sub(r"[^a-z0-9-]+", "_", path.lower()) + ".md")
    if not refresh and os.path.exists(fn):
        with open(fn, encoding="utf-8") as f:
            return f.read()
    for attempt in range(6):
        try:
            r = requests.get(DOCS + path + ".md", timeout=30,
                             headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            # Under load the site answers 200 with a "Page Not Found" body; retry those.
            if r.status_code == 200 and "# Page Not Found" not in r.text[:400]:
                with open(fn, "w", encoding="utf-8") as f:
                    f.write(r.text)
                return r.text
        except requests.RequestException:
            pass
        time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"fetch failed: {path}")


def _techniques(block):
    m = re.search(r"^\|\s*ATT\\?&CK Technique\s*\|\s*(.*?)\s*\|\s*$", block, re.M)
    return list(dict.fromkeys(_TID.findall(m.group(1)))) if m else []


def parse_alert(md):
    """{name: [technique ids]} for an alert page: the base alert and each variation."""
    title = re.search(r"^#\s+(.+?)\s*$", md, re.M)
    head = md.split("### Variations")[0]
    out = {}
    if title:
        out[title.group(1).strip()] = _techniques(head)
    for m in re.finditer(r"<summary>(.*?)</summary>(.*?)</details>", md, re.S):
        out[m.group(1).strip()] = _techniques(m.group(2)) or out.get(title.group(1).strip(), [])
    return out


def build_analytics(refresh=False):
    slugs = set()
    for ds in DATA_SOURCES:
        page = _fetch(f"/analytics-alerts/alerts-by-data-source/{ds}", refresh)
        slugs |= set(re.findall(r"/analytics-alerts/alerts-by-name/([a-z0-9-]+)", page))
    out = {}
    with cf.ThreadPoolExecutor(max_workers=3) as ex:
        pages = ex.map(lambda s: _fetch(f"/analytics-alerts/alerts-by-name/{s}", refresh),
                       sorted(slugs))
        for md in pages:
            for name, tids in parse_alert(md).items():
                if tids:
                    out.setdefault(name, tids)
    print(f"analytics: {len(slugs)} alert pages, {len(out)} names with techniques")
    return dict(sorted(out.items(), key=lambda kv: kv[0].lower()))


# ── Correlation rules ─────────────────────────────────────────────────────────────────
def rule_techniques(mitre_defs):
    out = []
    for techs in (mitre_defs or {}).values():
        for t in techs or []:
            m = _TID.match(t.strip())
            if m and m.group(1) not in out:
                out.append(m.group(1))
    return out


def load_rules():
    """{rule name: rule dict} for every rule file in XSIAM imports."""
    rules = {}
    for f in sorted(glob.glob(os.path.join(RULES_DIR, "*.json"))):
        if os.path.basename(f).startswith(_SKIP):
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        for r in d if isinstance(d, list) else [d]:
            if isinstance(r, dict) and r.get("name") and "xql_query" in r:
                rules[r["name"]] = r
    return rules


def build_rules():
    return {n: rule_techniques(r.get("mitre_defs")) for n, r in sorted(load_rules().items())}


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write(path, data):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
        f.write("\n")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stix", help="MITRE Enterprise ATT&CK STIX bundle to rebuild the catalog from")
    ap.add_argument("--analytics", action="store_true", help="re-read the Cortex analytics docs")
    ap.add_argument("--refresh", action="store_true", help="with --analytics: ignore the page cache")
    ap.add_argument("--check", action="store_true", help="exit 1 if the rules section is stale")
    a = ap.parse_args()
    det = _read(DETECTIONS)
    if a.check:
        stale = det.get("rules") != build_rules()
        print("detection_mitre.json rules:", "STALE (run integrations/attack_mitre_sync.py)"
              if stale else "OK")
        return 1 if stale else 0
    if a.stix:
        cat = build_catalog(a.stix)
        _write(CATALOG, cat)
        print(f"wrote {CATALOG}: ATT&CK {cat['version']}, {len(cat['techniques'])} techniques, "
              f"{len(cat['revoked'])} revoked IDs")
    if a.analytics:
        det["analytics"] = build_analytics(a.refresh)
        det["analytics_source"] = DOCS + "/analytics-alerts/alerts-by-data-source"
    det["rules"] = build_rules()
    det["rules_source"] = "XSIAM imports/*.json mitre_defs"
    _write(DETECTIONS, {k: det[k] for k in ("analytics_source", "analytics", "rules_source", "rules")
                        if k in det})
    print(f"wrote {DETECTIONS}: {len(det.get('analytics', {}))} analytics, "
          f"{len(det['rules'])} rules")
    return 0


if __name__ == "__main__":
    sys.exit(main())
