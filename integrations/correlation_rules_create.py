"""Create the repo's correlation rules that the tenant does not have yet.

    python integrations/correlation_rules_create.py                     # dry run: changes nothing
    python integrations/correlation_rules_create.py --apply [NAME]      # create the missing ones
    python integrations/correlation_rules_create.py --apply --disabled  # create them switched off

This script only adds. It never deletes, and rules already in the tenant (same name) are
never touched; correlation_rules_deploy.py updates those. A rule's rule_id is dropped before
it is sent, so the tenant gives it a new one: the id in the file belongs to the tenant the
rule was exported from, and here it could overwrite an unrelated rule. --apply stops if the
tenant reports an update, and checks at the end that every rule it found is still there.

Where a rule appears in several files, its own file or bundle.json wins over a
tenant_export_*.json snapshot.
"""
import argparse
import glob
import io
import json
import os
import re
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from integrations.xsiam_client import XsiamClient  # noqa: E402

RULES_DIR = os.path.join(_ROOT, "XSIAM imports")
LOOKUP = "logsim_ip_identity"                   # made by integrations/ip_identity_lookup.py
_DATASET = re.compile(r"\bdataset\s*=\s*([A-Za-z0-9_]+)")


def repo_rules() -> dict:
    """{name: (rule without rule_id, True when only a snapshot has it)}."""
    paths = sorted(glob.glob(os.path.join(RULES_DIR, "*.json")))
    snapshot = [p for p in paths if os.path.basename(p).startswith("tenant_export_")]
    out: dict = {}
    for path in [p for p in paths if p not in snapshot] + snapshot:
        try:
            with io.open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except ValueError:
            print(f"  skipped unreadable file: {os.path.basename(path)}")
            continue
        for item in doc if isinstance(doc, list) else [doc]:
            if isinstance(item, dict) and item.get("name") and item.get("xql_query"):
                rule = {k: v for k, v in item.items() if k != "rule_id"}
                out.setdefault(item["name"], (rule, path in snapshot))
    return out


def tenant_datasets(client) -> set | None:
    """Names of the tenant's datasets, or None when they cannot be listed."""
    try:
        reply = client._post("xql/get_datasets", {}).get("reply") or []
    except Exception as exc:
        print(f"Could not list the tenant's datasets ({type(exc).__name__}): {str(exc)[:200]}")
        return None
    return {str(d.get("Dataset Name") or d.get("dataset_name") or "") for d in reply} or None


def needs(rule: dict) -> set:
    """Datasets the rule's query reads."""
    query = re.sub(r"(?m)^\s*//.*$", "", rule.get("xql_query", ""))
    return set(_DATASET.findall(query))


def _enabled(rule: dict) -> bool:
    return str(rule.get("is_enabled")).lower() != "false"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="create the rules (default: dry run)")
    ap.add_argument("--disabled", action="store_true", help="create every rule switched off")
    ap.add_argument("name", nargs="?", help="only this rule")
    args = ap.parse_args()

    repo = repo_rules()
    client = XsiamClient()
    client.timeout = 90
    before = {r["rule_id"]: r["name"] for r in client.get_correlation_rules()}
    live = set(before.values())
    missing = [n for n in sorted(repo) if n not in live and (args.name is None or n == args.name)]
    have = tenant_datasets(client)

    print(f"Repo rules: {len(repo)} | tenant rules: {len(live)} | "
          f"already there by name: {len(set(repo) & live)} | to create: {len(missing)}")

    waiting = {n: sorted(needs(repo[n][0]) - have) for n in missing} if have else {}
    waiting = {n: d for n, d in waiting.items() if d}

    if not args.apply:
        for n in missing:
            rule, old = repo[n]
            notes = []
            if not (_enabled(rule) and not args.disabled):
                notes.append("off")
            if old:
                notes.append("from the old snapshot")
            if n in waiting:
                notes.append("needs " + ", ".join(waiting[n]))
            print(f"  would create  {n}" + (f"   [{'; '.join(notes)}]" if notes else ""))
        on = sum(_enabled(repo[n][0]) for n in missing) if not args.disabled else 0
        print(f"\nWould be switched on: {on} | switched off: {len(missing) - on}")
        if have is None:
            print("Datasets not checked.")
        else:
            absent = sorted({d for ds in waiting.values() for d in ds})
            print(f"Rules reading a dataset the tenant lacks: {len(waiting)}"
                  + (f" ({', '.join(absent)})" if absent else ""))
            if LOOKUP in absent:
                print(f"  Create {LOOKUP} first: python integrations/ip_identity_lookup.py")
        print("Dry run: nothing was changed. The queries were not validated by the tenant.")
        return 0

    created, failed = 0, []
    for n in missing:
        rule = dict(repo[n][0])
        if args.disabled:
            rule["is_enabled"] = False
        # public_api/v1/correlations/insert: lookup_mapping is only for lookup rules.
        if rule.get("action", "ALERTS") == "ALERTS":
            rule.pop("lookup_mapping", None)
        started = time.time()
        try:
            reply = client.insert_correlation_rules([rule])
            reply = reply.get("reply", reply) or {}
            errors = reply.get("errors")
            if reply.get("updated_objects"):
                print(f"STOPPING: the tenant reports an update to an existing rule while adding {n}: "
                      f"{str(reply['updated_objects'])[:300]}")
                return 2
        except Exception as exc:
            errors = f"{type(exc).__name__}: {str(exc)[:300]}"
        if errors:
            failed.append((n, errors))
            print(f"  FAILED   {n} ({time.time() - started:.0f}s)  {str(errors)[-400:]}", flush=True)
        else:
            created += 1
            print(f"  created  {n} ({time.time() - started:.0f}s)", flush=True)
    print(f"\nCreated: {created} | failed: {len(failed)}")
    after = {r["rule_id"]: r["name"] for r in client.get_correlation_rules()}
    lost = {i: n for i, n in before.items() if after.get(i) != n}
    if lost:
        print(f"WARNING: {len(lost)} rule(s) that were there before are gone or renamed: {lost}")
        return 2
    print(f"All {len(before)} rules that were there before are still there.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
