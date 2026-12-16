"""Copy the tenant's XTI threat intel into a lookup dataset that correlation rules can join,
and cache a per-category sample of the same domains for LogSim's threat generators.

    python integrations/threat_intel_lookup.py          # sync lookup + refresh the cache
    python integrations/threat_intel_lookup.py --check  # show what the lookup and cache hold

Why a lookup: XTI keeps its indicators in `threat_intel_indicators`, which XQL can read but
correlation rules may not (Cortex docs: XTI datasets are unsupported in correlation rules).
Lookup datasets are supported, so an XQL `target` stage copies the active malicious /
suspicious domains and IPs into `logsim_threat_intel` (value, type, verdict, category).

Why a cache: a rule can only match a domain the lookup holds. When LogSim's C2, malware and
phishing threats query real XTI domains (threat_domains.pick reads this cache), the rules
detect them the way a real SOC would -- by indicator match, not by a word in the name.
The cache is a subset of the lookup taken in the same run, so every cached domain is in the
lookup. Re-run after XTI updates; indicators that expire drop out of both.
"""
import argparse
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from integrations.xsiam_client import XsiamClient  # noqa: E402

LOOKUP = "logsim_threat_intel"
CACHE = os.path.join(_ROOT, "threat_intel_cache.json")   # gitignored: tenant-derived data
PER_CATEGORY = 1000                                       # inline XQL result ceiling

_CATEGORY = 'json_extract_scalar(arrayindex(verdict_categories, 0), "$.value")'

SYNC_QUERY = f'''dataset = threat_intel_indicators
| filter type in ("domain", "ip") and verdict in ("malicious", "suspicious")
| alter category = {_CATEGORY}
| fields value, type, verdict, category
| dedup value
| target type = lookup {LOOKUP}'''


def _sample(c, category):
    q = (f'dataset = {LOOKUP} | filter type = "domain" and verdict = "malicious" '
         f'and category = "{category}" | fields value | limit {PER_CATEGORY}')
    return sorted({r["value"].lower() for r in c.xql_query(q, minutes_back=60, limit=PER_CATEGORY)
                   if r.get("value")})


def sync(out=print):
    c = XsiamClient()
    c.xql_query(SYNC_QUERY, minutes_back=60, limit=1)
    counts = c.xql_query(f"dataset = {LOOKUP} | comp count() as n by type, verdict, category"
                         " | sort desc n", minutes_back=60, limit=50)
    cats = sorted({r["category"] for r in counts
                   if r.get("type") == "domain" and r.get("verdict") == "malicious" and r.get("category")})
    ips = sorted({r["value"] for r in c.xql_query(
        f'dataset = {LOOKUP} | filter type = "ip" and verdict = "malicious" | fields value | limit {PER_CATEGORY}',
        minutes_back=60, limit=PER_CATEGORY) if r.get("value")})
    cache = {"lookup": LOOKUP, "domains": {cat: _sample(c, cat) for cat in cats}, "ips": ips}
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=1)
    out(f"lookup {LOOKUP}: {sum(r['n'] for r in counts)} indicators")
    for r in counts[:12]:
        out(f"  {r['n']:7d}  {r.get('type')}/{r.get('verdict')}/{r.get('category')}")
    out(f"cache {os.path.basename(CACHE)}: " +
          ", ".join(f"{k} {len(v)}" for k, v in cache["domains"].items()) + f", malicious IPs {len(ips)}")


_BG_STARTED = False


def start_background_sync(log=print):
    """Sync now and then every LOGSIM_XTI_SYNC_HOURS (default 24; 0 = off), in a daemon thread.

    Called at simulator and dashboard start-up so the lookup the indicator rules join never
    goes stale. One thread per process. Without XSIAM API credentials, or if the sync
    fails, it logs one line and the generators keep using whatever cache exists (or the
    generated names when there is none) -- the simulator never waits on it.
    """
    global _BG_STARTED
    if _BG_STARTED:
        return
    try:
        hours = float(os.getenv("LOGSIM_XTI_SYNC_HOURS", "24"))
    except ValueError:
        hours = 24.0
    if hours <= 0:
        log("[threat-intel] XTI lookup sync disabled (LOGSIM_XTI_SYNC_HOURS=0)")
        return
    _BG_STARTED = True

    import threading
    import time

    def _loop():
        while True:
            try:
                XsiamClient()
            except Exception as e:  # no API credentials: nothing to sync from
                log(f"[threat-intel] XTI lookup sync off: {e}")
                return
            try:
                # Collect sync()'s lines rather than redirect_stdout: that swaps sys.stdout for the
                # whole process, so while this thread synced, the simulator's own start-up output
                # and menu went into the buffer and the console looked hung (2026-12-15).
                lines = []
                sync(out=lines.append)
                from modules import threat_domains
                threat_domains.reload_xti()
                log("[threat-intel] " + (lines[-1] if lines else "XTI lookup synced"))
            except Exception as e:
                log(f"[threat-intel] XTI lookup sync failed (keeping the existing cache): {e}")
            time.sleep(hours * 3600)

    threading.Thread(target=_loop, daemon=True, name="xti-lookup-sync").start()


def check():
    c = XsiamClient()
    for r in c.xql_query(f"dataset = {LOOKUP} | comp count() as n by type, verdict", minutes_back=60, limit=20):
        print(f"  lookup {r['n']:7d}  {r.get('type')}/{r.get('verdict')}")
    if os.path.exists(CACHE):
        d = json.load(open(CACHE, encoding="utf-8"))["domains"]
        print("  cache  " + ", ".join(f"{k} {len(v)}" for k, v in d.items()))
    else:
        print("  cache  missing (threats fall back to generated names)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    check() if a.check else sync()
