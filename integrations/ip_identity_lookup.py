"""Load the estate's internal address -> host / user map into a lookup dataset that
correlation rules can join.

    python integrations/ip_identity_lookup.py          # build the rows and load them
    python integrations/ip_identity_lookup.py --dry    # build and count, send nothing
    python integrations/ip_identity_lookup.py --check  # show what the lookup holds

Why: firewall and DNS logs (ASA, Infoblox) carry only an internal IP. A correlation alert
mapped from them has no host name and no user, so XSIAM cannot group it with the
Windows, Okta or cloud alerts from the same person, and a scenario run splits across
cases. Joining this lookup on the internal IP gives those rules the host and the user.

What it holds (lookup logsim_ip_identity, key ip):
  * every user's PRIMARY device: ip, hostname, user (UPN), username, department,
    aws_iam_user. Primary addresses are sticky reservations (user_behavior.device_ip_mode
    "sticky", the default), so the map holds across simulator restarts. Secondary
    devices are left out: phones share addresses in crowded Wi-Fi subnets, so one IP
    would name two people.
  * servers: domain controllers, server_roles, Linux hosts (linux_auth_config.hosts, by their
    own host name), internal_servers, file_servers and database_servers (by the name the
    resolver gives them). No user.

Re-run after the estate changes (new hires, a different config.json). In per_restart
IP mode the map goes stale on every restart; the rules then just find no match.
"""
import argparse
import json
import os
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LOOKUP = "logsim_ip_identity"
FIELDS = ("ip", "hostname", "user", "username", "department", "aws_iam_user", "kind")
BATCH = 1000          # the API's stated pace: 1000 rows per call, one call per 10 s
PACE_S = 10


def _config():
    from integrations import env_placeholders
    with open(os.path.join(_ROOT, "config.json"), encoding="utf-8") as f:
        return json.loads(env_placeholders.substitute(f.read()))


def build_rows(config=None):
    """[{field: str}] for every primary device and named server; one row per IP."""
    config = config or _config()
    from modules import resolver
    from modules.session_utils import build_session_context
    # Load the internal zone (no live lookups) so servers get the names Infoblox answers for
    # them (role names, Linux host names); unloaded, every server fell back to srv-N.
    resolver.load(config, fetch=False)
    ctx = build_session_context(config)
    domain = resolver.internal_domain(config)
    rows, seen, dup = {}, {}, set()
    for uname, p in ctx.items():
        ip = p.get("primary_ip")
        if not ip:
            continue
        if ip in seen:          # never name two people for one address
            dup.add(ip)
            continue
        seen[ip] = uname
        rows[ip] = {"ip": ip, "hostname": p.get("primary_hostname") or "",
                    "user": p.get("email") or "", "username": uname,
                    "department": p.get("department") or "",
                    "aws_iam_user": p.get("aws_iam_user") or "", "kind": "workstation"}
    for ip in dup:
        rows.pop(ip, None)
    servers = {h: d.get("ip") for h, d in (config.get("domain_controller_hosts") or {}).items()
               if isinstance(d, dict)}
    servers.update(config.get("server_roles") or {})
    for name, ip in servers.items():
        if not ip or ip in rows:
            continue
        host = resolver.reverse(ip) or f"{name.lower()}.{domain}"
        rows[ip] = {"ip": ip, "hostname": host, "user": "", "username": "",
                    "department": "", "aws_iam_user": "", "kind": "server"}
    # Linux hosts (web, sftp, app ...) by the host name their own logs carry (Linux auth syslog,
    # Apache's syslog header), on the AD suffix like the other servers.
    for h in (config.get("linux_auth_config") or {}).get("hosts") or []:
        ip, name = h.get("ip"), h.get("hostname")
        if ip and name and ip not in rows:
            rows[ip] = {"ip": ip, "hostname": f"{name.lower()}.{domain}", "user": "", "username": "",
                        "department": "", "aws_iam_user": "", "kind": "server"}
    # Unnamed servers (web, file, database) by the name the grid gives them.
    for key in ("internal_servers", "file_servers", "database_servers"):
        for ip in config.get(key) or []:
            if isinstance(ip, str) and ip not in rows:
                rows[ip] = {"ip": ip, "hostname": resolver.internal_fqdn(config, ip), "user": "",
                            "username": "", "department": "", "aws_iam_user": "", "kind": "server"}
    return list(rows.values()), len(dup)


_SEED_IP = "0.0.0.0"
# The seed query only needs some existing dataset to select one row from.
_SEED_SOURCES = ("infoblox_infoblox_raw", "cisco_asa_raw", "linux_linux_raw", "xdr_data")


def _ensure_dataset(c, out=print):
    """The lookup API cannot create a dataset; an XQL `target type = lookup` stage can.
    Seed it with one placeholder row that has every field, then delete that row."""
    try:
        c.xql_query(f"dataset = {LOOKUP} | limit 1", minutes_back=60, limit=1)
        return
    except Exception:
        pass
    cols = ", ".join(f'{f} = "{_SEED_IP if f == "ip" else "seed"}"' for f in FIELDS)
    for n, source in enumerate(_SEED_SOURCES, 1):
        try:
            c.xql_query(f"dataset = {source} | limit 1 | alter {cols} | fields {', '.join(FIELDS)}"
                        f" | target type = lookup {LOOKUP}", minutes_back=1440, limit=1)
            break
        except Exception:
            if n == len(_SEED_SOURCES):     # none of them exists: report the last reason
                raise
    out(f"created lookup {LOOKUP}")


def sync(out=print, dry=False):
    rows, dups = build_rows()
    out(f"{len(rows)} rows ({sum(r['kind'] == 'server' for r in rows)} servers); "
        f"{dups} shared primary addresses left out")
    if dry:
        return rows
    from integrations.xsiam_client import XsiamClient, XsiamError
    c = XsiamClient()
    _ensure_dataset(c, out)
    added = updated = 0
    for i in range(0, len(rows), BATCH):
        if i:
            time.sleep(PACE_S)
        r = c._post("xql/lookups/add_data", {"dataset_name": LOOKUP, "key_fields": ["ip"],
                                              "data": rows[i:i + BATCH]})
        rep = r.get("reply", r)
        added += int(rep.get("rows added", rep.get("added")) or 0)
        updated += int(rep.get("rows updated", rep.get("updated")) or 0)
    try:
        time.sleep(PACE_S)
        c._post("xql/lookups/remove_data", {"dataset_name": LOOKUP, "filters": [{"ip": _SEED_IP}]})
    except XsiamError:
        pass                     # no seed row (the dataset already existed)
    out(f"lookup {LOOKUP}: {added} added, {updated} updated")
    return rows


def check():
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    for r in c.xql_query(f"dataset = {LOOKUP} | comp count() as n by kind", minutes_back=60, limit=10):
        print(f"  {r['n']:6d}  {r.get('kind')}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args()
    check() if a.check else sync(dry=a.dry)
