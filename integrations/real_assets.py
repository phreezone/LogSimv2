"""Duplicate findings on the tenant's real assets.

XSIAM's Exposure Management compares what several tools report and merges findings that agree. For
that it needs more than one tool per asset. So LogSim reads what the tenant's own scanners (Cortex
agent, network scanner, agentless, or a real third-party scanner) report on its real machines, and
the simulated scanners then report the same CVEs on the same machines.

It works in whichever tenant XSIAM_API_* points to, with nothing to list by hand. New machines join
a few a day. vulnerability_scanner_config.real_assets:

    enabled              default true; it still needs a simulated scanner that is switched on
    scanners             which of them confirm: "rapid7", "tenable", "import" (the import API)
    max_assets           machines at most
    new_assets_per_day   how many join per day
    share                part of a machine's CVEs the second scanner finds too; always the same ones
    max_per_asset        findings per machine at most; lowers the share of a machine with thousands
    exclude              machines never to report on

Nothing is made up about a real machine. A CVE is reported there only while a real scanner reports
it, and it is dropped when that one drops it. What LogSim's own scanners reported never counts as
proof. The tenant is only read here, at most once in REFRESH_HOURS.
"""
import hashlib
import json
import re
import threading
import time

from modules import vuln_db as db, vuln_feed as feed

REFRESH_HOURS = 20
DEFAULTS = {"enabled": True, "scanners": ["rapid7", "tenable", "import"], "max_assets": 25, "new_assets_per_day": 5,
            "share": 0.8, "max_per_asset": 150, "exclude": []}
_PLAYED = {"import": "THIRD_PARTY_SCANNER", "rapid7": "RAPID7_INSIGHTVM", "tenable": "TENABLE"}   # finding sources that can be LogSim itself
_FORM = 2                   # raised when more is kept per finding: known machines are then read again
_STILL_SEEN_DAYS = 3        # this far behind the same scanner's newest finding on that machine: gone
_PAGE = 900
_lock = threading.Lock()


def settings(config):
    return {**DEFAULTS, **((config.get("vulnerability_scanner_config") or {}).get("real_assets") or {})}


def _tenant():
    """Tells tenants apart, so that machines of one are never reported to another. "" when no
    tenant is set up."""
    from integrations import vuln_api, xsiam_client  # noqa: F401 - the client loads .env first
    base = vuln_api.settings()[0].lower()
    return hashlib.sha256(base.encode()).hexdigest()[:16] if base else ""


def _quoted(text):
    return json.dumps(re.sub(r'[\\"\r\n]', "", str(text)))


def _real(sources):
    return [s for s in sources or [] if s not in _PLAYED.values()]


def _real_filter():
    """XQL: reported by at least one scanner LogSim does not play."""
    return ("array_length(arrayfilter(finding_sources, "
            + " and ".join(f'"@element" != "{s}"' for s in _PLAYED.values()) + ")) > 0")


def discover(client):
    """[(asset id, name, number of findings)] of the machines a real scanner reports CVEs on."""
    rows = client.xql_query(
        'dataset = uvm_findings | filter asset_category = "General Device" and vulnerability_id contains "CVE-" '
        f"and array_length(ipv4_addresses) > 0 and {_real_filter()} "
        "| comp count_distinct(vulnerability_id) as n by asset_id, asset_name | sort desc n | limit 900",
        minutes_back=30 * 1440, limit=900, timeout=120)
    return [(r["asset_id"], r["asset_name"], int(r["n"])) for r in rows if r.get("asset_id") and r.get("asset_name")]


def _endings(share):
    """The CVEs a second scanner finds too: those whose number ends in one of these two digits. The
    same endings always, and in XQL too, so a machine with thousands is not read in full."""
    order = sorted((f"{n:02d}" for n in range(100)), key=lambda e: feed.share_of(e, "real"))
    return order[:max(1, min(100, round(share * 100)))]


def _rows(client, machines):
    """{asset id: rows} for {asset id: (share, number of findings)}, in as few queries as fit."""
    batches, size = [], 0
    for i, (share, count) in sorted(machines.items(), key=lambda x: x[1][0] * x[1][1]):
        expected = share * count * 1.5 + 5
        if not batches or size + expected > _PAGE:
            batches.append([])
            size = 0
        size += expected
        ends = _endings(share)
        batches[-1].append(f"(asset_id = {_quoted(i)}" + (f' and vulnerability_id ~= "({"|".join(ends)})$")' if len(ends) < 100 else ")"))
    out = {i: [] for i in machines}
    for b in batches:
        rows = client.xql_query(
            f'dataset = uvm_findings | filter ({" or ".join(b)}) and vulnerability_id contains "CVE-" and {_real_filter()} '
            "| fields asset_id, vulnerability_id, finding_sources, last_observed, cvss_score, cve_description, published_date, "
            "has_kev, exploit_level, affected_software, package_version, fix_versions, scan_evidence, file_path, epss_score "
            "| limit 1000",
            minutes_back=30 * 1440, limit=1000, timeout=180)
        if len(rows) >= 1000:       # an answer that was cut short must not look like patching
            raise RuntimeError("too many findings in one answer")
        for r in rows:
            out[r["asset_id"]].append(r)
    return out


def _tidy(text, most=1500):
    """A recorded text without the line breaks of its layout."""
    text = "\n".join(re.sub(r"[ \t]+", " ", line).strip() for line in str(text or "").strip().splitlines())
    return re.sub(r"\n{3,}", "\n\n", text)[:most] or None


def _fix(version, fixes):
    """The version that fixes it. XSIAM lists those of every distribution and release line, so it is
    the lowest plain one above what is installed."""
    fixes = [str(f) for f in fixes or [] if re.fullmatch(r"\d[\w.\-+:~]*", str(f))]
    if not version or not fixes:
        return None
    if len(fixes) == 1:         # "161.0-1" is a distribution's build of 161.0
        return fixes[0] if "-" in version else re.sub(r"(?<=\d)-\d+$", "", fixes[0])
    later = [f for f in fixes if re.fullmatch(r"\d+(\.\d+)*", f) and feed.compare(f, version) > 0]
    return min(later, key=lambda f: (feed.version_key(f), len(f)), default=None)


def _finding(r):
    """A finding in the scanners' own form (vuln_scanner.found), with what the real scanner recorded:
    path, seen (its evidence), solution, epss, update (a Windows security update fixes it)."""
    seen = r.get("scan_evidence") if isinstance(r.get("scan_evidence"), dict) else {}
    port = re.fullmatch(r"(?:(?:TCP|UDP):)?(\d+)", str(seen.get("port") or seen.get("scan_target") or ""), re.I)
    name = str(r.get("affected_software") or "").strip()
    update = name == "OS Package" and any(re.match(r"KB\d", str(f)) for f in r.get("fix_versions") or [])
    if not name:        # the network scanner names it in a sentence: "jQuery prior to version 1.9.0."
        said = re.match(r"([\w .+\-/]{2,60}?) (?:before|prior to|through) (?:version )?\d", str(seen.get("affected_software") or "").strip())
        name = said[1] if said else ""
    name = "Operating system" if not name or name == "OS Package" else name[:120]
    version, ms = r.get("package_version") or None, r.get("published_date")
    fixed = _fix(version, r.get("fix_versions"))
    return {"cve": r["vulnerability_id"], "key": None, "software": name, "version": version, "fixed": fixed,
            "port": int(port[1]) if port else None, "path": r.get("file_path") or None,
            "seen": _tidy(seen.get("evidence")), "solution": _tidy(seen.get("solution"), 600), "update": update,
            "epss": r.get("epss_score"), "patched": None, "package": False, "confidence": "Confirmed",
            "evidence": (f"{name}, version {version}, found (installed software list)"
                         + (f"; fixed in {fixed}." if fixed else "; this version is listed as affected.")) if version
            else f"{name}: affected according to the check for this CVE.",
            "cvss": float(r.get("cvss_score") or 0), "kev": "known" if r.get("has_kev") else "", "ransomware": 0,
            "poc": int(str(r.get("exploit_level") or "NONE").upper() != "NONE"),
            "pub": time.strftime("%Y-%m-%d", time.gmtime(ms / 1000)) if ms else "2000-01-01",
            "text": feed._shorten(str(r.get("cve_description") or ""))}


def _identities(client, names):
    """{asset id: what XSIAM matches a machine by: host name, IP and MAC addresses}, for those with an
    address. names: {asset id: name}."""
    out = {}
    for r in client.xql_query(
            f'dataset = asset_inventory | filter xdm.asset.id in ({", ".join(map(_quoted, names))}) '
            "| fields xdm.asset.id, xdm.asset.type.id, xdm.asset.normalized_fields | limit 900",
            minutes_back=30 * 1440, limit=900, timeout=180):
        host, i, kind = r.get("xdm.asset.normalized_fields") or {}, r["xdm.asset.id"], r.get("xdm.asset.type.id")
        host = json.loads(host) if isinstance(host, str) else host
        ips = [x for x in host.get("xdm.host.ipv4_addresses") or [] if not x.startswith(("127.", "169.254."))]
        if ips:
            out[i] = {"host": host.get("xdm.host.hostname") or names[i], "ip": ips[0],
                      "macs": host.get("xdm.host.mac_addresses") or [], "os_name": host.get("xdm.host.os") or "",
                      "type": kind if kind in ("SERVER", "WORKSTATION") else "DEVICE"}
    return out


def _still_open(rows):
    newest, out = {}, {}
    for r in rows:
        for s in _real(r["finding_sources"]):
            newest[s] = max(newest.get(s, 0), r["last_observed"])
    for r in rows:
        if any(r["last_observed"] >= newest[s] - _STILL_SEEN_DAYS * 86400000 for s in _real(r["finding_sources"])):
            out.setdefault(r["vulnerability_id"], _finding(r))
    return sorted(out.values(), key=lambda f: f["cve"])


def refresh(config, log=print, client=None, force=False):
    """Bring the known machines up to date and let a few new ones join. One that cannot be read
    keeps what was known. Returns the number of machines in use."""
    c = settings(config)
    if not c["enabled"]:
        return 0
    with _lock:
        try:
            tenant = _tenant()
            if not tenant:
                return 0
            have = {i: a for i, a in db.real_assets().items() if a["tenant"] == tenant}
            now = time.time()
            old = {i for i, a in have.items() if now - a["synced"] >= REFRESH_HOURS * 3600 or a.get("form") != _FORM}
            joined = sum(1 for a in have.values() if now - a["joined"] < 86400 * 0.8)
            room = min(int(c["max_assets"]) - len(have), int(c["new_assets_per_day"]) - joined)
            if not (force or old or (room > 0 and not have)):
                return len(have)
            if client is None:
                from integrations.xsiam_client import XsiamClient
                client = XsiamClient()
            skip = {str(x).lower() for x in c["exclude"]}
            seen = {i: (n, k) for i, n, k in discover(client) if n.lower() not in skip}
            # New ones join in a mixed but fixed order: not only the machines with the most findings.
            waiting = sorted(set(seen) - set(have), key=lambda i: feed.share_of(i, "real-turn"))
            ask = [i for i in have if force or i in old] + (waiting[:room * 3] if room > 0 else [])
            who = _identities(client, {i: seen[i][0] if i in seen else have[i]["name"] for i in ask}) if ask else {}
            ask = [i for i in ask if i in who]
            ask = [i for i in ask if i in have] + [i for i in ask if i not in have][:max(0, room)]
            most = min(int(c["max_per_asset"]), 500)
            share = {i: have[i]["share"] if i in have else min(1, float(c["share"]), most / max(1, seen[i][1])) for i in ask}
            rows = _rows(client, {i: (share[i], seen[i][1] if i in seen else 0) for i in ask}) if ask else {}
        except Exception as exc:
            log(f"[real-assets] kept as they were: {type(exc).__name__}: {str(exc)[:200]}")
            return 0
        for i in ask:
            name = seen[i][0] if i in seen else have[i]["name"]
            info = dict(who[i], form=_FORM, name=name, tenant=tenant, share=share[i], findings=_still_open(rows[i]),
                        joined=have[i]["joined"] if i in have else now)
            if i in have or info["findings"]:
                db.save_real_asset(i, info)
                have[i] = info
                log(f"[real-assets] {name}: {len(info['findings'])} of {seen[i][1] if i in seen else 0} real findings to confirm")
        if not have:
            log("[real-assets] no machine with an IP address and a finding from a real scanner in this tenant yet")
        return len(have)


def devices(config, scanner):
    """The machines `scanner` ("rapid7", "tenable" or "import") confirms, in the form of vuln_scanner.estate()."""
    c = settings(config)
    if not c["enabled"] or scanner not in c["scanners"]:
        return []
    tenant = _tenant()
    if not tenant:
        return []
    skip = {str(x).lower() for x in c["exclude"]}
    return [{"host": a["host"], "ip": a["ip"], "mac": (a["macs"] or [None])[0], "macs": a["macs"], "group": "real",
             "kind": f"real {a['type'].lower()}", "os": None, "os_name": a["os_name"], "apps": [], "type": a["type"],
             "tags": ["also-scanned-by:logsim"], "findings": a["findings"], "synced": a["synced"]}
            for a in db.real_assets().values() if a["tenant"] == tenant and a["name"].lower() not in skip]
