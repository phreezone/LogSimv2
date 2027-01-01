"""A stand-in for a Rapid7 InsightVM Security Console, for XSIAM's own Rapid7 integration to collect from.

The integration ("Rapid7 InsightVM", Fetch Assets) runs on an XSIAM engine and asks the console for
two SQL-query reports, one of assets and one of vulnerability findings:

    GET    /api/3/assets                               the Test button
    POST   /api/3/reports                              {"format": "sql-query", "query": ...} -> Location
    POST   /api/3/reports/{id}/generate                -> {"id": instance}
    GET    /api/3/reports/{id}/history/{n}             -> {"status": "running" | "complete" | "failed"}
    GET    /api/3/reports/{id}/history/{n}/output      -> CSV
    DELETE both when it is done

No SQL is run. The query says which report it is and which columns it wants, in which order; the
rows come from modules/vuln_scanner.py through modules/vuln_db.py, so a device has the same findings
here as in the import API's scans. Each report is a full snapshot: every listed device, and the
tenant's real machines (integrations/real_assets.py), as of the last scan. A CVE that was fixed is
simply not in the next one.

The user name and password exist only here. They are made up on the first start and kept in
state/rapid7_login.json; the integration is the only thing that needs them.

    python integrations/rapid7_server.py              run by itself, until Ctrl+C
"""
import base64
import csv
import datetime as dt
import functools
import hashlib
import hmac
import io
import itertools
import json
import math
import os
import re
import secrets
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if __name__ == "__main__":
    sys.path[:0] = [_ROOT, os.path.join(_ROOT, "modules")]
from integrations import real_assets, scan_details, scanner_control  # noqa: E402
from modules import resolver, vuln_db, vuln_feed as feed, vuln_scanner as scanner  # noqa: E402

STATE = os.path.join(_ROOT, "state")
PORT = 3780                             # the real console's port
_MAX_BODY = 1_000_000
_KEEP_REPORT = 7 * 86400
_lock, _scan_lock = threading.RLock(), threading.Lock()
_running, _failed = set(), set()        # report files being written, or that could not be
_server = None
problem = None                          # why it could not be started


def _conf(config):
    return scanner._conf(config).get("rapid7_server") or {}


def _file(name):
    return os.path.join(STATE, name)


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    with _lock:                         # Windows cannot replace a file that is being read
        os.replace(tmp, path)


def _read_json(name):
    try:
        with _lock, open(_file(name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def login():
    """(user, password) the integration signs in with, made up on first use."""
    with _lock:
        d = _read_json("rapid7_login.json")
        if not (d.get("username") and d.get("password")):
            d = {"username": "xsiam-collector", "password": secrets.token_urlsafe(18)}
            _write(_file("rapid7_login.json"), json.dumps(d, indent=1))
    return d["username"], d["password"]


# ── What the console knows ───────────────────────────────────────────────────
def _number(*parts, bits=31):
    """The same number for the same thing in every report."""
    return int(hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest(), 16) % (2 ** bits - 1) + 1


def _stamp(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.") + f"{int(ts * 1000) % 1000:03d}"


_IMPORT_LASTS = 8 * 86400               # a weekly scan of the import API that is this late is not coming


def _last_turns(config, devices, now):
    """{host: when it was last scanned by the weekly schedule}, for those switched on at one of its last turns."""
    conf = scanner._conf(config)
    per_day = scanner._per_day(conf)
    week, current = 7 * per_day, int((now - scanner._MONDAY) // (86400 / per_day))
    if now < scanner._slot_start(current, per_day):
        current -= 1
    wanted, out = {d["host"] for d in devices}, {}
    everyone = scanner.estate(config, dt.datetime.fromtimestamp(now, dt.timezone.utc).date())
    slots = scanner._slots(everyone, per_day)
    for dev in everyone:
        if dev["host"] not in wanted:
            continue
        n = current - (current - slots[dev["host"]]) % week
        for _ in range(8):              # switched off that week: its last scan is an older one
            when = scanner._slot_start(n, per_day)
            if scanner._reached(dev, conf, _date(when)):
                out[dev["host"]] = when
                break
            n -= week
    return out


def _date(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).date()


def _estates(config):
    """A function that gives a device as it was on a day, or None. Each day is worked out once."""
    days = {}

    def on(host, day):
        if day not in days:
            devices = scanner.estate(config, day)
            scanner._restore_some(devices, day, scanner._conf(config))
            days[day] = {d["host"]: d for d in devices}
        return days[day].get(host)
    return on


def _details(dev, when, conf):
    """{CVE: finding} for everything the device was open to at that scan."""
    day = dt.datetime.fromtimestamp(when, dt.timezone.utc).date()
    return {f["cve"]: f for f in scanner.found(dev, dict(conf, report_share={dev["group"]: dict.fromkeys(
        ("critical", "high", "medium", "low"), 1)}), day)}


def _bring_up_to_date(config, now, tool):
    """[(device, time of its last scan)] of this tool's devices, by host. A device the import API reports
    on too is scanned with that one's scans and only read here; the others are scanned here when their
    turn has come: simulated ones weekly, real ones whenever a report is made. The caller holds _scan_lock."""
    conf, on, out = scanner._conf(config), _estates(config), []
    turns = _last_turns(config, scanner.members(config, tool, now), now)
    known = {h.lower() for h in turns}
    real = {d["host"]: d for d in real_assets.devices(config, tool) if d["host"].lower() not in known}
    turns.update(dict.fromkeys(real, now - 3600))
    kept, describe = vuln_db.last_scans("live"), {}
    for host, when in turns.items():
        last, dev = kept.get(host), real.get(host)
        shared = last and last["by"] == "import" and now - last["at"] < _IMPORT_LASTS
        if not shared and (not last or when > last["at"] + 60):
            dev = dev or on(host, _date(when))
            if not dev:                 # it did not exist yet at that turn
                continue
            vuln_db.save_scans("live", {host: {f["cve"]: scanner.stored(f) for f in scanner.found(dev, conf, _date(when))}}, when, tool)
            last = {"at": when, "info": None}
        if not dev and last["info"]:
            dev = scanner.device_from_store(last["info"])
        elif host not in real:
            dev = dev or on(host, _date(last["at"])) or on(host, _date(now))
            if dev:
                describe[host] = (last["at"], dev)
        if dev:
            out.append((dev, last["at"]))
    vuln_db.save_scanned("live", describe)
    return sorted(out, key=lambda x: x[0]["host"])


def _findings_of(dev, at, conf):
    """The findings of a device's last scan, each with the day it was first_found."""
    findings, again = [], None
    for cve, kept in sorted(vuln_db.open_findings("live", dev["host"]).items()):
        f, about = kept["detail"], feed.about(cve) or {}
        if not f and dev["group"] != "real":        # reported before details were kept: work them out
            if again is None:
                again = _details(dev, at, conf)
            f = again.get(cve)
        f = f or {"cve": cve, "key": None, "software": scanner._main_product(dev, dt.date.today(), None, conf).get("product")
                  or "Software", "version": None, "fixed": None, "port": None, "package": False, "patched": None,
                  "confidence": "Confirmed", "evidence": "Affected version found.", "cvss": about.get("cvss") or 0,
                  "kev": about.get("kev") or "", "ransomware": about.get("ransomware") or 0, "poc": about.get("poc") or 0,
                  "pub": about.get("pub") or kept["first_found"]}
        findings.append(dict(f, text=f.get("text") or about.get("text") or "", first_found=kept["first_found"]))
    return findings


def each_scan(config, now=None, tool="rapid7", order=None):
    """(device, when, findings) of each device's last scan, as every scanner reports it (vuln_db). One
    device at a time: together they take hundreds of megabytes."""
    now, conf = time.time() if now is None else now, scanner._conf(config)
    with _scan_lock:
        scans = _bring_up_to_date(config, now, tool)
    for dev, at in sorted(scans, key=order) if order else scans:
        yield dev, at, _findings_of(dev, at, conf)


def last_scans(config, now=None, tool="rapid7"):
    return list(each_scan(config, now, tool))


# ── CVSS parts ───────────────────────────────────────────────────────────────
# The CVE list LogSim keeps has only the base score. Rapid7's report also has its two parts and a
# CVSS v2 rating, so they are worked out from the vector that fits the score and the description.
_CIA, _CIA2 = {"H": .56, "L": .22, "N": 0}, {"C": .66, "P": .275, "N": 0}


def _v3(av, ac, pr, ui, scope, c, i, a):
    """(base, exploitability, impact) by the CVSS 3.1 formula."""
    iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if scope else 6.42 * iss
    exploit = (8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[av] * {"L": .77, "H": .44}[ac]
               * {"N": .85, "L": .68 if scope else .62, "H": .5 if scope else .27}[pr] * {"N": .85, "R": .62}[ui])
    if impact <= 0:
        return 0, round(exploit, 6), 0
    return (math.ceil(round(min(10, (impact + exploit) * (1.08 if scope else 1)) * 10, 4)) / 10,
            round(exploit, 6), round(impact, 6))


@functools.lru_cache(maxsize=1)
def _vectors():
    return [(v, _v3(*v)) for v in itertools.product("NALP", "LH", "NLH", "NR", (0, 1), "HLN", "HLN", "HLN")]


def cvss(f, whole_system):
    """(v3 vector, (base, exploitability, impact), v2 vector, (base, exploitability, impact)), the vectors
    as tuples of their letters, that fit a finding."""
    text = f["text"].lower()
    av = "L" if re.search(r"\blocal(ly)?\b", text) else "A" if "adjacent" in text else "N"
    pr = "N" if re.search(r"\bun(authenticated|authorized)", text) else "L" if re.search(r"\bauth(enticated|orized)", text) else "N"
    ui = "R" if re.search(r"crafted (html|web|file|document|page)|user interaction|tricks?|click", text) else "N"
    only = 7 if "denial of service" in text else 5 if re.search("disclos|sensitive information", text) else None
    return _fitting(f["cvss"] or 5.0, av, pr, ui, only, bool(whole_system))


@functools.lru_cache(maxsize=20000)
def _fitting(score, av, pr, ui, only, whole_system):
    """The same few hundred cases come back in every finding, and each means trying all the vectors."""
    def unlike(x):
        v, (base, _, _) = x
        return (round(abs(base - score), 1), 3 * (v[0] != av) + 2 * (v[2] != pr) + 2 * (v[3] != ui) + v[4] + (v[1] == "H")
                + (sum(v[n] != "N" for n in (5, 6, 7) if n != only) if only else len(set(v[5:])) - 1))
    v, parts = min(_vectors(), key=unlike)
    full = "C" if whole_system else "P"
    harm = [{"H": full, "L": "P", "N": "N"}[x] for x in v[5:]]
    c, i, a = (_CIA2[x] for x in harm)
    login = "N" if v[2] == "N" else "S"
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    exploit = (20 * {"N": 1, "A": .646, "L": .395, "P": .395}[v[0]] * (.35 if v[1] == "H" else .61 if v[3] == "R" else .71)
               * {"N": .704, "S": .56}[login])
    base = max(0, round((.6 * impact + .4 * exploit - 1.5) * 1.176, 1)) if impact else 0
    impact, exploit = round(impact, 6), round(exploit, 6)       # not cut at 10, as Rapid7 does
    v2 = ({"P": "L"}.get(v[0], v[0]), "H" if v[1] == "H" else "M" if v[3] == "R" else "L", login, *harm)
    return v, parts, v2, (min(10, base), exploit, impact)


def _cvss(f, whole_system):
    """The CVSS columns of a finding."""
    _, (_, exploit3, _), (_, _, login, *_), (base, exploit, impact) = cvss(f, whole_system)
    return {"cvss_authentication_id": login, "cvss_exploit_score": exploit, "cvss_impact_score": impact,
            "cvss_v2_score": base, "cvss_v2_exploit_score": exploit, "cvss_v2_impact_score": impact,
            "cvss_v3_score": f["cvss"] or "", "cvss_v3_exploit_score": exploit3 if f["cvss"] else ""}


def whole_system(f, dev):
    """Whether the operating system itself is affected, not one application."""
    return bool(f["package"] or f["software"] == "Operating system" or (f["key"] and feed.product(f["key"]).split(":")[1] == "microsoft"))


def _scan_number(when):
    return int((when - scanner._MONDAY) // 3600)


def _os(dev):
    """dim_operating_system for a device."""
    if dev["group"] == "real":
        name = dev["os_name"] or "Unknown"
        kind, maker = "o", "microsoft" if "Windows" in name else "apple" if re.search("mac ?os|ios", name, re.I) \
            else "linux" if "linux" in name.lower() else "unknown"
        product = re.sub(r"[^a-z0-9]+", "_", re.sub(r"^microsoft ", "", name.lower())).strip("_")
        if name.startswith("Windows"):      # the agent leaves out the vendor, Rapid7 does not
            name = f"Microsoft {name}"
    else:
        sw = next(iter(scanner._software(dev)))
        name = dev.get("os_name") or sw["name"]
        kind, maker, product = feed.product(sw["key"]).split(":")[:3]
    windows, mac = "Windows" in name, "macOS" in name
    linux = next((x for x in ("Ubuntu", "CentOS", "Red Hat") if x in name), None)
    version = (re.search(r"\d+(\.\d+)*|XP", name) or [""])[0]
    if linux:
        maker, product = {"Ubuntu": ("canonical", "ubuntu_linux"), "CentOS": ("centos", "centos"),
                          "Red Hat": ("redhat", "enterprise_linux")}[linux]
    out = {"vendor": {"canonical": "Ubuntu", "centos": "CentOS", "redhat": "Red Hat"}.get(maker)
           or scanner._MAKER.get(maker, maker.title()),
           "family": "Windows" if windows else "Mac OS X" if mac else "Linux" if linux or maker == "linux"
           else "Unknown" if maker == "unknown" else "embedded",
           "description": name, "version": version or "Unknown",
           "architecture": "x86_64" if windows or mac or linux else "Unknown",
           "name": re.sub(r"^(Microsoft|Apple) ", "", name),
           "cpe": f"cpe:/{'o' if linux else kind}:{maker}:{product}" + (f":{version}" if linux and version else ""),
           "asset_type": {"server": "Server", "workstation": "Workstation"}.get(dev["group"], "General")}
    if dev["group"] == "real":
        out["asset_type"] = {"SERVER": "Server", "WORKSTATION": "Workstation"}.get(dev["type"], "General")
        out["cpe"] = out["cpe"] if maker != "unknown" else ""
    if dev["group"] == "legacy":
        out["asset_type"] = "Server" if "Server" in name or linux else "Workstation"
    out["system"] = out["vendor"] if out["vendor"] == out["family"] else f"{out['vendor']} {out['family']}"
    return out


def _json(value):
    """As PostgreSQL's json_agg writes it."""
    return json.dumps(value, ensure_ascii=False, separators=(", ", " : ")) if value else ""


_VM = ("00:0c:29", "00:50:56", "00:05:69", "00:15:5d", "08:00:27", "52:54:00", "00:1c:42")      # hypervisors' MAC addresses
_UDP = {53, 67, 69, 123, 161, 500, 1900, 5353}


def _protocol(port):
    return 17 if int(port) in _UDP else 6


def _host_type(dev):
    """(id, description) from dim_host_type."""
    if dev.get("os") == "esxi":
        return 2, "Hypervisor"
    if dev["group"] == "server" or (dev.get("mac") or "").lower().startswith(_VM):
        return 1, "Virtual Machine"
    return (-1, "Unknown") if dev["group"] == "real" else (3, "Bare Metal")


def _files(dev, os_):
    """What a signed-in scan lists on a Windows disk. Nothing for real machines: it is not known."""
    if os_["family"] != "Windows" or dev["group"] == "real":
        return []
    return [{"file_id": _number("file", dev["host"], name), "type": kind, "name": name, "size": size} for kind, name, size in (
        ("Directory", "C:\\Program Files", -1), ("Directory", "C:\\Windows", -1),
        ("File", "C:\\Windows\\System32\\ntoskrnl.exe", 10_000_000 + _number("size", os_["description"]) % 2_000_000))]


def _asset_row(config, dev, when, findings):
    conf, day = scanner._conf(config), dt.datetime.fromtimestamp(when, dt.timezone.utc).date()
    tiers = scanner._tiers(dev, conf)
    signed_in = dev["group"] != "iot" and dev.get("os") not in scanner._NO_LOGIN
    if dev["group"] == "real":          # versions can only be read after signing in
        signed_in = any(f["version"] for f in findings)
    software, services = [], []
    for sw in scanner._software(dev):
        kind, maker, product = feed.product(sw["key"]).split(":")[:3]
        version = (scanner._version(sw, scanner._patch_date(dev, sw, day, tiers, conf))
                   or scan_details.packaged_version(dev, sw["key"]) or "")
        if sw.get("app") and signed_in:
            software.append({"Software_ID": _number("software", sw["key"], version), "Fingerprint_source_ID": 2,
                             "Vendor": scanner._MAKER.get(maker, maker.title()), "Family": product.replace("_", " ").title(), "Name": sw["name"],
                             "Version": version, "Software_class": "Unknown",
                             "Cpe": f"cpe:/{kind}:{maker}:{product}" + (f":{version}" if version else "")})
        if sw.get("port") and int(sw["port"]) not in [s["port"] for s in services]:
            services.append({"service_id": _number("service", sw["port"], bits=9), "protocol": _protocol(sw["port"]), "port": int(sw["port"]),
                             "service_fingerprint_id": _number("fingerprint", sw["key"], version), "certainty": 1.0})
    for d in (scan_details.describe(f, dev) for f in findings if dev["group"] == "real" and f["version"]):
        cpe, seen = d["cpe"], [(s["Name"], s["Version"]) for s in software]
        if (d["name"], d["version"]) not in seen:       # of a real machine only what its findings name is known
            software.append({"Software_ID": _number("software", d["name"], d["version"]), "Fingerprint_source_ID": 2,
                             "Vendor": d["vendor"] or "Unknown", "Family": d["name"], "Name": d["name"], "Version": d["version"],
                             "Software_class": "Unknown", "Cpe": f"cpe:/{cpe}:{d['version']}" if cpe else ""})
    tags = dict(t.split(":", 1) for t in dev["tags"] if ":" in t)
    site = tags.get("site") or ("Internal network" if dev["group"] == "real" else "Columbus")
    number = _number("asset", dev["host"].lower())
    host = dev["host"] if dev["group"] == "real" else dev.get("fqdn") or f"{dev['host'].lower()}.{resolver.internal_domain(config)}"
    host = None if host == dev["ip"] else host
    os_, (type_id, type_name) = _os(dev), _host_type(dev)
    known = os_["description"] != "Unknown"
    row = {f"dim_operating_system.{k}": v for k, v in os_.items()}
    row.update({
        "dim_asset.last_assessed_for_vulnerabilities": _stamp(when + 1500),
        "fact_asset_discovery.last_discovered": _stamp(when + 300),
        "dim_asset.asset_id": number, "dim_asset.host_name": host,
        "dim_asset.host_type_id": type_id, "dim_host_type.description": type_name,
        "ipv4": dev["ip"], "ipv6": "", "dim_asset.mac_address": (dev.get("mac") or "").lower(),      # as PostgreSQL writes them
        "dim_asset.sites": site, "dim_asset.operating_system_id": _number("os", os_["description"], bits=16) if known else -1,
        "fact_asset_scan_operating_system.certainty": 0 if not known else 1 if signed_in else 0.85,
        "dim_tag_asset.tags": _json(([{"Name": "source:logsim", "Type": "CUSTOM"}] if dev["group"] != "real" else []) + [{"Name": site, "Type": "LOCATION"}]
                                    + [{"Name": f"{k}:{v}", "Type": "CUSTOM"} for k, v in tags.items() if v and k != "site"]),
        "dim_asset_mac_address.mac_address": _json([m.lower() for m in dev.get("macs") or [dev.get("mac")] if m]),
        "dim_asset_ip_address.ip_address": _json((dev.get("ips") or [dev["ip"]]) + ([dev["ipv6"]] if dev.get("ipv6") else [])),
        "asset_files": _json(_files(dev, os_) if signed_in else None), "asset_softwares": _json(software), "asset_services": _json(services),
        "dim_scan.finished": _stamp(when + 1800), "dim_scan.status_id": "C", "dim_scan.scan_id": _scan_number(when),
        "dim_scan.started": _stamp(when), "dim_scan.type_id": "S",
        "dim_scan.scan_name": conf.get("scan_name", "Weekly internal network scan"),
        "fact_asset_scan.aggregated_credential_status_id": 4 if signed_in else 1,
        "dim_aggregated_credential_status.aggregated_credential_status_description":
            "All credentials successful" if signed_in else "No credentials supplied",
        "asset hosts": _json([{"source_type_id": "D", "description": "DNS"} if host else {"source_type_id": "-", "description": "N/A"}]
                             + ([{"source_type_id": "N", "description": "NetBIOS"}] if os_["family"] == "Windows" and dev["group"] != "real" else [])),
        "fact_asset_scan.vulnerabilities": len(findings)})
    return row


_SLUG = {"httpd": "apache-httpd", "http_server": "apache-httpd", "tomcat": "apache-tomcat", "chrome": "google-chrome",
         "firefox": "mozilla-firefox"}


def _check(dev, f):
    """(Rapid7's name for the check, its title). Theirs are used where they follow from the CVE;
    the rest have the same form."""
    cve, os_name, d = f["cve"], dev.get("os_name") or "", scan_details.describe(f, dev)
    name = d["name"]
    _, maker, product = d["cpe"].split(":")[:3] if d["cpe"] else ("", "", name)
    if d["update"]:
        slug, name = f"msft-{cve}", "Microsoft Windows" if product.startswith("windows") else name
    elif f["package"] or f["key"] == "linux_kernel":
        distro = "ubuntu" if "Ubuntu" in os_name else "centos_linux" if "CentOS" in os_name else "redhat_linux"
        slug, name = f"{distro}-{cve}", f"{os_name.split(' ')[0] if distro != 'redhat_linux' else 'Red Hat'}: {name}"
    else:
        own = re.sub(r"[^a-z0-9]+", "-", (f"{maker}-{product}" if maker != product else product).lower()).strip("-")
        slug = f"{_SLUG.get(product) or own}-{cve}"
    first = re.split(r"(?<=[^.\d])\. |\n", f["text"].strip())[0].rstrip(". ")
    return slug.lower(), f"{name}: {cve}" + (f": {first}" if first and len(first) <= 110 else "")


def _proof(dev, f):
    """What the check saw. Plain text: the integration's query asks for htmlToText(proof)."""
    d, os_name = scan_details.describe(f, dev), dev.get("os_name") and _os(dev)["description"]
    where = f"Vulnerable OS: {os_name}\n" if os_name else ""
    if d["update"] and not (d["version"] and d["cpe"].startswith("a:")):
        return f"{where}The {d['name']} security update of {scan_details.month(f)} is not installed."
    if f["confidence"] != "Confirmed" or not d["version"]:
        return where + (d["seen"] or f["evidence"])
    product = f"{d['distro'] + ' ' if d['distro'] else ''}{d['name']} {d['version']}"
    if f["port"] and not d["distro"] and not d["path"]:
        return (f"Running {'HTTPS' if int(f['port']) in (443, 8443) else 'TCP'} service on port {f['port']}\n"
                f"Vulnerable version of product found -- {product}")
    return f"{where}Vulnerable software installed: {product}{' (' + d['path'] + ')' if d['path'] else ''}"


def _finding_rows(dev, when, findings):
    out = []
    for f in findings:
        slug, title = _check(dev, f)
        score, pub = f["cvss"], scanner._date(f["pub"])
        added = pub + dt.timedelta(days=1 + _number("added", f["cve"]) % 3)
        d = scan_details.describe(f, dev)
        group = d["vendor"] or d["name"]
        out.append({
            "asset_id": _number("asset", dev["host"].lower()), "vuln_id": _number("check", slug, bits=31),
            "scan_id": _scan_number(when), "date": _stamp(when + 1200),
            "finding_details_json": _json([{
                # 2 confirmed, 3 seen from the version, 9 potential
                "status_id": "9" if f["confidence"] != "Confirmed" else "3" if d["version"] else "2",
                "proof": _proof(dev, f),
                "service_id": _number("service", f["port"], bits=9) if f["port"] else -1,
                "port": int(f["port"]) if f["port"] else -1, "protocol_id": _protocol(f["port"]) if f["port"] else -1}]),
            "vulnerability_name": slug,
            "vulnerability_severity": "Critical" if score >= 7.5 else "Severe" if score >= 3.5 or not score else "Moderate",
            "title": title, "description": f["text"], "date_published": pub, "date_added": added, "date_modified": added,
            "severity_score": max(1, round(score)) if score else 4,
            "riskscore": round(min(1000, score * 60 + (250 if f["kev"] else 90 if f["poc"] else 0)
                                   + (100 if f["ransomware"] else 0)), 2),
            **_cvss(f, whole_system(f, dev)),
            "denial_of_service": "true" if "denial of service" in f["text"].lower() else "false",
            "exploits": int(bool(f["poc"])) + int(bool(f["kev"])), "malware_kits": int(bool(f["ransomware"])),
            "vuln_categories": _json([{"id": _number("category", c, bits=20), "name": c}
                                      for c in [group] + (["CISA KEV"] if f["kev"] else [])]),
            "aggregated_cves": f["cve"]})
    return out


# ── Reports ──────────────────────────────────────────────────────────────────
def read_query(sql):
    """(kind, columns, days back) of a report query, from its own text."""
    kind = ("vulnerability" if "fact_asset_scan_vulnerability_instance" in sql else "asset" if "dim_asset " in sql else None)
    body = re.findall(r"^SELECT\b(.*?)^FROM\b", sql, re.M | re.S)
    if not kind or not body:
        raise ValueError("only the two reports of XSIAM's Rapid7 integration are known here")
    parts, depth, part = [], 0, ""
    for ch in re.sub(r"--[^\n]*", "", body[-1]):
        depth += (ch == "(") - (ch == ")")
        if ch == "," and not depth:
            parts.append(part)
            part = ""
        else:
            part += ch
    columns = []
    for p in parts + [part]:
        alias = re.search(r'\bAS\s+(?:"([^"]+)"|(\w+))\s*$', p)
        columns.append((alias[1] or alias[2]) if alias else p.strip().split(".")[-1].strip('" '))
    days = re.search(r"INTERVAL '(\d+) days?'", sql)
    return kind, columns, int(days[1]) if days else 100


def _text(value):
    """A value as the report writes it: no value is empty, 7.0 is 7."""
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.6f}".rstrip("0").rstrip(".")
    return re.sub(r"[\r\n]+", " ", str(value))


def build(config, kind, columns, days, now=None):
    """The report as CSV text: one line per row, as the integration reads it line by line."""
    now, count, out = time.time() if now is None else now, 0, io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(columns)
    for dev, when, findings in each_scan(config, now, order=lambda x: _number("asset", x[0]["host"].lower())):
        if when < now - days * 86400:
            continue
        rows = [_asset_row(config, dev, when, findings)] if kind == "asset" else \
            sorted(_finding_rows(dev, when, findings), key=lambda r: r["vuln_id"])
        w.writerows([_text(r.get(c)) for c in columns] for r in rows)
        count += len(rows)
    return out.getvalue(), count


def _csv_file(report, instance):
    return _file(os.path.join("rapid7_reports", f"{report}-{instance}.csv"))


def _generate(config, report, instance, r, log):
    path = _csv_file(report, instance)

    def run():
        try:
            real_assets.refresh(config, log)
            text, count = build(config, r["kind"], r["columns"], r["days"])
            _write(path, text)
            scanner_control.note("rapid7", "devices" if r["kind"] == "asset" else "findings", rows=count)
            log(f"[rapid7] {r['kind']} report ready: {count} rows")
        except Exception as exc:
            _failed.add(path)
            scanner_control.note("rapid7", "failed", error=type(exc).__name__)
            log(f"[rapid7] {r['kind']} report failed: {type(exc).__name__}: {exc}")
        finally:
            _running.discard(path)

    with _lock:
        if path in _running:
            return
        _failed.discard(path)
        _running.add(path)
    threading.Thread(target=run, daemon=True, name="rapid7-report").start()


def _remove(report, instance=None):
    """Forget a whole report, or one run of it. The caller holds the lock."""
    reports = _read_json("rapid7_reports.json")
    r = reports.get(report)
    if not r or (instance and int(instance) > r["runs"]):
        return False
    for i in ([instance] if instance else range(1, r["runs"] + 1)):
        try:
            os.remove(_csv_file(report, i))
        except OSError:
            pass
    if not instance:
        del reports[report]
        _write(_file("rapid7_reports.json"), json.dumps(reports))
    return True


# ── HTTP ─────────────────────────────────────────────────────────────────────
class _Handler(BaseHTTPRequestHandler):
    tool = "rapid7"
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "Security Console", ""
    timeout = 60

    def log_message(self, *_):
        pass

    def _send(self, code, body=b"", kind="application/json;charset=UTF-8", **headers):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if code == 401:
            scanner_control.note(self.tool, "refused")
        elif code < 400:                # only answers to a signed-in caller are
            scanner_control.note(self.tool, "asked")
        self.server.log(f"[{self.tool}] {self.client_address[0]} {self.command} {self.path.split('?')[0][:120]} -> {code}")

    def _error(self, code, message, **headers):
        self._send(code, {"status": HTTPStatus(code).name, "message": message, "links": []}, **headers)

    def _where(self, path):
        return f"http://{self.headers.get('Host') or 'localhost'}{path}"

    def _allowed(self):
        user, password = login()
        good = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        return hmac.compare_digest(self.headers.get("Authorization", "").encode(), good.encode())

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= _MAX_BODY:
            self.close_connection = True
            return self._error(413, "Request too large")
        body = self.rfile.read(length)
        if not self._allowed():
            return self._error(401, "Unauthorized", WWW_Authenticate='Basic realm="Security Console"')
        path = self.path.split("?")[0].rstrip("/")
        if (self.command, path) == ("GET", "/api/3/assets"):
            return self._assets()
        if (self.command, path) == ("POST", "/api/3/reports"):
            return self._create(body)
        m = re.fullmatch(r"/api/3/reports/(\d+)(?:/(generate)|/history/(\d+)(/output)?)?", path)
        r = m and _read_json("rapid7_reports.json").get(m[1])
        if not r or (m[3] and not 1 <= int(m[3]) <= r["runs"]):
            return self._error(404, "The resource does not exist or access is prohibited.")
        report, instance = m[1], m[3] and str(int(m[3]))
        if self.command == "DELETE" and not m[2] and not m[4]:
            with _lock:
                _remove(report, instance)
            return self._send(200, {"links": []})
        if self.command == "POST" and m[2]:
            with _lock:
                reports = _read_json("rapid7_reports.json")
                reports[report]["runs"] += 1
                n = reports[report]["runs"]
                _write(_file("rapid7_reports.json"), json.dumps(reports))
            _generate(self.server.config, report, n, r, self.server.log)
            return self._send(201, {"id": n, "links": []})
        if self.command == "GET" and instance:
            return self._output(report, instance) if m[4] else self._status(report, instance, r)
        self._error(405, "Method not allowed")

    def _assets(self):
        want = dict(re.findall(r"\b(page|size)=(\d+)", self.path.partition("?")[2]))
        page, size = int(want.get("page", 0)), min(500, max(1, int(want.get("size", 10))))      # 10 a page, as Rapid7 does
        with _scan_lock:
            devices = scanner.members(self.server.config, "rapid7", time.time())
        found = [{"id": _number("asset", d["host"].lower()), "hostName": d["host"].lower(), "ip": d["ip"],
                  "mac": (d.get("mac") or "").upper(), "os": _os(d)["description"], "assessedForVulnerabilities": True,
                  "links": [{"rel": "self", "href": self._where(f"/api/3/assets/{_number('asset', d['host'].lower())}")}]}
                 for d in devices[page * size:(page + 1) * size]]
        self._send(200, {"resources": found, "links": [],
                         "page": {"number": page, "size": size, "totalPages": -(-len(devices) // size), "totalResources": len(devices)}})

    def _create(self, body):
        try:
            kind, columns, days = read_query(str(json.loads(body)["query"]))
        except (ValueError, KeyError, TypeError) as exc:
            return self._error(400, f"The report could not be created: {exc}")
        with _lock:
            reports = _read_json("rapid7_reports.json")
            for old in [i for i, r in reports.items() if time.time() - r["made"] > _KEEP_REPORT]:
                _remove(old)
            reports = _read_json("rapid7_reports.json")
            new = str(max([int(time.time()) % 10 ** 8] + [int(i) + 1 for i in reports]))
            reports[new] = {"kind": kind, "columns": columns, "days": days, "made": int(time.time()), "runs": 0}
            _write(_file("rapid7_reports.json"), json.dumps(reports))
        where = self._where(f"/api/3/reports/{new}")
        self._send(201, {"id": int(new), "links": [{"href": where, "rel": "Report"}]}, Location=where)

    def _status(self, report, instance, r):
        path = _csv_file(report, instance)
        status = "complete" if os.path.exists(path) else "failed" if path in _failed else "running"
        if status == "running":         # carries on with one that a restart cut short
            _generate(self.server.config, report, instance, r, self.server.log)
        out = {"id": int(instance), "status": status, "links": []}
        if status == "complete":
            made, size = os.path.getmtime(path), os.path.getsize(path)
            out.update(generated=dt.datetime.fromtimestamp(made, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       size={"bytes": size, "formatted": f"{size / 1024:.1f} KB" if size < 1 << 20 else f"{size / (1 << 20):.1f} MB"},
                       uri=self._where(f"/api/3/reports/{report}/history/{instance}/output"))
        self._send(200, out)

    def _output(self, report, instance):
        try:
            with open(_csv_file(report, instance), "rb") as fh:
                data = fh.read()        # closed before it is sent: the integration deletes it right after
        except OSError:
            return self._error(404, "The report is not ready.")
        self._send(200, data, "text/csv;charset=UTF-8")

    def _guarded(self):
        try:
            self._handle()
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as exc:
            self.close_connection = True
            self.server.log(f"[{self.tool}] {self.command} failed: {type(exc).__name__}: {exc}")
            self._error(500, "Internal server error")

    do_GET = do_POST = do_DELETE = _guarded


class _Server(ThreadingHTTPServer):
    allow_reuse_address = False         # on Windows it would let two LogSims share the port
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if not isinstance(exc, (ConnectionError, TimeoutError)):    # an engine just drops idle connections
            self.log(f"[{self.RequestHandlerClass.tool}] {client_address[0]}: {type(exc).__name__}: {exc}")


def start(config, log=print, force=False):
    """Serve in the background when rapid7_server.enabled is set. Returns the server or None."""
    global _server, problem
    conf = _conf(config)
    if not (conf.get("enabled") or force) or _server:
        return _server
    port = int(conf.get("port", PORT))
    try:
        server = _Server((conf.get("listen", "0.0.0.0"), port), _Handler)
    except OSError as exc:
        problem = f"port {port} is in use by another program or not allowed"
        log(f"[rapid7] port {port} not available, console not started: {exc}")
        return None
    server.config, server.log = config, log
    login()
    threading.Thread(target=server.serve_forever, daemon=True, name="rapid7-console").start()
    _server, problem = server, None
    log(f"[rapid7] console listening on port {port}; sign-in details: {_file('rapid7_login.json')}")
    return server


def stop(log=print):
    """Stop listening. A report being written is finished; nothing is lost."""
    global _server, problem
    server, _server, problem = _server, None, None
    if server:
        server.shutdown()
        server.server_close()
        log("[rapid7] stopped listening")


if __name__ == "__main__":
    with open(os.path.join(_ROOT, "config.json"), encoding="utf-8") as _fh:
        _config = json.load(_fh)
    if start(_config, lambda m: print(time.strftime("%H:%M:%S"), m, flush=True), force=True):
        scanner.start_feed_timer(_config)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
