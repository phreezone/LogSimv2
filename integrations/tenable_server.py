"""A stand-in for Tenable Vulnerability Management (Tenable.io), for XSIAM's own Tenable integration.

The integration ("Tenable Vulnerability Management", Fetch assets and vulnerabilities) runs on an XSIAM
engine. Its Server URL is a setting, so it can point here. It asks for two exports:

    GET    /filters/scans/reports                      the Test button
    POST   /assets/export  | /vulns/export             -> {"export_uuid": ...}
    GET    /{kind}/export/{uuid}/status                -> {"status": "FINISHED", "chunks_available": [1, 2]}
    GET    /{kind}/export/{uuid}/chunks/{n}            -> [ ... ]

The fields are those of Tenable's published export format (developer.tenable.com). As there, a field
with no value is left out of a finding, and only open findings are exported unless the request asks
for others: a CVE that was fixed is not in the next export. The integration asks for findings seen
in the last 3 days, so each device shows up after its own weekly scan. software_vulns and ssvc are sent
only when the request asks for them, as at Tenable; the integration does not.

Devices and findings come from the same record as every other scanner of LogSim (modules/vuln_db.py).
This does not replace the import API (integrations/vuln_api.py); they are separate settings.

The two keys exist only here. They are made up on the first start and kept in
state/tenable_login.json; the integration is the only thing that needs them.

    python integrations/tenable_server.py              run by itself, until Ctrl+C
"""
import datetime as dt
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from http import HTTPStatus

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if __name__ == "__main__":
    sys.path[:0] = [_ROOT, os.path.join(_ROOT, "modules")]
from integrations import rapid7_server as r7, real_assets, scan_details, scanner_control  # noqa: E402
from modules import resolver, vuln_feed as feed, vuln_scanner as scanner  # noqa: E402

PORT = 8834                             # a Nessus scanner's port
_KEEP_EXPORT = 86400                    # as Tenable: chunks can be downloaded for 24 hours
_NAMES = uuid.UUID("5b0f6c1e-1d0c-4c1b-9a55-3f3f0a2c7e10")
_NETWORK = "00000000-0000-0000-0000-000000000000"       # Tenable's default network
_lock = threading.RLock()
_running, _failed = set(), set()        # exports being written, or that could not be
_server = None
problem = None                          # why it could not be started


def _conf(config):
    return scanner._conf(config).get("tenable_server") or {}


def _id(*parts):
    """The same UUID for the same thing in every export."""
    return str(uuid.uuid5(_NAMES, "|".join(map(str, parts))))


def _iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ts * 1000) % 1000:03d}Z"


def _day(day):
    return f"{day}T00:00:00Z"


def login():
    """(access key, secret key) the integration signs in with, made up on first use."""
    with _lock:
        d = r7._read_json("tenable_login.json")
        if not (d.get("access_key") and d.get("secret_key")):
            d = {"access_key": secrets.token_hex(32), "secret_key": secrets.token_hex(32)}
            r7._write(r7._file("tenable_login.json"), json.dumps(d, indent=1))
    return d["access_key"], d["secret_key"]


# ── Assets ───────────────────────────────────────────────────────────────────
def _first_seen(dev, when, opened):
    """When the asset was first scanned: the day of its oldest finding, or this scan."""
    days = [k["first_found"] for k in opened.values()]
    return min([when] + [dt.datetime.fromisoformat(d).replace(tzinfo=dt.timezone.utc).timestamp() + when % 86400 for d in days])


def _system_type(dev, family):
    kind = dev.get("kind", "").lower()
    if dev["group"] in ("server", "workstation", "legacy") or family in ("Windows", "Mac OS X", "Linux"):
        return "general-purpose"
    return next((t for word, t in (("camera", "camera"), ("printer", "printer"), ("ups", "power-device"), ("switch", "switch"),
                                   ("router", "router"), ("firewall", "firewall")) if word in kind), "embedded")


def _asset(config, dev, when, findings, opened):
    """One asset of the export (v1 format). Built from the Rapid7 row, so that both tools describe a
    device alike. Every field is there, null or empty when unknown, as Tenable does for assets."""
    row = r7._asset_row(config, dev, when, findings)
    os_, host = row["dim_operating_system.description"], row["dim_asset.host_name"]
    short = (host or "").split(".")[0]
    windows = row["dim_operating_system.family"] == "Windows"
    ips = json.loads(row["dim_asset_ip_address.ip_address"])
    v4, v6 = [i for i in ips if ":" not in i], [i for i in ips if ":" in i]
    macs = json.loads(row["dim_asset_mac_address.mac_address"] or "[]")
    fqdns = [host] if host and "." in host else []
    signed_in = row["fact_asset_scan.aggregated_credential_status_id"] == 4
    first, last = _iso(_first_seen(dev, when, opened)), _iso(when + 1500)
    cpes = [s["Cpe"] for s in json.loads(row["asset_softwares"] or "[]")]
    tags = [(t["Name"].split(":", 1) if ":" in t["Name"] else ("Site", t["Name"])) for t in json.loads(row["dim_tag_asset.tags"] or "[]")]
    worst = max([f["cvss"] for f in findings] or [0])
    acr = 8 if dev["group"] == "server" or dev.get("type") == "SERVER" else 5 if dev["group"] == "workstation" else 4
    exposure = min(1000, round(worst * 60 + acr * 25 + min(150, len(findings))))
    nothing = dict.fromkeys(("azure_vm_id", "azure_resource_id", "gcp_project_id", "gcp_zone", "gcp_instance_id",
                             "aws_ec2_instance_ami_id", "aws_ec2_instance_id", "agent_uuid", "bios_uuid"))
    if signed_in and dev["group"] != "real":        # read after signing in; not known of a real machine
        nothing.update(agent_uuid=_id("tenable-uuid", dev["host"].lower()).replace("-", ""), bios_uuid=_id("bios", dev["host"].lower()))
    cloud = dict.fromkeys(("aws_owner_id", "aws_availability_zone", "aws_region", "aws_vpc_id", "aws_ec2_instance_group_name",
                           "aws_ec2_instance_state_name", "aws_ec2_instance_type", "aws_subnet_id", "aws_ec2_product_code",
                           "aws_ec2_name", "mcafee_epo_guid", "mcafee_epo_agent_guid", "servicenow_sysid", "bigfix_asset_id"))
    return {
        "id": _id("asset", dev["host"].lower()), "has_agent": False, "has_plugin_results": True, "created_at": first,
        "terminated_at": None, "terminated_by": None, "updated_at": last, "deleted_at": None, "deleted_by": None,
        "first_seen": first, "last_seen": last, "first_scan_time": first, "last_scan_time": last,
        "last_authenticated_scan_date": last if signed_in else None, "last_licensed_scan_date": last,
        "last_scan_id": _id("scan", int(when)), "last_schedule_id": f"template-{_id('schedule')}", **nothing,
        "network_id": _NETWORK, "network_name": "Default", **cloud,
        **({"last_authentication_attempt_date": last, "last_authentication_success_date": last} if signed_in else {}),
        "last_authentication_scan_status": "Success" if signed_in else "N/A", "last_scan_target": dev["ip"], "serial_number": None,
        "agent_names": [], "installed_software": cpes, "ipv4s": v4, "ipv6s": v6, "fqdns": fqdns, "mac_addresses": macs,
        "netbios_names": [short.upper()[:15]] if windows and short else [], "operating_systems": [os_] if os_ != "Unknown" else [],
        "system_types": [_system_type(dev, row["dim_operating_system.family"])], "hostnames": [short] if short else [],
        "ssh_fingerprints": [], "qualys_asset_ids": [], "qualys_host_ids": [], "manufacturer_tpm_ids": [],
        "symantec_ep_hardware_keys": [], "sources": [{"name": "NESSUS_SCAN", "first_seen": first, "last_seen": last}],
        "tags": [{"uuid": _id("tag", k, v), "key": k, "value": v, "added_by": _id("user"), "added_at": first} for k, v in tags],
        "network_interfaces": [{"name": "UNKNOWN", "mac_addresses": macs, "ipv4s": v4, "ipv6s": v6, "fqdns": fqdns}],
        "open_ports": [{"port": s["port"], "protocol": "UDP" if s["protocol"] == 17 else "TCP",
                        "service_names": [_service(s["port"])], "first_seen": first, "last_seen": last}
                       for s in json.loads(row["asset_services"] or "[]")],
        "acr_score": str(float(acr)), "exposure_score": str(float(exposure)),
        "ratings": {"acr": {"score": acr}, "aes": {"score": exposure}}}


# ── Findings ─────────────────────────────────────────────────────────────────
_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "www", 123: "ntp", 161: "snmp", 389: "ldap", 443: "www",
             445: "cifs", 554: "rtsp", 636: "ldaps", 1433: "mssql", 1521: "oracle_tnslsnr", 3306: "mysql", 3389: "msrdp",
             5432: "postgresql", 6379: "redis", 8080: "www", 8443: "www", 9100: "jetdirect", 9200: "elasticsearch", 27017: "mongodb"}
_FAMILY_IDS = {"Windows : Microsoft Bulletins": 41}         # the only one of ours that Tenable documents
_LEVEL = (("critical", 4, 9), ("high", 3, 7), ("medium", 2, 4), ("low", 1, 0))
_WORDS3 = ({"N": "Network", "A": "Adjacent Network", "L": "Local", "P": "Physical"}, {"L": "Low", "H": "High"},
           {"H": "High", "L": "Low", "N": "None"})
_WORDS2 = ({"N": "Network", "A": "Adjacent Network", "L": "Local"}, {"L": "Low", "M": "Medium", "H": "High"},
           {"N": "None required", "S": "Single"}, {"C": "Complete", "P": "Partial", "N": "None"})


def _service(port):
    return _SERVICES.get(int(port), "unknown")


def _checks(dev, findings):
    """[(plugin id, finding id, findings, their details)]. As at Tenable one check covers every CVE that the same
    update fixes: a product's new version, or Microsoft's updates of one month. Each Linux distribution has its own
    check for a CVE. Tenable's numbers are not published as a list, so these are LogSim's own, far above its range."""
    groups = {}
    for f in findings:
        d = scan_details.describe(f, dev)
        key = ("microsoft", d["cpe"], f["pub"][:7]) if d["update"] else \
            ("version", d["cpe"] or d["name"], d["fixed"], d["path"]) if d["fixed"] and not d["distro"] else ("cve", f["cve"])
        groups.setdefault(key, []).append((f, d))
    out = []
    for key, both in groups.items():
        both.sort(key=lambda x: (-(x[0]["cvss"] or 0), not x[0]["kev"], x[0]["cve"]))       # the worst one leads
        cves = sorted(f["cve"] for f, _ in both)            # one number always means the same list of CVEs
        d = both[0][1]
        about = ("cve", d["name"], (dev.get("os_name") or "") if d["distro"] else "") if key[0] == "cve" else key[:3]
        number = 400_000_000 + r7._number("plugin", *map(str, about), *cves, bits=28)
        out.append((number, _id("finding", dev["host"].lower(), *map(str, key)), [f for f, _ in both], d))
    return out


def _title(dev, group, d):
    """(plugin name, synopsis, solution)."""
    name, os_name, many = d["name"], dev.get("os_name") or "", len(group) > 1
    cve, count = group[0]["cve"], "multiple vulnerabilities" if many else "a vulnerability"
    if d["update"]:
        when = scan_details.month(group[0])
        return (f"Security Updates for {name} ({when})", f"The {name} installation on the remote host is missing security updates.",
                f"Microsoft has released a set of patches for {name}. Apply the security updates of {when} or later.")
    if d["distro"]:
        return (f"{os_name} : {name} vulnerability ({cve})", "The remote host is missing a security update.",
                f"Update the affected {name} packages.")
    if d["fixed"]:
        return (f"{name} < {d['fixed']} " + ("Multiple Vulnerabilities" if many else f"Vulnerability ({cve})"),
                f"The remote host has {name} installed, which is affected by {count}.",
                d["solution"] or f"Upgrade to {name} version {d['fixed']} or later.")
    first = re.split(r"(?<=[^.\d])\. |\n", group[0]["text"].strip())[0].rstrip(". ")
    return (f"{name} {cve}" + (f": {first}" if first and len(first) <= 110 else ""), f"The remote host is affected by a vulnerability in {name}.",
            d["solution"] or ("Apply the security update from the vendor." if group[0]["package"] else "Contact the vendor for a fixed version."))


def _description(group, d):
    if len(group) == 1:
        return group[0]["text"]
    start = (f"The version of {d['name']} installed on the remote host is prior to {d['fixed']}." if not d["update"]
             else f"The {d['name']} installation on the remote host is missing security updates.")
    out = f"{start} It is, therefore, affected by multiple vulnerabilities:"
    for f in group:
        line = f"\n\n  - {feed._shorten(f['text'], 300)} ({f['cve']})"
        if len(out) + len(line) > 9000:
            return out + "\n\nThe CVE list of this plugin names the others too."
        out += line
    return out


def _output(f, d):
    lines = [(k, v) for k, v in (("Path", d["path"]), ("Installed version", d["version"]), ("Fixed version", d["fixed"])) if v]
    if d["version"] and not (d["distro"] and not d["fixed"]):
        return "\n" + "".join(f"  {k:<18}: {v}\n" for k, v in lines)
    if d["update"]:
        return f"\nThe remote host is missing the {scan_details.month(f)} security update for {d['name']}.\n"
    if d["version"]:
        return f"\n  Package installed : {d['name']} {d['version']}\n  The {d['distro']} security update for {f['cve']} is not installed.\n"
    return f"\n{d['seen'] or f['evidence']}\n"


def _software(group, d):
    """Tenable's software_vulns: which program the finding is about. Left out when no version is known."""
    if not d["version"]:
        return []
    kind, maker, product, *edition = (d["cpe"] or "").split(":") + [""] * (3 if not d["cpe"] else 0)
    out = {"fix_available": bool(d["fixed"] or d["distro"] or d["update"]), "product": d["name"], "version": d["version"],
           "product_type": "Package" if d["distro"] else "Application", "vulnerabilities": [f["cve"] for f in group],
           "potential": group[0]["confidence"] != "Confirmed"}
    if product:
        out["identifier"] = f"cpe:2.3:{kind}:{maker}:{product}:{d['version'].replace(':', chr(92) + ':')}" + ":*" * 7
    if d["path"]:
        out["path"] = d["path"]
    if d["vendor"]:
        out["vendor"] = d["vendor"]
    if re.search("http_server|nginx|tomcat|weblogic", product):
        out["categories"] = ["WEB"]
    if d["fixed"]:
        out["fixes"] = [{"fix_type": "version", "value": d["fixed"]}]
    if out["potential"]:
        out["potential_reasons"] = ["Low Fidelity"]
    return [out]


def _temporal(base, exploit, fixed, v3):
    """(score, vector) of the CVSS temporal metrics."""
    names = ("Unproven", "Proof-of-Concept", "Functional", "High")
    e = (((.91, .94, .97, 1), "UPFH") if v3 else ((.85, .9, .95, 1), ("U", "POC", "F", "H")))
    rl = (.95 if v3 else .87) if fixed else 1
    score = base * e[0][exploit] * rl
    score = -(-round(score * 10, 4) // 1) / 10 if v3 else round(score, 1)
    level = ("O" if v3 else "OF") if fixed else "X" if v3 else "ND"
    return score, {"exploitability": names[exploit], "remediation_level": "Official Fix" if fixed else "Not Defined",
                   "report_confidence": "Confirmed", "raw": f"E:{e[1][exploit]}/RL:{level}/RC:C"}


def _plugin(dev, number, group, d):
    """The check behind a finding. The scores are those of its worst CVE, as at Tenable."""
    f, os_name = group[0], dev.get("os_name") or ""
    kev, poc = next((x["kev"] for x in group if x["kev"]), ""), any(x["poc"] for x in group)
    f = dict(f, kev=kev, poc=poc, ransomware=any(x["ransomware"] for x in group))
    cve = f["cve"]
    v3, (_, _, impact), v2, (base2, _, _) = r7.cvss(f, r7.whole_system(f, dev))
    product = d["cpe"].split(":")[2] if d["cpe"] else ""
    family = "Windows : Microsoft Bulletins" if d["update"] else \
        f"{d['distro']} Local Security Checks" if d["distro"] else \
        "Databases" if re.search("sql|database_server|redis|mongo", product) else \
        "Web Servers" if re.search("http|tomcat|nginx|iis", product) else "Windows" if "Windows" in os_name and d["version"] else "Misc."
    fixed = bool(d["fixed"] or d["distro"] or d["update"] or f["package"])
    exploit = 3 if f["kev"] else 1 if f["poc"] else 0
    pub, base3 = f["pub"], f["cvss"]
    age = (dt.date.today() - scanner._date(pub)).days
    low, high = next(((a, b) for a, b in ((0, 7), (7, 30), (30, 60), (60, 180), (180, 365), (365, 730)) if age <= b), (731, None))
    name, synopsis, solution = _title(dev, group, d)
    maturity = ("UNPROVEN", "PROOF_OF_CONCEPT", "FUNCTIONAL", "HIGH")[exploit]
    vpr = round(min(10, 8.9 + (base3 or 5) / 10 if f["kev"] else (base3 or 5) * (.8 if f["poc"] else .6)), 1)
    heat = "HIGH" if f["kev"] else "LOW" if f["poc"] else "VERY_LOW"
    published = str(scanner._date(max(x["pub"] for x in group)) + dt.timedelta(days=1 + r7._number("plugin", cve) % 3))
    level = next(w for w, _, at in _LEVEL if (base3 or 5) >= at)
    out = {
        "checks_for_default_account": False, "checks_for_malware": False,
        "cpe": [f"cpe:/{d['cpe']}"] if d["cpe"] else [], "cve": [x["cve"] for x in group], "cvss_base_score": base2,
        "cvss_vector": dict(zip(("access_vector", "access_complexity", "authentication"), (w[x] for w, x in zip(_WORDS2, v2))),
                            **{f"{k}_impact": _WORDS2[3][x] for k, x in zip(("confidentiality", "integrity", "availability"), v2[3:])},
                            raw="/".join(f"{k}:{x}" for k, x in zip(("AV", "AC", "Au", "C", "I", "A"), v2))),
        "description": _description(group, d), "exploit_available": exploit > 0, "exploit_framework_canvas": False, "exploit_framework_core": False,
        "exploit_framework_d2_elliot": False, "exploit_framework_exploithub": False, "exploit_framework_metasploit": False,
        "exploitability_ease": "Exploits are available" if exploit else "No known exploits are available",
        "exploited_by_malware": bool(f["ransomware"]), "exploited_by_nessus": False, "family": family,
        "family_id": _FAMILY_IDS.get(family) or 1000 + r7._number("family", family, bits=16), "has_patch": fixed, "id": number, "in_the_news": bool(f["kev"]),
        "name": name, "modification_date": _day(published),
        "publication_date": _day(published), "risk_factor": level, "see_also": [("https://msrc.microsoft.com/update-guide/vulnerability/" if d["update"] else "https://nvd.nist.gov/vuln/detail/") + x["cve"]
                                                  for x in group[:20]],
        "solution": solution, "synopsis": synopsis,
        "type": "remote" if f["port"] else "local", "unsupported_by_vendor": dev["group"] == "legacy", "version": "1.2",
        "vuln_publication_date": _day(pub), "has_workaround": False,
        "xrefs": [{"type": "CVE", "id": x["cve"][4:]} for x in group],
        "vpr": {"score": vpr, "updated": _day(published), "cve_id": cve, "vpr_severity": next(w for w, _, at in _LEVEL if vpr >= at).upper(),
                "exploit_code_maturity": maturity, "on_cisa_kev": bool(f["kev"]), "malware_observations_intensity_last_30": heat,
                "in_the_news_intensity_last_30": heat,
                "drivers": {"age_of_vuln": {"lower_bound": low, **({"upper_bound": high} if high else {})},
                            "exploit_code_maturity": maturity, "cvss_impact_score_predicted": not base3, "cvss3_impact_score": round(impact, 1),
                            "threat_intensity_last28": heat, "threat_sources_last28": ["No recorded events"], "product_coverage": "LOW"}},
        "ssvc": [{"driver_cve": cve, "exploitation": "active" if kev else "poc" if poc else "none",
                  "automatable": v3[0] == "N" and v3[2] == "N" and v3[3] == "N", "technical_impact": "total" if v3[5:] == ("H",) * 3 else "partial"}]}
    out["cvss_temporal_score"], out["cvss_temporal_vector"] = _temporal(base2, exploit, fixed, False)
    if fixed:
        out["patch_publication_date"], out["vendor_unpatched"] = _day(pub), False       # else it is not known
    for day in sorted({str(x["kev"]) for x in group if re.fullmatch(r"\d{4}-\d\d-\d\d", str(x["kev"]))}):
        out["xrefs"].append({"type": "CISA-KNOWN-EXPLOITED", "id": day.replace("-", "/")})
    if f.get("epss") is not None:       # known for real machines only; Tenable gives it in percent
        out["epss_score"] = round(float(f["epss"]) * 100, 3)
    if base3:
        out["cvss3_base_score"] = base3
        out["cvss3_vector"] = {"access_vector": _WORDS3[0][v3[0]], "access_complexity": _WORDS3[1][v3[1]],
                               **{f"{k}_impact": _WORDS3[2][x] for k, x in zip(("confidentiality", "integrity", "availability"), v3[5:])},
                               "raw": f"AV:{v3[0]}/AC:{v3[1]}/PR:{v3[2]}/UI:{v3[3]}/S:{'C' if v3[4] else 'U'}/C:{v3[5]}/I:{v3[6]}/A:{v3[7]}"}
        out["cvss3_temporal_score"], out["cvss3_temporal_vector"] = _temporal(base3, exploit, fixed, True)
    return out


def _findings(asset, dev, when, findings, opened, want, domain=None):
    """The findings of one asset, as in the vulnerability export."""
    who = {"device_type": asset["system_types"][0], "uuid": asset["id"], "ipv4": dev["ip"], "network_id": _NETWORK, "tracked": True,
           "fqdn": (asset["fqdns"] or [None])[0], "hostname": (asset["hostnames"] or [dev["ip"]])[0],
           "ipv6": (asset["ipv6s"] or [None])[0], "mac_address": (asset["mac_addresses"] or [None])[0],
           "netbios_name": (asset["netbios_names"] or [None])[0], "bios_uuid": asset["bios_uuid"],
           "netbios_workgroup": domain if asset["netbios_names"] and dev["group"] != "real" else None, "operating_system": asset["operating_systems"],
           "last_authenticated_results": asset["last_authenticated_scan_date"],
           "last_unauthenticated_results": None if asset["last_authenticated_scan_date"] else asset["last_seen"]}
    who = {k: v for k, v in who.items() if v not in (None, [])}
    out = []
    for plugin, finding, group, d in _checks(dev, findings):
        f = group[0]
        level, number = next((w, n) for w, n, at in _LEVEL if (f["cvss"] or 5) >= at)
        first = min(opened[x["cve"]]["first_found"] for x in group)
        since = dt.datetime.fromisoformat(first).replace(tzinfo=dt.timezone.utc).timestamp() + (when + 1200) % 86400
        port = int(f["port"] or 0)
        software = _software(group, d) if want.get("include_software_vulns") is True else []
        about = _plugin(dev, plugin, group, d)
        if "cve.ssvc" not in (want.get("properties") or []):
            del about["ssvc"]
        out.append({
            "asset": who, "output": _output(f, d), "plugin": about,
            "port": {"port": port, "protocol": "UDP" if port and r7._protocol(port) == 17 else "TCP",
                     **({"service": _service(port)} if port else {})},
            "scan": {"schedule_uuid": asset["last_schedule_id"], "started_at": _iso(when), "last_scan_target": dev["ip"],
                     "uuid": asset["last_scan_id"]},
            "severity": level, "severity_id": number, "severity_default_id": number, "severity_modification_type": "NONE",
            "first_found": _iso(min(since, when + 1200)), "last_found": _iso(when + 1200), "state": "OPEN",
            "indexed": _iso(when + 1800), "source": "NESSUS", "finding_id": finding,
            **({"software_vulns": software} if software else {})})
    return out


# ── Exports ──────────────────────────────────────────────────────────────────
def build(config, kind, body, now=None):
    """The chunks of an export: a list of lists."""
    return list(_chunks(config, kind, body, now))


def _chunks(config, kind, body, now=None):
    """The same, one chunk at a time."""
    want = body.get("filters") or {}
    since = float(want.get("last_found" if kind == "vulns" else "updated_at") or 0)
    states = {str(s).upper() for s in want.get("state") or ("OPEN", "REOPENED")}
    size, rows, assets = max(1, int(body.get("num_assets" if kind == "vulns" else "chunk_size") or 50)), [], 0
    for dev, when, findings in r7.each_scan(config, now, "tenable"):
        opened = {f["cve"]: f for f in findings}
        asset = _asset(config, dev, when, findings, opened)
        if kind == "assets" and when + 1500 >= since:
            rows.append(asset)
        elif kind == "vulns" and when + 1200 >= since and "OPEN" in states and findings:
            rows += _findings(asset, dev, when, findings, opened, body, resolver.internal_domain(config).split(".")[0].upper())
        else:
            continue
        assets += 1
        if assets == size:
            yield rows
            rows, assets = [], 0
    if rows:
        yield rows


def _chunk_file(export, n):
    return r7._file(os.path.join("tenable_exports", f"{export}-{int(n)}.json"))


def _update(change):
    """Change the list of exports in one step; the ones past their time go."""
    with _lock:
        exports = r7._read_json("tenable_exports.json")
        for old in [i for i, e in exports.items() if time.time() - e["made"] > _KEEP_EXPORT]:
            for n in range(1, (exports.pop(old)["chunks"] or 0) + 1):
                try:
                    os.remove(_chunk_file(old, n))
                except OSError:
                    pass
        out = change(exports)
        r7._write(r7._file("tenable_exports.json"), json.dumps(exports))
    return out


def _export(config, export, e, log):
    def run():
        try:
            real_assets.refresh(config, log)
            n = count = 0
            for n, rows in enumerate(_chunks(config, e["kind"], e["body"]), 1):
                r7._write(_chunk_file(export, n), json.dumps(rows))
                count += len(rows)
            _update(lambda all_: all_[export].update(chunks=n))
            scanner_control.note("tenable", "devices" if e["kind"] == "assets" else "findings", rows=count)
            log(f"[tenable] {e['kind']} export ready: {count} rows in {n} chunks")
        except Exception as exc:
            _failed.add(export)
            scanner_control.note("tenable", "failed", error=type(exc).__name__)
            log(f"[tenable] {e['kind']} export failed: {type(exc).__name__}: {exc}")
        finally:
            _running.discard(export)

    with _lock:
        if export in _running or export in _failed:
            return
        _running.add(export)
    threading.Thread(target=run, daemon=True, name="tenable-export").start()


# ── HTTP ─────────────────────────────────────────────────────────────────────
class _Handler(r7._Handler):
    tool = "tenable"
    server_version = "tenable.io"

    def _error(self, code, message, **headers):
        self._send(code, {"statusCode": code, "error": HTTPStatus(code).phrase, "message": message}, **headers)

    def _allowed(self):
        given = dict(p.strip().split("=", 1) for p in self.headers.get("X-ApiKeys", "").split(";") if "=" in p)
        return all([hmac.compare_digest(given.get(k, "").encode(), v.encode()) for k, v in zip(("accessKey", "secretKey"), login())])

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= r7._MAX_BODY:
            self.close_connection = True
            return self._error(413, "Request too large")
        body = self.rfile.read(length)
        if not self._allowed():
            return self._error(401, "Invalid credentials.")
        path = re.sub("/+", "/", self.path.split("?")[0]).rstrip("/")
        if (self.command, path) == ("GET", "/filters/scans/reports"):
            return self._send(200, {"filters": [{"name": "plugin.id", "readable_name": "Plugin ID", "operators": ["eq", "neq"],
                                                 "control": {"type": "entry", "regex": "^[0-9]+$"}}]})
        m = re.fullmatch(r"/(assets|vulns)/export(?:/([0-9a-f-]{36})/(?:(status)|chunks/(\d+)))?", path)
        if not m or (self.command != ("GET" if m[2] else "POST")):
            return self._error(404, "Not Found")
        if not m[2]:
            return self._create(m[1], body)
        e = r7._read_json("tenable_exports.json").get(m[2])
        if not e or e["kind"] != m[1] or time.time() - e["made"] > _KEEP_EXPORT:
            return self._error(404, "Export expired or not found")
        if m[3]:
            return self._status(m[2], e)
        try:
            with open(_chunk_file(m[2], m[4]), "rb") as fh:
                data = fh.read()
        except OSError:
            return self._error(404, "Chunk not found")
        self._send(200, data, "application/octet-stream" if m[1] == "vulns" else "application/json")

    def _create(self, kind, body):
        try:
            body = json.loads(body or b"{}")
            want = body.get("filters") or {}
            float(want.get("last_found") or 0), float(want.get("updated_at") or 0)
            int(body.get("num_assets") or 0), int(body.get("chunk_size") or 0)
        except (ValueError, TypeError, AttributeError):
            return self._error(400, "Invalid export request")
        new = str(uuid.uuid4())
        e = {"kind": kind, "body": body, "made": time.time(), "chunks": None}
        _update(lambda all_: all_.update({new: e}))
        _export(self.server.config, new, e, self.server.log)
        self._send(200, {"export_uuid": new})

    def _status(self, export, e):
        done = e["chunks"] is not None
        if not done:                    # carries on with one that a restart cut short
            _export(self.server.config, export, e, self.server.log)
        ready = list(range(1, (e["chunks"] or 0) + 1))
        out = {"status": "FINISHED" if done else "ERROR" if export in _failed else "PROCESSING", "chunks_available": ready}
        if e["kind"] == "assets":       # Tenable says no more than this about an asset export
            return self._send(200, out)
        self._send(200, {"uuid": export, **out, "chunks_failed": [], "chunks_cancelled": [], "total_chunks": len(ready),
                         "chunks_available_count": len(ready), "empty_chunks_count": 0, "finished_chunks": len(ready),
                         "filters": e["body"].get("filters") or {},
                         "num_assets_per_chunk": int(e["body"].get("num_assets") or 50), "created": int(e["made"] * 1000)})


def start(config, log=print, force=False):
    """Serve in the background when tenable_server.enabled is set. Returns the server or None."""
    global _server, problem
    conf = _conf(config)
    if not (conf.get("enabled") or force) or _server:
        return _server
    port = int(conf.get("port", PORT))
    try:
        server = r7._Server((conf.get("listen", "0.0.0.0"), port), _Handler)
    except OSError as exc:
        problem = f"port {port} is in use by another program or not allowed"
        log(f"[tenable] port {port} not available, server not started: {exc}")
        return None
    server.config, server.log = config, log
    login()
    threading.Thread(target=server.serve_forever, daemon=True, name="tenable-server").start()
    _server, problem = server, None
    log(f"[tenable] server listening on port {port}; keys: {r7._file('tenable_login.json')}")
    return server


def stop(log=print):
    """Stop listening. A report being written is finished; nothing is lost."""
    global _server, problem
    server, _server, problem = _server, None, None
    if server:
        server.shutdown()
        server.server_close()
        log("[tenable] stopped listening")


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
