"""Vulnerability scanner: what the company's weekly scan finds on its servers, workstations,
IoT devices and forgotten old machines, sent to XSIAM as vulnerability findings.

It produces scan results, not logs, and sends them through the Vulnerability Ingest API
(integrations/vuln_api.py), the only route that creates findings in `findings` / `uvm_findings`.

Nothing here is a fixed list of findings. A scan is computed from three moving parts:

  the estate      the devices LogSim already simulates (user_profiles, server_roles, domain
                  controllers, linux_auth hosts, the Infoblox camera and badge-reader fleet) plus
                  the equipment and old machines listed in vulnerability_scanner_config
  patch age       how far behind each device is TODAY. Every device belongs to a patch tier and
                  sweeps through that tier's range: it falls further behind day by day, is
                  patched, and starts again. Some also rush out a fix when a CVE is found to be
                  exploited. Systems past end of support stop at that date.
  the CVE feed    modules/vuln_feed.py, which picks up NVD and CISA KEV changes daily on its own
                  timer (start_feed_timer, called when LogSim starts)

The installed version of each program is the newest fixed release available when the device was
last patched, and the findings are the CVEs published since that still affect that version. So a
CVE published tomorrow appears in the next scan, and goes away on each device as it is patched.
A CVE leaves a device's results only because it was fixed there, never to make room for another:
report_share decides per CVE, once and for all, whether the scanner has a check for it.

Runs on demand (the dashboard's Fire panel) and, with schedule.enabled, as several small scans a
day that reach every device once a week. It takes no part in the threat rotation.
"""
import datetime as dt
import functools
import hashlib
import json
import os
import re
import threading
import time

try:
    from modules import vuln_feed as feed
    from modules import resolver, vuln_db
    from integrations import real_assets, scanner_control
    from modules.session_utils import _sticky_ip, host_mac
except ImportError:  # run from inside modules/
    import vuln_feed as feed
    import resolver
    import vuln_db
    from integrations import real_assets, scanner_control
    from session_utils import _sticky_ip, host_mac

NAME = "Vulnerability Scanner"
DESCRIPTION = ("Simulated vulnerability scan of servers, workstations, IoT and out-of-support "
               "systems, using the current CVE lists. Creates XSIAM vulnerability findings.")
CONFIG_KEY = "vulnerability_scanner_config"
NATIVE_TRANSPORT = "vuln_api"
THREAT_ROTATION = False
XSIAM_VENDOR, XSIAM_PRODUCT = "GREENBONE", "OpenVAS"     # one XSIAM has no integration of its own for

last_threat_event_time = 0

SCANS = {
    "scan_sample":       "one device of each kind",
    "scan_servers":      "servers",
    "scan_workstations": "workstations",
    "scan_iot":          "IoT and office equipment",
    "scan_legacy":       "out-of-support systems",
    "scan_real":         "real assets that Cortex scanners report on too",
    "scan_full":         "every scanned device",
}
_GROUP = {"scan_servers": "server", "scan_workstations": "workstation", "scan_iot": "iot",
          "scan_legacy": "legacy", "scan_real": "real"}

DEFAULT_TIERS = [
    {"name": "current", "share": 0.20, "days_behind": [0, 30]},
    {"name": "1-2 months behind", "share": 0.40, "days_behind": [31, 75]},
    {"name": "3-6 months behind", "share": 0.25, "days_behind": [90, 190]},
    {"name": "over 6 months behind", "share": 0.15, "days_behind": [195, 420]},
]

# Firmware is updated by hand, if at all.
DEFAULT_IOT_TIERS = [
    {"name": "maintained", "share": 0.15, "days_behind": [0, 180]},
    {"name": "1-2 years behind", "share": 0.35, "days_behind": [365, 730]},
    {"name": "4-9 years behind", "share": 0.50, "days_behind": [1460, 3285]},
]

# Windows, browsers, Office, macOS and the like get hundreds of CVEs a month. On current machines a
# scan reports this share of them by severity, plus every exploited one and those picked from each
# daily sync. Every CVE of other software is reported, and old machines are reported in full:
# years of missed patches.
_HIGH_VOLUME = re.compile(r"^(windows_|macos|linux_kernel|chrome|firefox|office_365|acrobat_reader)")
DEFAULT_REPORT_SHARE = {
    "server": {"critical": 0.15, "high": 0.08, "medium": 0.08, "low": 0.15},
    "workstation": {"critical": 0.04, "high": 0.015, "medium": 0.015, "low": 0.04},
}

# How likely a device in each patch tier is to rush out a fix for a CVE known to be exploited,
# 3 to 21 days after it became known, instead of waiting for its usual turn.
DEFAULT_URGENT_SHARE = {"current": 0.8, "1-2 months behind": 0.1, "3-6 months behind": 0.03}

# Machines restored from an old image or given an old installer: each week a few that were patched
# have a critical, exploited CVE again, until someone notices and updates them.
DEFAULT_RESTORED = {"per_week": 7, "days": [14, 45]}
_IMAGE_YEARS = 3                        # how old such an image can be

# End of support: no fix after this date reaches a machine without a paid extension.
END_OF_SUPPORT = {
    "windows_xp": "2014-04-08", "windows_server_2003": "2015-07-14", "windows_7": "2020-01-14",
    "windows_server_2008_r2": "2020-01-14", "windows_server_2012_r2": "2023-10-10",
    "windows_10_22h2": "2025-10-14", "windows_server_2016": "2027-01-12",
    "windows_server_2019": "2029-01-09", "sql_server_2012": "2022-07-12",
    "sql_server_2016": "2026-07-14", "exchange_2019": "2025-10-14", "sharepoint_2019": "2026-07-14",
}

OS_NAME = {
    "windows_xp": "Microsoft Windows XP Professional Service Pack 3",
    "windows_7": "Microsoft Windows 7 Professional Service Pack 1",
    "windows_10_22h2": "Microsoft Windows 10 Pro 22H2",
    "windows_server_2003": "Microsoft Windows Server 2003 R2 Standard Service Pack 2",
    "windows_server_2008_r2": "Microsoft Windows Server 2008 R2 Standard Service Pack 1",
    "windows_server_2012_r2": "Microsoft Windows Server 2012 R2 Standard",
    "windows_server_2016": "Microsoft Windows Server 2016 Standard",
    "windows_server_2019": "Microsoft Windows Server 2019 Standard",
    "windows_server_2022": "Microsoft Windows Server 2022 Standard",
    "windows_server_2025": "Microsoft Windows Server 2025 Standard",
}


def _app(key, name, port=None, **kw):
    """Installed software. branch: release line it stays on; version: pinned, never updated;
    package: fixes arrive without a new version number, as in Linux distribution packages and
    Oracle's quarterly patches, so the patch date decides."""
    return dict(key=key, name=name, port=port, **kw)


# Desktop software by OS family; share is the fraction of machines that have it.
DESKTOP_APPS = {
    "Windows": [(_app("chrome", "Google Chrome"), 0.85), (_app("office_365", "Microsoft 365 Apps"), 0.95),
                (_app("acrobat_reader", "Adobe Acrobat Reader"), 0.60), (_app("firefox", "Mozilla Firefox"), 0.25),
                (_app("seven_zip", "7-Zip"), 0.45), (_app("winrar", "WinRAR"), 0.12),
                (_app("zoom", "Zoom Workplace"), 0.40)],
    "macOS": [(_app("chrome", "Google Chrome"), 0.80), (_app("firefox", "Mozilla Firefox"), 0.20),
              (_app("acrobat_reader", "Adobe Acrobat Reader"), 0.35), (_app("zoom", "Zoom Workplace"), 0.45)],
    "Ubuntu": [(_app("firefox", "Mozilla Firefox"), 0.90), (_app("chrome", "Google Chrome"), 0.45)],
}
_LINUX_BASE = [_app("openssh", "OpenSSH server", 22, package=True), _app("openssl", "OpenSSL", package=True),
               _app("sudo", "sudo", package=True), _app("polkit", "polkit", package=True), _app("glibc", "GNU C Library", package=True)]

# Application stacks by server role. A role with several stacks deals them out by host name, so
# the application servers are not twenty copies of one machine.
APP_STACKS = {
    "sql": [[_app("sql_server_2022", "Microsoft SQL Server 2022", 1433)],
            [_app("sql_server_2019", "Microsoft SQL Server 2019", 1433)],
            [_app("sql_server_2016", "Microsoft SQL Server 2016 SP3", 1433)],
            [_app("oracle_database", "Oracle Database 19c", 1521, version="19c", package=True)],
            [_app("mysql", "MySQL Server 8.0", 3306, branch="8.0")]],
    "app": [[_app("tomcat", "Apache Tomcat 9", 8080, branch="9.0"), _app("spring_framework", "Spring Framework 5.3", 8080, branch="5.3")],
            [_app("weblogic", "Oracle WebLogic Server", 7001, version="12.2.1.4.0", package=True)],
            [_app("tomcat", "Apache Tomcat 10.1", 8080, branch="10.1"), _app("struts", "Apache Struts 2", 8080, branch="2.5")],
            [_app("activemq", "Apache ActiveMQ", 61616, branch="5.18"), _app("redis", "Redis", 6379, branch="7.2")],
            [_app("tomcat", "Apache Tomcat 9", 8443, branch="9.0"), _app("log4j", "Apache Log4j", 8443, version="2.14.1")],
            [_app("mongodb", "MongoDB 7.0", 27017, branch="7.0")],
            [_app("teamcity", "JetBrains TeamCity", 8111)]],
    "web": [[_app("apache_httpd", "Apache HTTP Server 2.4", 443, branch="2.4"), _app("php", "PHP 8.2", 443, branch="8.2")],
            [_app("nginx", "nginx", 443)]],
    "exchange": [[_app("exchange_2019", "Microsoft Exchange Server 2019", 443)]],
    "sharepoint": [[_app("sharepoint_2019", "Microsoft SharePoint Server 2019", 443)]],
    "backup": [[_app("veeam", "Veeam Backup & Replication 12", 9392, branch="12")]],
    # Linux roles
    "linux_web": [[_app("apache_httpd", "Apache HTTP Server 2.4", 443, package=True), _app("php", "PHP 8.1", 443, package=True)]],
    "linux_app": [[_app("tomcat", "Apache Tomcat 9", 8080, branch="9.0"), _app("spring_framework", "Spring Framework 5.3", 8080, branch="5.3")],
                  [_app("tomcat", "Apache Tomcat 10.1", 8080, branch="10.1"), _app("redis", "Redis", 6379, branch="7.2")]],
    "linux_db": [[_app("postgresql", "PostgreSQL 14", 5432, branch="14")]],
    "linux_ci": [[_app("jenkins", "Jenkins", 8080)]],
    "linux_scm": [[_app("bitbucket", "Atlassian Bitbucket Data Center 9.4", 7990, branch="9.4")]],
    "linux_monitoring": [[_app("grafana", "Grafana", 3000)]],
    "linux_log": [[_app("elasticsearch", "Elasticsearch 8", 9200, branch="8")]],
}
_ROLE = [(r"^sql", "sql"), (r"^app", "app"), (r"^web", "web"), (r"^exch", "exchange"),
         (r"^(sharepoint|sp\d)", "sharepoint"), (r"^backup", "backup")]
_IOT_KIND = {"axis-cam": ("Axis P3245-V network camera", "axis_os", 80),
             "hik-cam": ("Hikvision DS-2CD2143G2-IU network camera", "hikvision_camera", 80),
             "hid-reader": ("LenelS2 LNL-X2220 (HID Mercury) door controller", "door_controller", 443)}
_KERNEL = {"ubuntu 22.04": "5.15.0", "ubuntu 24.04": "6.8.0", "rhel 9": "5.14.0"}
_ALIASES = {"fileserver"}               # a second name for fs01
_NOT_SCANNED = {"rootca01"}             # offline root CA
_VCENTER = re.compile(r"^vcenter")

# Makers as they write their own names; the feed has them in CPE form ("schneider-electric").
_MAKER = {"apache": "Apache Software Foundation", "apple": "Apple", "atlassian": "Atlassian", "axis": "Axis Communications", "carrier": "LenelS2",
          "cisco": "Cisco", "elastic": "Elastic", "f5": "F5", "google": "Google",
          "grafana": "Grafana Labs", "hikvision": "Hikvision", "hp": "HP", "jenkins": "Jenkins", "jetbrains": "JetBrains",
          "microsoft": "Microsoft", "mongodb": "MongoDB", "oracle": "Oracle", "php": "PHP Group", "poly": "Poly",
          "postgresql": "PostgreSQL Global Development Group", "redis": "Redis", "schneider-electric": "Schneider Electric",
          "tridium": "Tridium", "veeam": "Veeam", "vmware": "VMware"}
# What the office equipment runs, as opposed to its model.
_IOT_OS = {"axis_os": "AXIS OS", "hikvision_camera": "Hikvision camera firmware", "hp_laserjet": "HP FutureSmart 5",
           "cisco_ip_phone": "Cisco IP Phone 8800 Series firmware", "poly_studio": "Poly VideoOS",
           "apc_nmc": "APC Operating System (AOS)", "niagara": "Niagara 4", "door_controller": "LenelS2 controller firmware"}
# IEEE prefixes of the network cards in the office equipment listed in iot_devices.
_IOT_OUI = {"hp_laserjet": "3c:d9:2b", "cisco_ip_phone": "64:9e:f3", "poly_studio": "64:16:7f",
            "apc_nmc": "00:c0:b7", "niagara": "00:01:f0"}
# Too old for the scanner to sign in to: it can only judge them from the network.
_NO_LOGIN = {"windows_xp", "windows_server_2003"}

_state_lock = threading.Lock()
_STATE_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "state",
                           "vuln_scanner.json")


# ── Small helpers ────────────────────────────────────────────────────────────
def _conf(config):
    """The module's settings, with the scanners chosen in the dashboard put over them."""
    return scanner_control.applied((config or {}).get(CONFIG_KEY) or {})


def _unit(*parts):
    """A stable number in [0, 1) for a device and a purpose."""
    h = hashlib.sha256("|".join(str(p) for p in parts).encode()).digest()
    return int.from_bytes(h[:8], "big") / 2 ** 64


def _mac(oui, host):
    n = int(_unit("mac", host) * 2 ** 24)
    return f"{oui}:{n >> 16:02x}:{n >> 8 & 255:02x}:{n & 255:02x}"


def _date(s):
    return dt.date.fromisoformat(str(s)[:10])


def patch_age(host, today, tiers=None, what="os"):
    """(days behind, tier name) for one device today: a sawtooth through its tier's range."""
    tiers = tiers or DEFAULT_TIERS
    x = _unit("tier", host) * sum(t["share"] for t in tiers)
    for tier in tiers:
        x -= tier["share"]
        if x < 0:
            break
    lo, hi = tier["days_behind"]
    span = max(1, hi - lo)
    return lo + (today.toordinal() + int(_unit("phase", host, what) * span)) % span, tier["name"]


# ── The estate ───────────────────────────────────────────────────────────────
_dealt = (None, None)


def _device_ips(config):
    """Every user device's reserved address, as session_utils.build_session_context deals them."""
    global _dealt
    used, out = set(), {}
    profiles = config.get("user_profiles") or {}
    if _dealt[0] is profiles:           # a second's work for thousands of users, and always the same
        return _dealt[1]
    for user in sorted(profiles):
        for d in (profiles[user] or {}).get("devices", []):
            if d.get("subnet"):
                key = f"{user}|{d.get('device_id') or d.get('hostname') or d.get('type')}"
                out[d.get("hostname")] = _sticky_ip(d["subnet"], key, used)
    _dealt = (profiles, out)
    return out


def _windows_11_lag(host):
    return 60 + int(_unit("w11", host) * 540)


def _client_ipv6(ip, mac):
    """The IPv6 address a client's DNS queries come from in the Infoblox logs, or None."""
    try:
        try:
            from modules import infoblox_dns as ib
        except ImportError:
            import infoblox_dns as ib
        return ib._client_ipv6(ip, mac) if ip else None
    except Exception:
        return None


def _linux_mac(host):
    """The network card a Linux server's own firewall log names."""
    try:
        try:
            from modules import linux_auth
        except ImportError:
            import linux_auth
        return linux_auth._mac(host)
    except Exception:
        return host_mac(host, "server")


def _workstations(config, conf, today):
    """The scanned share of the work laptops and desktops. The same machines every week: they are
    drawn from everyone employed on workstation_sample_date, and only if the sample is larger
    than that does it go on to later hires."""
    want = int(conf.get("workstations", 250))
    anchor = str(conf.get("workstation_sample_date") or today.isoformat())
    rows = []
    for user, p in (config.get("user_profiles") or {}).items():
        start = str((p or {}).get("start_date") or "")[:10]
        if start > today.isoformat():
            continue
        for d in p.get("devices", []):
            if d.get("type") in ("laptop", "workstation") and d.get("hostname"):
                rows.append((start > anchor, _unit("sample", d["hostname"]), d["hostname"], d, p))
    rows.sort(key=lambda r: r[:3])
    ips = _device_ips(config) if rows else {}
    out = []
    for _, _, host, d, p in rows[:want]:
        fam, ver = d.get("os_type"), str(d.get("os_version") or "")
        mac = host_mac(host, d.get("type"), fam)        # as in the DHCP and firewall logs
        dev = {"host": host, "ip": ips.get(host), "group": "workstation", "kind": f"workstation {fam} {ver}",
               "mac": mac, "ipv6": _client_ipv6(ips.get(host), mac),
               "tags": [f"department:{p.get('department', '')}", f"site:{p.get('office', '')}"],
               "apps": [dict(a) for a, share in DESKTOP_APPS.get(fam, []) if _unit("app", a["key"], host) < share]}
        if fam == "Windows" and ver == "10":
            dev["os"] = "windows_10_22h2"
        elif fam == "Windows":
            dev["os"] = feed.windows_11_release(today, _windows_11_lag(host))
        elif fam == "macOS":
            # Moves to newer major versions with time, never below the one in the user's profile.
            major = str(max(int(ver.split(".")[0]), int(feed.macos_release(today, _windows_11_lag(host)))))
            dev.update(os="macos", os_branch=major, os_name=f"Apple macOS {major}")
        else:
            dev.update(os="linux_kernel", os_package=True, os_name=f"Ubuntu {ver} LTS",
                       os_version=_KERNEL.get(f"ubuntu {ver}"))
            dev["apps"] += [dict(a) for a in _LINUX_BASE if a["key"] != "openssh"]
        out.append(dev)
    return out


def _stack(role, host):
    stacks = APP_STACKS.get(role)
    return [dict(a) for a in stacks[int(_unit("stack", host) * len(stacks))]] if stacks else []


def _server_os(host):
    x = _unit("server-os", host)
    return ("windows_server_2016" if x < 0.25 else "windows_server_2019" if x < 0.60
            else "windows_server_2022" if x < 0.92 else "windows_server_2025")


def _servers(config, conf, today):
    out, seen = [], set()

    def add(dev):
        if dev["ip"] and dev["ip"] not in seen:
            seen.add(dev["ip"])
            dev.setdefault("mac", host_mac(dev["host"].lower(), "server"))
            out.append(dev)

    legacy_ips = {d.get("ip") for d in conf.get("legacy_devices") or []}
    for name, h in (config.get("domain_controller_hosts") or {}).items():
        add({"host": name, "ip": h["ip"], "group": "server", "kind": "domain controller",
             "os": _server_os(name), "port": 445, "apps": [], "tags": ["role:domain-controller", f"site:{h.get('site', '')}"]})
    for h in (config.get("linux_auth_config") or {}).get("hosts") or []:
        rhel = h.get("distro") == "rhel"
        add({"host": h["hostname"], "ip": h["ip"], "group": "server", "kind": f"linux {h['role']} server",
             "mac": _linux_mac(h["hostname"]),
             "os": "linux_kernel", "os_package": True, "port": None,
             "os_version": _KERNEL["rhel 9" if rhel else "ubuntu 22.04"],
             "os_name": "Red Hat Enterprise Linux 9" if rhel else "Ubuntu 22.04 LTS",
             "apps": [dict(a) for a in _LINUX_BASE] + _stack(f"linux_{h['role']}", h["hostname"]),
             "tags": [f"role:{h['role']}"]})
    # Web servers the firewall modules attack with Log4j exploits: a few really do run it.
    exposed = sorted((d for d in out if d["kind"] == "linux web server"), key=lambda d: _unit("log4j", d["host"]))
    for d in exposed[:int(conf.get("log4j_web_servers", 3))]:
        d["apps"].append(_app("log4j", "Apache Log4j", 443, version="2.14.1"))
    # Servers with an address on the internet, scanned at that address; the internal one comes second.
    for i, d in enumerate(conf.get("public_servers") or []):
        public = (not i and os.getenv("LOGSIM_PUBLIC_SERVER_IP", "").strip()) or d["public_ip"]     # your own, kept out of config.json
        add({"host": d["hostname"], "ip": public, "ips": [public] + ([d["ip"]] if d.get("ip") else []),
             "group": "server", "kind": "public web server", "mac": d.get("mac") or _linux_mac(d["hostname"]),
             "os": "linux_kernel", "os_package": True, "port": None, "os_version": _KERNEL["ubuntu 22.04"], "os_name": "Ubuntu 22.04 LTS",
             "apps": [dict(a) for a in _LINUX_BASE] + _stack("linux_web", d["hostname"]) + [dict(a) for a in d.get("apps") or []],
             "tags": ["role:web", "zone:internet-facing"]})
    for name, ip in (config.get("server_roles") or {}).items():
        if name in _ALIASES or name in _NOT_SCANNED or ip in legacy_ips:
            continue
        if _VCENTER.match(name):
            add({"host": name, "ip": ip, "group": "server", "kind": "vcenter", "os": None, "os_name": "VMware vCenter Server 8.0",
                 "apps": [_app("vcenter", "VMware vCenter Server 8.0", 443, version="8.0", package=True)], "tags": ["role:vcenter"]})
            continue
        role = next((r for rx, r in _ROLE if re.match(rx, name)), None)
        add({"host": name, "ip": ip, "group": "server", "kind": f"windows {role or 'infrastructure'} server",
             "os": "windows_server_2019" if role in ("exchange", "sharepoint") else _server_os(name),
             "port": 445, "apps": _stack(role, name), "tags": [f"role:{role or 'infrastructure'}"]})
    # The hypervisors appear by name only in the ESXi logs; their addresses are assigned here.
    for i, host in enumerate((config.get("vmware_esxi_config") or {}).get("hosts") or []):
        add({"host": str(host).split(".")[0], "ip": f"10.0.30.{100 + i}", "group": "server", "kind": "hypervisor",
             "fqdn": str(host) if "." in str(host) else None, "mac": _mac("18:db:f2", host),    # a Dell server
             "os": "esxi", "os_package": True, "os_version": "8.0", "os_name": "VMware ESXi 8.0", "port": 443, "apps": [],
             "tags": ["role:hypervisor"]})
    return out


def _iot(config, conf, today):
    out = []
    try:
        try:
            from modules import infoblox_dns as ib
        except ImportError:
            import infoblox_dns as ib
        # The cameras and badge readers that already lease addresses in the DHCP logs.
        fleet = list(zip(ib._IOT_FLEET, ib._iot_fleet()))
    except Exception:
        fleet = []
    count = {}
    for (kind, _), (ip, mac) in fleet:
        count[kind] = count.get(kind, 0) + 1
        model, key, port = _IOT_KIND[kind]
        out.append({"host": f"{kind}-{count[kind]:02d}", "ip": ip, "mac": mac, "group": "iot", "kind": f"iot {kind}",
                    "os": None, "os_name": _IOT_OS[key], "apps": [_app(key, f"{model} firmware", port)],
                    "tags": ["role:iot", f"model:{model}"]})
    for d in conf.get("iot_devices") or []:
        oui = _IOT_OUI.get(d["product"])
        out.append({"host": d["hostname"], "ip": d["ip"], "mac": d.get("mac") or (_mac(oui, d["hostname"]) if oui else None), "group": "iot", "kind": f"iot {d['type']}", "os": None,
                    "os_name": _IOT_OS.get(d["product"], f"{d['model']} firmware"),
                    "tags": ["role:iot", f"device:{d['type']}", f"model:{d['model']}"],
                    "apps": [_app(d["product"], f"{d['model']} firmware", d.get("port"), **({"version": d["version"]} if d.get("version") else {}))]})
    return out


def _legacy(config, conf, today):
    out = []
    for d in conf.get("legacy_devices") or []:
        server = "server" in d["os"] or d["os"] == "linux_kernel"
        out.append({"host": d["hostname"], "ip": d["ip"], "mac": d.get("mac") or host_mac(d["hostname"], "server" if server else "workstation"),
                    "group": "legacy", "kind": f"legacy {d['os_name']}",
                    "os": d["os"], "os_name": d["os_name"], "os_package": d["os"] == "linux_kernel",
                    "os_version": d.get("os_version"), "last_patched": d["last_patched"], "port": d.get("port"),
                    "apps": [dict(a) for a in d.get("apps") or []],
                    "tags": ["role:legacy", f"use:{d.get('use', '')}"]})
    return out


def estate(config, today=None):
    """Every device the scanner covers."""
    today, conf = today or dt.date.today(), _conf(config)
    return (_servers(config, conf, today) + _workstations(config, conf, today)
            + _iot(config, conf, today) + _legacy(config, conf, today))


# ── Which scanner looks after which devices ──────────────────────────────────
# No company points every scanner at everything. Each of these covers its own share of every kind of
# device, always the same ones, and the shares overlap: that overlap is what XSIAM can compare.
DEFAULT_COVERAGE = {"rapid7": {"server": 0.90, "workstation": 0.70, "iot": 0.60, "legacy": 0.80},
                    "tenable": {"server": 0.85, "workstation": 0.60, "iot": 0.50, "legacy": 0.75},
                    "import": {"server": 0.70, "workstation": 0.35, "iot": 0.90, "legacy": 0.90}}


def _public(dev):
    return dev.get("kind") == "public web server"


def covers(conf, tool, dev):
    if _public(dev):            # every scanner looks at what faces the internet
        return True
    share = {**DEFAULT_COVERAGE[tool], **((conf.get("coverage") or {}).get(tool) or {})}
    return _unit("covers", tool, dev["host"].lower()) < float(share.get(dev["group"], 1))


def _new_elsewhere(conf, tool, now):
    """Devices another scanner began to report less than second_scanner_after_days ago. XSIAM recognises a
    device it already has, whichever scanner reports it next; one that is new in two scanners at once
    becomes two assets, and those never merge. So each device starts with one scanner."""
    wait = float((conf.get("coverage") or {}).get("second_scanner_after_days", 2)) * 86400
    return {d for t in DEFAULT_COVERAGE if t != tool for d, (_, at) in vuln_db.members(t).items() if now - at < wait}


def members(config, tool, now):
    """The simulated devices a console ("rapid7", "tenable") reports on now. With a list of devices in its
    settings those and no others; without one its share of the estate, which joins bit by bit: XSIAM
    should not get a whole company at once. One that has joined stays."""
    conf = _conf(config)
    devices = estate(config, dt.datetime.fromtimestamp(now, dt.timezone.utc).date())
    have, listed = vuln_db.members(tool), (conf.get(f"{tool}_server") or {}).get("devices")
    if listed is not None:
        listed = {str(h).lower() for h in listed}
        out = [d for d in devices if d["host"].lower() in listed]
        new = {d["host"]: d["group"] for d in out if d["host"] not in have}
    else:
        pace, new = conf.get("coverage") or {}, {}
        busy = _new_elsewhere(conf, tool, now)
        waiting = sorted((d for d in devices if d["host"] not in have and d["host"] not in busy and covers(conf, tool, d)), key=lambda d: _unit("joins", d["host"]))
        for old, most, days in ((False, pace.get("new_devices_per_day", 25), 1),
                                (True, (conf.get("schedule") or {}).get("new_legacy_per_week", 2), 7)):
            # Somewhat less than the full time, as collections do not come at the same minute every day.
            lately = sum((kind == "legacy") == old and now - at < (days - 0.2) * 86400 for kind, at in have.values())
            new.update({d["host"]: d["group"] for d in [d for d in waiting if (d["group"] == "legacy") == old][:max(0, int(most) - lately)]})
        new.update({d["host"]: d["group"] for d in waiting if _public(d)})       # those do not queue
        out = [d for d in devices if d["host"] in have or d["host"] in new]
    if new:
        vuln_db.add_members(tool, new, now)
    return out


def device_from_store(info):
    """A device of estate() as vuln_db keeps it: JSON has no dates."""
    return dict(info, restored={k: _date(v) for k, v in info["restored"].items()}) if info.get("restored") else info


def feed_products(devices=(), today=None):
    """The feed products a set of devices needs (all known ones when none are given)."""
    if not devices:
        today = today or dt.date.today()
        return list(feed.PRODUCTS) + sorted({feed.windows_11_release(today, d) for d in (60, 330, 600)})
    keys = set()
    for d in devices:
        keys.update([d["os"]] if d.get("os") else [])
        keys.update(a["key"] for a in d["apps"])
    return sorted(keys)


# ── Findings ─────────────────────────────────────────────────────────────────
@functools.lru_cache(maxsize=256)
def _exploited(key, generation):
    """[(day it became known to be exploited, id)] for a product."""
    return [(_date(max(r["pub"], r["kev"])), r["id"]) for r in feed.cves(key) if r["kev"]]


def _urgent_date(dev, key, today, tier, conf):
    """The last day this device rushed out a fix for an exploited CVE in this program, or None."""
    share = (conf.get("urgent_share") or DEFAULT_URGENT_SHARE).get(tier, 0)
    best = None
    for known, cve in _exploited(key, feed._generation) if share else ():
        if (today - known).days < 450 and _unit("urgent", dev["host"], cve) < share:
            done = known + dt.timedelta(days=3 + int(_unit("urgent-days", dev["host"], cve) * 19))
            if done <= today and (best is None or done > best):
                best = done
    return best


def _patch_date(dev, item, today, tiers, conf):
    """When this program on this device was last updated. Only a restore moves it backwards."""
    if item["key"] in dev.get("restored", {}):
        return dev["restored"][item["key"]]
    fixed = item.get("last_patched") or dev.get("last_patched")
    if fixed:
        when = _date(fixed)
    else:
        days, tier = patch_age(dev["host"], today, tiers)
        if item.get("app") and dev["group"] != "iot":      # applications trail the operating system
            days += int(_unit("app-lag", dev["host"], item["key"]) * 60)
        when = today - dt.timedelta(days=days)
        urgent = _urgent_date(dev, item["key"], today, tier, conf)
        when = max(when, urgent) if urgent else when
    eos = END_OF_SUPPORT.get(item["key"])
    return min(when, _date(eos)) if eos else when


def _critical_exploited(row):
    return bool(row["kev"]) and row["cvss"] >= 9


def _restore_some(devices, today, conf):
    """Mark the servers and workstations running an old copy of a program today. Each case brings
    back one real critical CVE known to be exploited, on a device that had it fixed. The cases
    follow from the calendar alone, so every scan agrees on them."""
    c = {**DEFAULT_RESTORED, **(conf.get("restored_systems") or {})}
    lo, hi = c["days"]
    tiers, having = conf.get("patch_tiers"), {}
    for dev in devices:
        if dev["group"] in ("server", "workstation"):
            for sw in _software(dev):
                if not sw.get("version") or sw.get("package"):      # a pinned version never changes
                    having.setdefault(sw["key"], []).append((dev, sw))
    cves = [(k, r) for k in sorted(having) for r in feed.cves(k) if _critical_exploited(r)]
    week = today.toordinal() // 7
    for w in range(week - hi // 7 - 1, week + 1):
        for slot in range(int(c["per_week"])):
            start = dt.date.fromordinal(w * 7 + int(_unit("restore-day", w, slot) * 7))
            if not start <= today < start + dt.timedelta(days=lo + int(_unit("restore-days", w, slot) * (hi - lo + 1))):
                continue
            known = [(k, r) for k, r in cves if max(r["pub"], r["kev"]) <= start.isoformat()]
            recent = (start - dt.timedelta(days=365 * _IMAGE_YEARS)).isoformat()
            known.sort(key=lambda x: (x[1]["pub"] < recent, _unit("restore-cve", w, slot, x[0], x[1]["id"])))
            for key, row in known:
                hit = _restore_one(having[key], row, start, tiers, conf, (w, slot))
                if hit:
                    dev, image = hit
                    old = dev.setdefault("restored", {})
                    old[key] = min(old.get(key, image), image)
                    break


def _restore_one(having, row, start, tiers, conf, case):
    """(device, date of the old copy) for the first device where this CVE was fixed and would be
    back, or None."""
    image = _date(row["pub"]) - dt.timedelta(days=1 + int(_unit("restore-image", *case) * 60))

    def has(dev, sw, patched):
        return any(r["id"] == row["id"] for r, _ in feed.affecting(sw["key"], _version(sw, patched), start, since=patched))

    for dev, sw in sorted(having, key=lambda x: _unit("restore-host", *case, x[0]["host"])):
        normal = _patch_date({k: v for k, v in dev.items() if k != "restored"}, sw, start, tiers, conf)
        if image < normal and not has(dev, sw, normal) and has(dev, sw, image):
            return dev, image
    return None


def _software(dev):
    if dev.get("os"):
        yield {"key": dev["os"], "name": dev.get("os_name") or OS_NAME.get(dev["os"]) or _w11_name(dev["os"]),
               "port": dev.get("port"), "version": dev.get("os_version"), "branch": dev.get("os_branch"), "package": dev.get("os_package")}
    for a in dev["apps"]:
        yield dict(a, app=True)


def _w11_name(key):
    return f"Microsoft Windows 11 Pro {key.rsplit('_', 1)[-1].upper()}"


def _version(sw, patched):
    """The installed version of a program last updated on `patched`, or None if it has none."""
    if sw.get("version") or sw.get("package"):
        return sw.get("version")
    return feed.version_at(sw["key"], patched, sw.get("branch")) or sw.get("branch")


def device_findings(dev, today, tiers=None, conf=None):
    """[(cve row, software, installed version, fixed version, patch date)], most urgent first."""
    best = {}
    for sw in _software(dev):
        patched = _patch_date(dev, sw, today, tiers, conf or {})
        version = _version(sw, patched)
        # A pinned version is matched on the version alone. An updated one also needs the CVE to
        # be newer than the update, which covers entries that name no version.
        pinned = sw.get("version") and not sw.get("package")
        rows = feed.affecting(sw["key"], version, today, since=None if pinned else patched)
        for row, fixed in rows:
            if fixed and sw.get("branch") and not feed._in_branch(fixed, sw["branch"]):
                fixed = None
            best.setdefault(row["id"], (row, sw, version, fixed, patched))
    # Exploited or critical first, newest first within that: what a real queue leads with.
    return sorted(best.values(), key=lambda f: (bool(f[0]["kev"]) or f[0]["cvss"] >= 9, f[0]["pub"], f[0]["id"]),
                  reverse=True)


def severity(row):
    c = row["cvss"]
    return "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 or not c else "low"


def _reported(row, key, shares):
    """Whether the scanner has a check for this CVE. The same answer on every device and every
    week, so a CVE that is gone from a device's results has been fixed."""
    return (bool(row["kev"]) or bool(row.get("pick")) or not shares or not _HIGH_VOLUME.match(key)
            or feed.share_of(row["id"], "check") < shares.get(severity(row), 1))


def _exploit_status(row):
    if row["kev"]:
        return ("used in real attacks (CISA known-exploited list" + (f", {row['kev']})" if row["kev"] != "known" else ")")
                + ("; used by ransomware groups" if row["ransomware"] else ""))
    return "proof of concept published, no known attacks" if row["poc"] else "none known"


def _evidence(dev, row, sw, version, fixed, patched):
    """(confidence, evidence): what the scanner saw that shows the device has this CVE. It is only
    Potential when the scanner could not sign in and no affected version is published to compare."""
    how = f"answer on TCP/{sw['port']}" if sw.get("port") else "installed software list"
    if version and not sw.get("package") and any(r[0] or r[2] for r in row["ranges"]):
        return "Confirmed", (f"{sw['name']}, version {version}, found ({how}); "
                             + (f"fixed in {fixed}." if fixed else "this version is listed as affected."))
    if dev["group"] == "iot" or dev.get("os") in _NO_LOGIN:
        return "Potential", (f"{sw['name']} identified from the network ({how}). The scanner could not sign in to "
                             "check for the fix.")
    return "Confirmed", f"{sw['name']} was last updated on {patched}, before this CVE was published on {row['pub']}."


def _main_product(dev, today, tiers, conf):
    """The one product XSIAM keeps per device, as {vendor, product, version}: what a server is
    there for, a device's firmware, otherwise the operating system."""
    if dev["group"] == "real":
        return {"product": dev["os_name"]} if dev["os_name"] else {}
    items = list(_software(dev))
    base = {a["key"] for a in _LINUX_BASE}
    desktop = dev["group"] == "workstation" or dev.get("os") in ("windows_xp", "windows_7")
    main = None if desktop else next((s for s in items if s.get("app") and s["key"] not in base), None)
    sw = main or items[0]
    maker = feed.product(sw["key"]).split(":")[1]
    name = OS_NAME.get(sw["key"]) or sw["name"]
    if sw["key"] == "linux_kernel":     # the distribution is the product, not its kernel
        maker = "Red Hat" if "Red Hat" in name else "CentOS" if "CentOS" in name else "Canonical"
        version = (re.search(r"\d[\d.]*", name) or [None])[0]
    else:
        version = _version(sw, _patch_date(dev, sw, today, tiers, conf))
        maker = _MAKER.get(maker, maker)
    out = {"vendor": maker, "product": name, "version": version}
    return {k: v for k, v in out.items() if v}


def _tiers(dev, conf):
    return (conf.get("iot_patch_tiers") or DEFAULT_IOT_TIERS) if dev["group"] == "iot" else conf.get("patch_tiers")


def found(dev, conf, today):
    """What a scan of this device reports, one dict per CVE, for any scanner to put in its own
    words. A real machine has only the findings Cortex's own scanners report there."""
    if dev["group"] == "real":
        return dev["findings"]
    shares = (conf.get("report_share") or {}).get(dev["group"]) or DEFAULT_REPORT_SHARE.get(dev["group"])
    out = []
    for row, sw, version, fixed, patched in device_findings(dev, today, _tiers(dev, conf), conf):
        if _reported(row, sw["key"], shares):
            confidence, evidence = _evidence(dev, row, sw, version, fixed, patched)
            out.append({"cve": row["id"], "key": sw["key"], "software": sw["name"], "version": version, "fixed": fixed,
                        "port": sw.get("port"), "package": bool(sw.get("package")), "confidence": confidence,
                        # A pinned version is never updated.
                        "patched": patched.isoformat() if not sw.get("version") or sw.get("package") else None,
                        "evidence": evidence, "cvss": row["cvss"], "kev": row["kev"], "ransomware": row["ransomware"],
                        "poc": row["poc"], "pub": row["pub"], "text": row["text"]})
    return out


def _raw_output(f):
    out = [f"Software: {f['software']}"]
    if f["version"]:
        out.append(f"Installed version: {f['version']}")
    if f["fixed"] and not f["package"]:     # a distribution's own fix has another number
        out.append(f"Fixed version: {f['fixed']}")
    if f["patched"]:
        out.append(f"Last updated: {f['patched']}")
    out.append(f"Severity: {severity(f)}" + (f" (CVSS {f['cvss']})" if f["cvss"] else ", not scored yet"))
    out.append(f"Exploit status: {_exploit_status(f)}")
    return " | ".join(out)[:2000]           # XSIAM keeps a line break as the characters \n


def _asset(dev, conf, today, now_ms, scan_name, domain, details=None):
    tiers = _tiers(dev, conf)
    vulns, reported = [], found(dev, conf, today)
    if details is not None:
        details[dev["host"]] = reported
    for f in reported:
        v = {"vulnerability_id": f["cve"], "cve_id": [f["cve"]], "last_seen": now_ms,
             "confidence": f["confidence"], "evidence": f["evidence"], "scan_name": scan_name, "description": f["text"],
             "raw_output": _raw_output(f)}
        if f["port"]:
            v.update(port=int(f["port"]), protocol="TCP")
        vulns.append(v)
    a = {"origin_asset_id": f"logsim-{dev['host'].lower()}", "asset_name": dev["host"], "ipv4": dev.get("ips") or [dev["ip"]],
         "last_seen": now_ms, "os_name": dev.get("os_name") or (OS_NAME.get(dev["os"]) or _w11_name(dev["os"]) if dev["os"] else "Unknown"),
         "origin_tags": (["source:logsim", f"type:{dev['group']}"] if dev["group"] != "real" else []) + [t for t in dev["tags"] if not t.endswith(":")],
         "fqdn": [dev["host"] if dev["group"] == "real" else dev.get("fqdn") or f"{dev['host'].lower()}.{domain}"],
         **_main_product(dev, today, tiers, conf), "vulnerabilities": vulns}
    if dev.get("mac"):
        a["mac_address"] = dev["mac"]
    if dev.get("ipv6"):
        a["ipv6"] = [dev["ipv6"]]
    return a


def _reached(dev, conf, today):
    """Laptops and desktops that are switched off or away are missed; a different set each week."""
    if dev["group"] != "workstation":
        return True
    return _unit("offline", dev["host"], *today.isocalendar()[:2]) >= float(conf.get("offline_share", 0.10))


def scan(config, kind="scan_full", now=None, wanted=None, details=None):
    """The assets one scan reports, clean devices included. wanted(device) narrows it down; details
    is filled with {device: found()}."""
    now = time.time() if now is None else now
    today, conf = dt.datetime.fromtimestamp(now, dt.timezone.utc).date(), _conf(config)
    devices = estate(config, today)
    _restore_some(devices, today, conf)
    if kind != "scan_sample":
        devices = [d for d in devices if covers(conf, "import", d)]
        known = {d["host"].lower() for d in devices}
        devices += [d for d in real_assets.devices(config, "import") if d["host"].lower() not in known]
    if kind in _GROUP:
        devices = [d for d in devices if d["group"] == _GROUP[kind]]
    elif kind == "scan_sample":
        first = {}
        # Of the old machines, the one out of date longest: few findings, as nobody tracks it now.
        for d in sorted(devices, key=lambda d: d.get("last_patched") or ""):
            first.setdefault(d["group"], d)
        devices = list(first.values())
    name = f"{conf.get('scan_name', 'Weekly internal network scan')} {today.isoformat()}"
    return [_asset(d, conf, today, int(now * 1000) - 60000, name, resolver.internal_domain(config), details)
            for d in devices if (kind == "scan_sample" or _reached(d, conf, today)) and (not wanted or wanted(d))]


def requests_for(config, assets):
    """The scan as import requests: JSON strings of at most max_assets_per_request devices and
    about max_request_mb each. A device is never split over two."""
    conf = _conf(config)
    most, size = max(1, int(conf.get("max_assets_per_request", 125))), float(conf.get("max_request_mb", 5)) * 1e6
    head = {"vendor": conf.get("vendor", XSIAM_VENDOR), "product": conf.get("product", XSIAM_PRODUCT)}
    if conf.get("product_version"):
        head["version"] = str(conf["product_version"])
    head = json.dumps(head)[:-1]
    batches, used = [], 0
    for a in map(json.dumps, assets):
        if not batches or len(batches[-1]) >= most or used + len(a) > size:
            batches.append([])
            used = 0
        batches[-1].append(a)
        used += len(a)
    return [f'{head}, "assets": [{", ".join(b)}]}}' for b in batches]


# ── What changed since the last scan ─────────────────────────────────────────
def _scope(conf):
    # Preview and live are separate histories: a previewed fix was never reported to XSIAM.
    return "live" if str(conf.get("mode", "preview")).lower() == "live" else "preview"


def record_changes(config, assets, now=None, details=None):
    """Compare this scan with each device's previous one and remember it (vuln_db). Returns what is
    new and what was fixed: {"new": n, "open": n, "urgent": critical and exploited ones open, "found":
    [(cve, device)] new since the last scan, "fixed": [{device, cve, first_found, fixed, days}]}."""
    rows, at = feed.rows(), time.time() if now is None else now
    day = dt.datetime.fromtimestamp(at, dt.timezone.utc).date().isoformat()
    results = {a["asset_name"]: {v["vulnerability_id"]: None for v in a["vulnerabilities"]} for a in assets}
    for host, cves in results.items():
        cves.update({f["cve"]: stored(f) for f in (details or {}).get(host, ()) if f["cve"] in cves})
    changes = vuln_db.save_scans(_scope(_conf(config)), results, at, "import")
    out = {"day": day, "new": 0, "open": sum(map(len, results.values())), "urgent": 0, "new_urgent": 0, "found": [], "fixed": []}
    for host, cves in results.items():
        urgent = {c for c in cves if c in rows and _critical_exploited(rows[c])}
        out["urgent"] += len(urgent)
        ch = changes.get(host)
        if not ch:
            continue
        if not ch["first"]:
            out["new"] += len(ch["found"])
            out["new_urgent"] += len(urgent.intersection(ch["found"]))
            out["found"] += [(cve, host) for cve in ch["found"]]
        out["fixed"] += [{"device": host, "cve": cve, "first_found": first, "fixed": day,
                          "days": (_date(day) - _date(first)).days} for cve, first in ch["fixed"]]
    return out


def stored(f):
    """A finding as kept in the database: the CVE's own text comes from the feed again."""
    return {k: v for k, v in f.items() if k != "text" or not f["key"]}


def _plan_issues(conf, ch, real=()):
    """In live mode, have the issues of fixed CVEs closed once XSIAM has accepted the scan. The
    issues of real machines are the business of the scanners that really look at them."""
    which = str(conf.get("resolve_fixed_issues", "exploited")).lower()
    if str(conf.get("mode", "preview")).lower() != "live" or which not in ("exploited", "all"):
        return
    try:
        from integrations import vuln_issues
    except ImportError:
        import vuln_issues
    close, reopen = vuln_issues.plan(
        [(x["cve"], x["device"]) for x in ch["fixed"]
         if x["device"] not in real and (which == "all" or feed.known_exploited(x["cve"]))],
        [x for x in ch["found"] if x[1] not in real])
    _log(f"[vuln-scan] issues waiting for a status change in XSIAM: {close} fixed, {reopen} back again")


def _report_changes(config, kind, assets, details):
    """Log the changes and save the list of fixes next to the previews."""
    ch = record_changes(config, assets, details=details)
    news = feed.news_since((dt.date.today() - dt.timedelta(days=7)).isoformat())
    shown = [x["vulnerability_id"] for a in assets for x in a["vulnerabilities"] if x["vulnerability_id"] in news]
    line = (f"[vuln-scan] {len(assets)} devices, {ch['open']} findings; {ch['new']} new and {len(ch['fixed'])} fixed "
            f"since their last scan; {len(shown)} from the last 7 days' downloads ({len(set(shown))} CVEs)")
    line += f"; {ch['urgent']} critical and exploited still open, {ch['new_urgent']} of them new"
    _plan_issues(_conf(config), ch, {d["host"] for d in real_assets.devices(config, "import")})
    if ch["fixed"]:
        folder = os.path.join(os.path.dirname(_STATE_FILE), "vuln_scans")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"{time.strftime('%Y%m%d-%H%M%S')}-{kind}-fixed.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(ch["fixed"], fh, indent=1)
        line += f" -> {path}"
    _log(line)


# ── LogSim module interface ──────────────────────────────────────────────────
def on_start(config):
    """The dashboard started the module: open the consoles XSIAM collects from, as chosen."""
    scanner_control.choose((config or {}).get(CONFIG_KEY) or {}, running=True)
    scanner_control.sync(config, True, _log)


def on_stop(config):
    scanner_control.choose((config or {}).get(CONFIG_KEY) or {}, running=False)
    scanner_control.sync(config, False, _log)


def get_threat_names():
    return list(SCANS)


def get_threat_info():
    return [{"event": k, "display_name": f"Scan: {v}", "analytic": True, "weight": 0,
             "xsiam_alert": f"Vulnerability findings for {v}"} for k, v in SCANS.items()]


def _log(msg):
    print(msg)


def start_feed_timer(config, log=print):
    """Called when the dashboard or the simulator starts: keeps the CVE lists current for as long
    as it runs, whether or not this module is running."""
    conf = _conf(config).get("feed") or {}
    if conf.get("live", True):
        feed.start_daily_sync(float(conf.get("refresh_hours", 24)), feed_products, log)


# ── Schedule: small scans through every day ──────────────────────────────────
# The week is cut into equal slots and every device has its own, so each is scanned once a week and
# XSIAM gets a few devices at a time instead of the whole company at once.
_WEEK = 7 * 86400
_MONDAY = 4 * 86400                     # 1970-01-05, the first Monday
_CATCH_UP_GAP = 3600                    # between scans that make up for time LogSim was off


def _per_day(conf):
    return min(24, max(1, int((conf.get("schedule") or {}).get("scans_per_day", 5))))


def _slot_start(n, per_day):
    """Slot n begins here; its scan runs somewhat later, at another time in each slot."""
    size = 86400 / per_day
    return _MONDAY + n * size + _unit("slot-time", n) * size * 0.6


def _slots(devices, per_day):
    """{device: its slot of the week}: work machines on weekdays in US office hours, when they are
    switched on, everything else around the clock. Each kind is dealt out evenly."""
    week = list(range(7 * per_day))
    office = [n for n in week if n < 5 * per_day and 12 <= n % per_day * 24 / per_day < 22] or week[:5 * per_day]
    out, dealt = {}, {}
    # Public servers last: adding one leaves everyone else's turn as it was.
    for dev in sorted(devices, key=lambda d: (_public(d), _unit("slot", d["host"]))):
        g = dev["group"]
        slots = office if g == "workstation" else week
        # Slots in a mixed order, so that neighbours on the list are not scanned back to back.
        order = sorted(slots, key=lambda n: _unit("slot-order", g, n))
        out[dev["host"]] = order[dealt.get(g, 0) % len(order)]
        dealt[g] = dealt.get(g, 0) + 1
    return out


def _next_slot(conf, now):
    """The slot whose scan is due, as a count since 1970, or None. A slot is claimed before it is
    scanned. Slots missed while LogSim was off are made up one an hour, up to a week back."""
    s = conf.get("schedule") or {}
    if not s.get("enabled"):
        return None
    per_day = _per_day(conf)
    n = int((now - _MONDAY) // (86400 / per_day))
    if now < _slot_start(n, per_day):
        n -= 1
    mode = _scope(conf)
    with _state_lock:
        try:
            with open(_STATE_FILE, encoding="utf-8") as fh:
                state = json.load(fh)
        except (OSError, ValueError):
            state = {}
        mine = state.get(mode) or {}
        if mine.get("per_day") == per_day:
            last = mine["slot"]
            if n <= last:
                return None
            if n > last + 1 and now - mine["at"] < _CATCH_UP_GAP:
                return None
            n = max(last + 1, n - 7 * per_day + 1)
        state[mode] = {"per_day": per_day, "slot": n, "at": int(now), "since": mine.get("since") or int(now)}
        os.makedirs(os.path.dirname(_STATE_FILE), exist_ok=True)
        tmp = _STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, _STATE_FILE)
    return n


def _held_back(config, conf, now):
    """Old machines not reported yet that wait for a later week: each brings thousands of findings,
    so only new_legacy_per_week join per week from the first scheduled scan on."""
    try:
        with open(_STATE_FILE, encoding="utf-8") as fh:
            since = json.load(fh)[_scope(conf)]["since"]
    except (OSError, ValueError, KeyError):
        since = now
    allowed = int((conf.get("schedule") or {}).get("new_legacy_per_week", 2)) * (int((now - since) // _WEEK) + 1)
    hosts = sorted((d["hostname"] for d in conf.get("legacy_devices") or [] if covers(conf, "import", {"host": d["hostname"], "group": "legacy"})),
                   key=lambda h: _unit("legacy-turn", h))
    return set(hosts[allowed:]) - vuln_db.devices(_scope(conf))


def scheduled_scan(config, slot, now=None, details=None):
    """The assets of one slot of the week."""
    now, conf = time.time() if now is None else now, _conf(config)
    per_day, wait = _per_day(conf), _held_back(config, conf, now)
    live = _scope(conf) == "live"
    if live:                            # a preview is never seen by XSIAM
        wait |= _new_elsewhere(conf, "import", now) - set(vuln_db.members("import"))
    turn = _slots(estate(config, dt.datetime.fromtimestamp(now, dt.timezone.utc).date())
                  + real_assets.devices(config, "import"), per_day)
    chosen = {}

    def wanted(d):
        if turn[d["host"]] != slot % (7 * per_day) or d["host"] in wait:
            return False
        if d["group"] != "real":
            chosen[d["host"]] = d["group"]
        return True

    assets = scan(config, now=now, wanted=wanted, details=details)
    if live and chosen:
        vuln_db.add_members("import", chosen, now)
    return assets


def generate_log(config, scenario=None, threat_level="Realistic", benign_only=False, context=None,
                 scenario_event=None):
    """A named scan on demand, or the next scheduled one when it is due; otherwise nothing."""
    kind = str(scenario_event or "").lower()
    if not kind:
        slot = _next_slot(_conf(config), time.time())
        details = {}
        if slot is not None and _scope(_conf(config)) == "live":
            real_assets.refresh(config, _log)
        assets = scheduled_scan(config, slot, details=details) if slot is not None else []
        if not assets:
            return None
        _report_changes(config, "scheduled", assets, details)
        return requests_for(config, assets), None
    if kind not in SCANS:
        return None
    details = {}
    if kind in ("scan_real", "scan_full"):
        real_assets.refresh(config, _log)
    assets = scan(config, kind, details=details)
    if not assets:
        return None
    _report_changes(config, kind, assets, details)
    return requests_for(config, assets), kind
