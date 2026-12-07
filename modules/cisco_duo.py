# modules/cisco_duo.py
"""Cisco Duo authentication, administrator and telephony logs for XSIAM (duo_duo_raw).

Wire format
-----------
One JSON object per event, shaped as the Duo Admin API returns it and as the Marketplace
"DUO Admin" pack's event collector (DuoEventCollector) forwards it:

* Authentication Logs v2 (GET /admin/v2/logs/authentication): access_device,
  adaptive_trust_assessments, alias, application, auth_device, email, event_type, factor,
  isotimestamp, ood_software, passport_assessment, reason, result, timestamp,
  trusted_endpoint_status, txid, user.
* Administrator Logs (GET /admin/v1/logs/administrator): action, description (a JSON
  *string*), isotimestamp, object, timestamp, username.
* Telephony Logs v1 (GET /admin/v1/logs/telephony, the version the collector calls):
  context, credits, isotimestamp, phone, timestamp, type.

Every record also carries ``eventtype`` ("authentication" | "administrator" | "telephony")
and ``host`` (the Duo API hostname). The duo_client SDK the collector uses adds both. The
pack's modeling rule (DuoModelingRule_2_11) filters on ``eventtype`` and maps ``host`` to
xdm.observer.name, so a record without them is never modeled. ``_time`` is the
isotimestamp, which is what the collector sets before it sends.

Transport: HTTP collector (vendor ``duo``, product ``duo``, so the dataset is
``duo_duo_raw``). The Cribl fallback uses the generic Source-Identifier with the same
vendor/product.

Why it is built like the Okta module
------------------------------------
The 25 Cortex analytics that read Duo are the Identity Analytics SSO family that Okta,
Entra, OneLogin, PingOne and Idira also feed. Each trains for 30 days and fires on
behaviour outside a learned baseline. So the benign side carries every baseline those
detectors learn. Per user, these are stable:
  * app set: the department entitlements in cisco_duo_config.applications
  * access device: OS, browser and version from the user's sticky session_utils agent
  * phone and factor
  * egress: azure_common.egress, so the same office NAT and home ISP Entra and Okta show
  * working hours: benign sign-ins favour the user's office local hours; nights and
    weekends are quiet
Threats step outside exactly one of those baselines.

Where Duo sits in the estate: second factor for the ASA SSL VPN (RADIUS proxy on
server_roles.radius), Linux SSH (pam_duo / "UNIX Application"), RDP to servers (Duo for
Windows Logon), and a handful of internal web apps behind Duo Universal Prompt. Okta stays
the main SaaS SSO, so the two IdPs do not double up on one sign-in.

Threat keys carry the wip_ prefix until each one has been seen to alert in the tenant.
"""

import hashlib
import json
import random
import time
import uuid
from datetime import datetime, timedelta, timezone

try:
    from modules import azure_common as ac
    from modules import session_utils as su
except ImportError:  # pragma: no cover - flat import when run from modules/
    import azure_common as ac
    import session_utils as su

# Cross-feed hand-offs (session_utils.xfeed_*): absent on branches without them.
_xfeed_take = getattr(su, "xfeed_take", None) or (lambda topic, consumer, limit=100: [])

NAME = "Cisco Duo"
DESCRIPTION = ("Simulates Cisco Duo authentication (v2), administrator and telephony logs "
               "for the XSIAM duo_duo_raw dataset.")
CONFIG_KEY = "cisco_duo_config"
XSIAM_VENDOR = "duo"
XSIAM_PRODUCT = "duo"
NATIVE_TRANSPORT = "http"
SOURCE_IDENTIFIER = "af01292940d7426594d3d3e55ae17ee0"   # Cribl generic UUID -> duo_duo_raw

_DEFAULT_API_HOST = "api-6f2a91c4.duosecurity.com"

last_threat_event_time = 0

# ── Defaults (overridable in config.json cisco_duo_config) ─────────────────────────────
# kind: radius (ASA VPN via the Duo Authentication Proxy), unix (pam_duo SSH),
#       rdp (Duo for Windows Logon), web (Duo Universal Prompt / Duo SSO)
_DEFAULT_APPLICATIONS = [
    {"name": "Cisco ASA SSL VPN",               "kind": "radius", "departments": ["*"]},
    {"name": "UNIX Application",                "kind": "unix",
     "departments": ["Engineering", "DevOps", "IT", "Security", "DataScience"]},
    {"name": "Microsoft RDP",                   "kind": "rdp",
     "departments": ["IT", "DevOps", "Security"]},
    {"name": "VMware vCenter",                  "kind": "web", "departments": ["IT", "DevOps"]},
    {"name": "Veeam Backup Enterprise Manager", "kind": "web", "departments": ["IT"]},
    {"name": "Palo Alto Networks Panorama",     "kind": "web", "departments": ["IT", "Security"]},
    {"name": "Jenkins",                         "kind": "web", "departments": ["Engineering", "DevOps"]},
    {"name": "Grafana",                         "kind": "web",
     "departments": ["Engineering", "DevOps", "DataScience", "IT"]},
    {"name": "Bitbucket Data Center",           "kind": "web", "departments": ["Engineering", "DevOps"]},
    {"name": "Citrix Gateway",                  "kind": "web",
     "departments": ["Finance", "HR", "Legal", "Procurement", "Operations"]},
    {"name": "Duo Central",                     "kind": "web", "departments": ["*"]},
]
# Duo Central is the self-service portal: everyone can reach it, few visit it.
_PORTAL_APP = "Duo Central"
_PORTAL_WEIGHT = 0.25          # against 2 for a work web app, 3 for SSH/RDP, 6 for the VPN
_PORTAL_ONLY_VISIT = 0.08      # chance a VPN-only user at the office signs in to the portal
# Known to the org but rarely used: "multiple unusual resources" draws from these plus
# other departments' apps. Never part of anyone's benign baseline.
_DEFAULT_RARE_APPS = [
    "Lab vCenter", "OOB Management (iDRAC)", "Legacy Citrix NetScaler", "Break-Glass Bastion",
    "Staging Jenkins", "DR Site vCenter", "Legacy Bitbucket Server", "HSM Admin Console",
    "Network TACACS Admin", "PKI Enrollment Portal", "Old Veeam Console", "Lab Grafana",
]
# Same honey identities the Okta module uses; register them as honey users in the tenant.
_DEFAULT_HONEY_USERS = ["honey.user", "canary.admin", "test.account", "honeypot.user"]
_DEFAULT_SERVICE_ACCOUNTS = ["svc_jenkins", "svc_ansible", "svc_backup", "svc_veeam",
                             "svc_monitoring", "svc_deploy"]

# Office timezones, as (standard UTC offset, DST region). Local hour drives the
# working-hours baseline and the unusual-time threat.
_OFFICE_TZ = {
    "Columbus": (-5, "us"), "New York": (-5, "us"), "Atlanta": (-5, "us"),
    "Toronto": (-5, "us"), "Chicago": (-6, "us"), "Austin": (-6, "us"),
    "Seattle": (-8, "us"), "Fremont": (-8, "us"), "London": (0, "eu"), "Dublin": (0, "eu"),
}

# MaxMind-style country names, the strings Duo's GeoIP puts in location.country.
_COUNTRY = {
    "US": "United States", "GB": "United Kingdom", "IE": "Ireland", "CA": "Canada",
    "DE": "Germany", "FR": "France", "NL": "Netherlands", "IT": "Italy", "JP": "Japan",
    "KR": "South Korea", "SG": "Singapore", "BR": "Brazil", "MD": "Moldova", "RU": "Russia",
    "SE": "Sweden", "CH": "Switzerland", "RO": "Romania", "MY": "Malaysia", "FI": "Finland",
    "IN": "India", "AU": "Australia", "ZA": "South Africa", "TH": "Thailand", "CN": "China",
    "IR": "Iran", "KP": "North Korea", "BY": "Belarus", "ES": "Spain", "PL": "Poland",
}

_KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


# ── Small helpers ───────────────────────────────────────────────────────────────────────

def _conf(config):
    return (config or {}).get(CONFIG_KEY, {}) or {}


def _api_host(config):
    return _conf(config).get("api_hostname") or _DEFAULT_API_HOST


def _h(s):
    return int(hashlib.sha256(str(s).encode()).hexdigest(), 16)


def _duo_key(prefix, seed):
    """A Duo object key: 2-letter type prefix + 18 upper-case alphanumerics, stable per
    seed (DU = user, DP = phone, DI = integration, EP = endpoint, DH = hardware token)."""
    n = _h(f"duo:{prefix}:{seed}")
    out = []
    for _ in range(18):
        n, r = divmod(n, len(_KEY_ALPHABET))
        out.append(_KEY_ALPHABET[r])
    return prefix + "".join(out)


def _country_name(code):
    return _COUNTRY.get(code or "", code or None)


def _iso(dt):
    """Duo isotimestamp: '2020-02-13T18:56:20.351346+00:00' (always microseconds)."""
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _times(n, gap=(2, 20), end=None):
    """n ascending UTC datetimes ending at `end` (default now), never in the future."""
    end = end or datetime.now(timezone.utc)
    out = [end]
    for _ in range(n - 1):
        out.append(out[-1] - timedelta(seconds=random.uniform(*gap)))
    return list(reversed(out))


def _stamp(rec, dt, config):
    iso = _iso(dt)
    rec["isotimestamp"] = iso
    rec["timestamp"] = int(dt.timestamp())
    rec["host"] = _api_host(config)
    rec["_time"] = iso
    return rec


def _dst(region, now):
    m, d = now.month, now.day
    if region == "us":            # 2nd Sun Mar .. 1st Sun Nov, approximated
        return (m, d) >= (3, 10) and (m, d) < (11, 3)
    return (m, d) >= (3, 28) and (m, d) < (10, 27)   # EU: last Sun Mar .. last Sun Oct


def _local_now(city, now=None):
    now = now or datetime.now(timezone.utc)
    off, region = _OFFICE_TZ.get(city, (-5, "us"))
    return now + timedelta(hours=off + (1 if _dst(region, now) else 0))


def _is_working_time(city, now=None):
    lt = _local_now(city, now)
    return lt.weekday() < 5 and 7 <= lt.hour < 19


def _unix_server_fqdn(config, user=None, host=None):
    """FQDN of a Linux server behind the UNIX Application (linux_auth_config.hosts): the
    named host, else a stable one per user; None when no Linux inventory is configured."""
    hosts = [h.get("hostname") for h in ((config or {}).get("linux_auth_config") or {}).get("hosts") or []
             if isinstance(h, dict) and h.get("hostname")]
    if host is None:
        if not hosts:
            return None
        host = hosts[_h("duounix:" + ((user or {}).get("username") or "")) % len(hosts)]
    dom = ((config or {}).get("windows_events_config") or {}).get("dns_domain") or "examplecorp.local"
    return f"{str(host).lower()}.{dom}"


def _linux_logons(config, sc):
    """Duo records for SSH logons the Linux Auth module already logged with
    `Successful Duo login` (topic duo_unix_auth): same user, client address, server and
    time, so the two feeds join exactly."""
    app = _app_by_name(config, "UNIX Application")
    out = []
    for k in _xfeed_take("duo_unix_auth", "cisco_duo", limit=50):
        user = _user_from(sc, k["username"], config)
        loc = {"ip": k["client_ip"], "city": "", "state": "", "countryOrRegion": "",
               "asn": None, "isp": None}
        factor = _profile(user)["factor"]
        access = dict(_access_device(user, loc, sc, kind="unix"),
                      hostname=_unix_server_fqdn(config, host=k["host"]))
        out.append(_auth(config, user, app, datetime.fromtimestamp(k["ts"], tz=timezone.utc),
                         loc=loc, result="success",
                         reason="valid_passcode" if "passcode" in factor else "user_approved",
                         sc=sc, access=access, phone_loc=_phone_loc(user, _user_loc(user))))
    return out


def _jsonl(records):
    return [json.dumps(r, separators=(", ", ": ")) for r in records]


# ── Identity ────────────────────────────────────────────────────────────────────────────

def _session(context):
    return (context or {}).get("session_context") if isinstance(context, dict) else None


def _user_from(sc, username, config=None):
    """Flat identity for `username`: session_context first, then config user_profiles."""
    info = su.get_user_by_name(sc, username, "laptop") if sc else None
    prof = (sc or {}).get(username) or ((config or {}).get("user_profiles") or {}).get(username) or {}
    info = dict(info or {})
    info.setdefault("username", username)
    info["email"] = info.get("email") or prof.get("email") or f"{username}@examplecorp.com"
    info["display_name"] = info.get("display_name") or prof.get("display_name") or username
    info["department"] = info.get("department") or prof.get("department") or "Unknown"
    if not info.get("os_type"):
        dev = next((d for d in prof.get("devices", []) if d.get("is_primary")), None) or {}
        info["os_type"] = dev.get("os_type") or prof.get("primary_os_type")
        info["os_version"] = dev.get("os_version") or prof.get("primary_os_version")
        info["hostname"] = info.get("hostname") or dev.get("hostname") or prof.get("primary_hostname")
    return info


def _office_city(user):
    try:
        return ac.office_for(user)["city"]
    except Exception:
        return "Columbus"


def _pick_user(config, sc, working_hours=True):
    """A benign user. Bad User focus wins. Otherwise favour users whose office is in
    working hours, so the per-user hours baseline is real; None when nobody is (night
    and weekend volume drops instead of shifting everyone's activity to 3 a.m.)."""
    f = su.focus_user()
    if f:
        return _user_from(sc, f["username"], config)
    if not sc:
        return None
    for _ in range(6):
        info = su.correlated_or_random_user(sc)
        if not info:
            return None
        user = _user_from(sc, info["username"], config)
        if not working_hours or _is_working_time(_office_city(user)):
            return user
        if random.random() < 0.05:            # the odd late or weekend login
            return user
    return None


def _pick_any_active(sc, config):
    if not sc:
        return None
    info = su.get_random_user(sc)
    return _user_from(sc, info["username"], config) if info else None


def _sample_users(sc, config, k):
    names = list(su.pickable_users(sc)) if sc else []
    if not names:
        return []
    return [_user_from(sc, u, config) for u in random.sample(names, min(k, len(names)))]


# ── Per-user Duo profile (stable) ───────────────────────────────────────────────────────

_PHONE_CC = {"GB": ("+44", "7700 900{:03d}"), "IE": ("+353", "85 555 0{:03d}"),
             "CA": ("+1", "416-555-0{:03d}"), "US": ("+1", "{area}-555-0{:03d}")}
_US_AREA = {"Columbus": "614", "New York": "212", "Atlanta": "404", "Chicago": "312",
            "Austin": "512", "Seattle": "206", "Fremont": "510"}


def _phone_number(user):
    """E.164-style number in the fictional 555-01xx / Ofcom 7700 900xxx ranges."""
    city = _office_city(user)
    try:
        cc = ac.office_for(user)["countryOrRegion"]
    except Exception:
        cc = "US"
    prefix, pat = _PHONE_CC.get(cc, _PHONE_CC["US"])
    n = _h("phone:" + user["username"]) % 1000 if cc == "GB" else _h("phone:" + user["username"]) % 100
    return f"{prefix} " + pat.format(n, area=_US_AREA.get(city, "614"))


_PROFILE: dict = {}


def _profile(user):
    """The user's Duo enrolment: keys, phone, primary factor and Duo Desktop presence."""
    un = user["username"]
    hit = _PROFILE.get(un)
    if hit:
        return hit
    seed = _h("duoprof:" + un)
    dept = user.get("department") or "Unknown"
    phone_os = "iOS" if seed % 100 < 58 else "Android"
    number = _phone_number(user)
    first = (user.get("display_name") or un).split(" ")[0]
    style = seed % 3
    if style == 0:
        phone_name = number
    elif style == 1:
        model = "iPhone" if phone_os == "iOS" else random.Random(seed).choice(["Pixel 8", "Galaxy S24"])
        phone_name = f"{first}'s {model} ({number.split(' ', 1)[1]})"
    else:
        phone_name = f"{first}'s Phone"
    roll = (seed >> 8) % 100
    if dept in ("IT", "Security") and roll < 30:
        factor = "WebAuthn Security Key"
    elif roll < 72:
        factor = "duo_push"
    elif roll < 82:
        factor = "verified_duo_push"
    elif roll < 92:
        factor = "duo_mobile_passcode"
    elif roll < 97:
        factor = "sms_passcode"
    else:
        factor = "phone_call"
    os_type = (user.get("os_type") or "").lower()
    managed = os_type in ("windows", "macos")
    prof = {
        "user_key": _duo_key("DU", un),
        "phone_key": _duo_key("DP", un),
        "phone_name": phone_name,
        "phone_number": number,
        "phone_os": phone_os,
        "factor": factor,
        "duo_desktop": managed and (seed >> 16) % 100 < 65,
        "epkey": _duo_key("EP", f"{un}:{user.get('hostname')}"),
        "groups": ["Duo Users", f"{dept} Users", "VPN Users"],
    }
    _PROFILE[un] = prof
    return prof


# ── Applications ────────────────────────────────────────────────────────────────────────

def _apps(config):
    return _conf(config).get("applications") or _DEFAULT_APPLICATIONS


def _app_obj(name):
    return {"key": _duo_key("DI", name), "name": name}


def _user_apps(config, user):
    dept = user.get("department")
    return [a for a in _apps(config) if "*" in a["departments"] or dept in a["departments"]]


def _app_by_name(config, name):
    return next((a for a in _apps(config) if a["name"] == name), {"name": name, "kind": "web"})


def _web_apps(config, user=None):
    pool = _user_apps(config, user) if user else _apps(config)
    return [a for a in pool if a["kind"] == "web"] or [{"name": "Duo Central", "kind": "web"}]


def _rare_apps(config):
    return _conf(config).get("rare_applications") or _DEFAULT_RARE_APPS


# ── Locations ───────────────────────────────────────────────────────────────────────────

def _loc_from_ctx(ctx):
    """session_utils ip_ctx (country = ISO code) -> azure_common loc shape."""
    return {"ip": ctx.get("ip"), "city": ctx.get("city") or "", "state": ctx.get("state") or "",
            "countryOrRegion": ctx.get("country") or "", "asn": ctx.get("asn"), "isp": ctx.get("isp")}


def _location(loc):
    if not loc:
        return {"city": None, "country": None, "state": None}
    return {"city": loc.get("city") or None,
            "country": _country_name(loc.get("countryOrRegion")),
            "state": loc.get("state") or None}


def _user_loc(user):
    return ac.egress({"username": user["username"], "department": user.get("department") or "Unknown"})


def _phone_loc(user, access_loc):
    """Where the phone answering the push is: on the same Wi-Fi as the access device
    most of the time, else on the carrier network in the user's metro."""
    if random.random() < 0.6 or not ac.has_phone(user):
        return access_loc
    return ac.egress({"username": user["username"], "department": user.get("department") or "Unknown"},
                     remote_prob=0.0, mobile_prob=1.0)


def _hosting_loc():
    return ac.rare_asn_loc()


def _vpn_loc(config):
    return _loc_from_ctx(su.get_random_vpn_ip_ctx(config))


def _tor_loc(config):
    """A live Tor exit when config['tor_exit_nodes'] holds any (filled at startup from
    Onionoo), else a commercial-VPN exit: the threat then lands as a tunnel, not Tor."""
    nodes = (config or {}).get("tor_exit_nodes") or []
    if nodes:
        node = random.choice(nodes)
        if isinstance(node, dict):
            return {"ip": node.get("ip"), "city": "", "state": "",
                    "countryOrRegion": node.get("country") or "", "asn": node.get("asn"),
                    "isp": node.get("isp")}
        return {"ip": str(node), "city": "", "state": "", "countryOrRegion": "", "asn": None, "isp": None}
    return _vpn_loc(config)


# ── Access device ───────────────────────────────────────────────────────────────────────

def _parse_ua(ua):
    import re
    ua = ua or ""
    browser, version = None, None
    for name, pat in (("Edge", r"Edg/([\d.]+)"), ("Chrome", r"Chrome/([\d.]+)"),
                      ("Firefox", r"Firefox/([\d.]+)"), ("Safari", r"Version/([\d.]+).*Safari")):
        m = re.search(pat, ua)
        if m:
            browser, version = name, m.group(1)
            break
    if "Windows NT" in ua:
        os_, os_ver = "Windows", "10"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        m = re.search(r"Mac OS X ([\d_]+)", ua)
        os_, os_ver = "Mac OS X", (m.group(1).replace("_", ".") if m else "10.15.7")
    elif "iPhone" in ua or "iPad" in ua:
        m = re.search(r"OS ([\d_]+)", ua)
        os_, os_ver = "iOS", (m.group(1).replace("_", ".") if m else "17.5")
    elif "Android" in ua:
        m = re.search(r"Android ([\d.]+)", ua)
        os_, os_ver = "Android", (m.group(1) if m else "14")
    elif "Linux" in ua or "X11" in ua:
        os_, os_ver = "Linux", ""
    else:
        os_, os_ver = None, None
    return browser, version, os_, os_ver


_OS_FROM_PROFILE = {"windows": "Windows", "macos": "Mac OS X", "ubuntu": "Linux", "linux": "Linux"}
_CHROME_VERSIONS = ("130.0.0.0", "131.0.0.0", "132.0.0.0")


def _access_device(user, loc, sc, *, kind="web", override=None):
    """access_device for this sign-in. Browser and OS come from the user's sticky device
    agent (session_utils.get_user_agent) so they stay the same day after day; the OS
    version comes from the device profile where Duo Desktop reports it."""
    prof = _profile(user)
    if kind == "radius":
        # The Authentication Proxy passes only the client address on to Duo.
        dev = {"browser": None, "browser_version": None, "epkey": None, "flash_version": None,
               "hostname": None, "ip": loc.get("ip"), "is_encryption_enabled": "unknown",
               "is_firewall_enabled": "unknown", "is_password_set": "unknown",
               "java_version": None, "location": _location(loc), "os": None, "os_version": None,
               "security_agents": "unknown"}
        return dev
    ua = su.get_user_agent(sc, user["username"]) if sc else None
    browser, bver, os_, os_ver = _parse_ua(ua)
    ptype = (user.get("os_type") or "").lower()
    if ptype in _OS_FROM_PROFILE:
        ua_os, os_ = os_, _OS_FROM_PROFILE[ptype]
        if os_ == "Linux":
            os_ver = ""                    # Duo reports no version for desktop Linux
        elif user.get("os_version"):
            os_ver = str(user["os_version"])
        elif ua_os != os_:
            # The UA's version belongs to another OS: never pair "Linux" with "10".
            os_ver = {"Windows": "10", "Mac OS X": "10.15.7"}.get(os_)
        if browser == "Safari" and os_ != "Mac OS X":
            # Safari only runs on Apple devices; this user's laptop runs Chrome.
            browser = "Chrome"
            bver = _CHROME_VERSIONS[_h("duochrome:" + user["username"]) % len(_CHROME_VERSIONS)]
    desktop = prof["duo_desktop"] and kind in ("web", "rdp")
    dev = {
        "browser": browser if kind == "web" else None,
        "browser_version": bver if kind == "web" else None,
        "epkey": prof["epkey"] if desktop else None,
        "flash_version": "uninstalled",
        "hostname": user.get("hostname") if (desktop or kind == "rdp") else None,
        "ip": loc.get("ip"),
        "is_encryption_enabled": True if desktop else "unknown",
        "is_firewall_enabled": True if desktop else "unknown",
        "is_password_set": True if desktop else "unknown",
        "java_version": "uninstalled",
        "location": _location(loc),
        "os": os_,
        "os_version": os_ver,
        "security_agents": [] if desktop else "unknown",
    }
    if override:
        dev.update(override)
    return dev


def _auth_device(user, factor, phone_loc):
    prof = _profile(user)
    if factor in ("WebAuthn Security Key", "hardware_token"):
        return {"ip": None, "key": _duo_key("DH", user["username"]),
                "location": _location(None), "name": "Security Key", "serial": None,
                "type": "yk" if factor == "hardware_token" else None}
    # serial and type are documented on every auth_device and are null unless the factor
    # is a hardware token.
    if factor in ("remembered_device", "bypass_code", "Duo Directory Password", "not_available"):
        return {"ip": None, "key": None, "location": _location(None), "name": None,
                "serial": None, "type": None}
    if factor in ("sms_passcode", "phone_call"):
        return {"ip": None, "key": prof["phone_key"], "location": _location(None),
                "name": prof["phone_number"], "serial": None, "type": None}
    return {"ip": (phone_loc or {}).get("ip"), "key": prof["phone_key"],
            "location": _location(phone_loc), "name": prof["phone_name"],
            "serial": None, "type": None}


def _trust(level="NORMAL", reason=None, detectors=None, remember_reason="Known Access IP"):
    return {
        "more_secure_auth": {
            "detected_attack_detectors": list(detectors or []),
            "features_version": "3.0",
            "model_version": "2025.10.14.001",
            "policy_enabled": False,
            "preview_mode_enabled": False,
            "reason": reason or "Normal level of trust; no detection of known attack pattern",
            "trust_level": level,
        },
        "remember_me": {
            "features_version": "3.0",
            "model_version": "2025.10.14.001",
            "policy_enabled": False,
            "reason": remember_reason,
            "trust_level": "NORMAL" if remember_reason == "Known Access IP" else "LOW",
        },
    }


# ── Record builders ─────────────────────────────────────────────────────────────────────

def _auth(config, user, app, dt, *, loc, result, reason, factor=None, sc=None,
          access=None, phone_loc=None, trust=None, event_type="authentication",
          username=None, email=None, user_key=None, groups=None, ood=None):
    """One Authentication Logs v2 record."""
    prof = _profile(user) if user else None
    factor = factor or (prof["factor"] if prof else "duo_push")
    kind = app.get("kind", "web")
    if access is None:
        access = _access_device(user, loc, sc, kind=kind) if user else {
            "browser": None, "browser_version": None, "epkey": None, "flash_version": None,
            "hostname": None, "ip": loc.get("ip"), "is_encryption_enabled": "unknown",
            "is_firewall_enabled": "unknown", "is_password_set": "unknown", "java_version": None,
            "location": _location(loc), "os": None, "os_version": None, "security_agents": "unknown"}
    if kind == "unix" and not access.get("hostname"):
        # pam_duo sends the server's own FQDN as `hostname` (duo_unix lib/duo.c) next to
        # the SSH client's address, so the record names the Linux server signed in to.
        access = dict(access, hostname=_unix_server_fqdn(config, user))
    un = username or user["username"]
    rec = {
        "access_device": access,
        "adaptive_trust_assessments": (trust or _trust()) if kind == "web" else {},
        "alias": "",
        "application": _app_obj(app["name"]),
        "auth_device": _auth_device(user, factor, phone_loc or loc) if user else
                       {"ip": None, "key": None, "location": _location(None), "name": None,
                        "serial": None, "type": None},
        "email": email if email is not None else (user or {}).get("email", f"{un}@examplecorp.com"),
        "event_type": event_type,
        "eventtype": "authentication",
        "factor": factor,
        "ood_software": ood,
        "reason": reason,
        "result": result,
        "trusted_endpoint_status": ("trusted" if (prof and prof["duo_desktop"] and kind == "web")
                                    else "not trusted" if kind == "web" else "unknown"),
        "txid": str(uuid.uuid4()),
        "user": {"groups": groups if groups is not None else (prof["groups"] if prof else []),
                 "key": user_key or (prof["user_key"] if prof else _duo_key("DU", un)),
                 "name": un},
    }
    if kind == "web":
        rec["passport_assessment"] = {"is_supported": False, "reason": "absent_health_report"}
    return _stamp(rec, dt, config)


def _admin(config, dt, action, username, obj, description=None):
    rec = {"action": action,
           "description": json.dumps(description) if description is not None else None,
           "eventtype": "administrator", "object": obj, "username": username}
    return _stamp(rec, dt, config)


def _national(number):
    """The Admin Panel's display form of a phone, used as `object`: '614-555-0040'."""
    return number.split(" ", 1)[1] if " " in number else number


def _phone_desc(number, os_name):
    """phone_create description, with the keys and order of a real Duo record."""
    cc = number.split(" ", 1)[0].lstrip("+")
    return {"manufacturer": None, "number": number.replace(" ", "").replace("-", ""),
            "extension": "", "os_version": None, "biometrics_status": "Unknown",
            "os": os_name, "model": None, "tampered_status": "Unknown",
            "passcode_status": "Unknown", "country_code": cc}


def _sync_ref():
    return uuid.uuid4().hex


def _duration(lo, hi):
    s = random.randint(lo, hi)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _telephony(config, dt, phone, type_="sms", context="authentication", credits=1):
    rec = {"context": context, "credits": credits, "eventtype": "telephony",
           "phone": phone.replace(" ", "").replace("-", ""), "type": type_}
    return _stamp(rec, dt, config)


# ── Benign ──────────────────────────────────────────────────────────────────────────────

def _benign_app_and_loc(config, user):
    """Pick the app this sign-in is for and the source it comes from. The VPN is used
    from outside the office; SSH and RDP come from inside; web apps from wherever."""
    loc = _user_loc(user)
    at_office = loc.get("ip") == ac.office_egress(user).get("ip")
    apps = _user_apps(config, user)
    weights = []
    for a in apps:
        if a["name"] == _PORTAL_APP:
            weights.append(_PORTAL_WEIGHT)
        elif a["kind"] == "radius":
            weights.append(0 if at_office else 6)
        elif a["kind"] in ("unix", "rdp"):
            weights.append(3)
        else:
            weights.append(2)
    # A department whose only Duo-protected app is the VPN has nothing to sign in to at
    # the office. The self-service portal is an occasional visit, not their daily app.
    work = sum(w for a, w in zip(apps, weights) if a["name"] != _PORTAL_APP)
    if not work and random.random() >= _PORTAL_ONLY_VISIT:
        return None, None
    if not any(weights):
        weights = [1] * len(apps)
    app = random.choices(apps, weights=weights, k=1)[0]
    if app["kind"] in ("unix", "rdp"):
        internal = (su.focus_source_ip() if su.focus_user() else None) or user.get("ip")
        loc = {"ip": internal or "10.0.20.15", "city": "", "state": "", "countryOrRegion": "",
               "asn": None, "isp": None}
    return app, loc


def _benign_auth(config, sc):
    for _ in range(6):
        user = _pick_user(config, sc)
        if not user:
            return []
        app, loc = _benign_app_and_loc(config, user)
        if app:
            break
    else:
        return []
    prof = _profile(user)
    internal = app["kind"] in ("unix", "rdp")
    phone_loc = _phone_loc(user, _user_loc(user) if internal else loc)
    factor = prof["factor"]
    roll = random.random()
    now = datetime.now(timezone.utc)
    if app["kind"] == "web" and roll < 0.18:
        return [_auth(config, user, app, now, loc=loc, result="success", reason="remembered_device",
                      factor="remembered_device", sc=sc)]
    if roll < 0.24:
        # A missed push or a fat-fingered passcode, then the real approval.
        t1, t2 = _times(2, gap=(20, 70))
        if factor in ("duo_mobile_passcode", "sms_passcode"):
            first = ("denied", "invalid_passcode")
        else:
            first = random.choice([("denied", "no_response"), ("denied", "user_cancelled"),
                                   ("denied", "user_mistake")])
        return [_auth(config, user, app, t1, loc=loc, result=first[0], reason=first[1], sc=sc,
                      phone_loc=phone_loc),
                _auth(config, user, app, t2, loc=loc, result="success",
                      reason="valid_passcode" if "passcode" in factor else "user_approved",
                      sc=sc, phone_loc=phone_loc)]
    reason = "valid_passcode" if "passcode" in factor else "user_approved"
    out = []
    if factor in ("sms_passcode", "phone_call"):
        out.append(_telephony(config, now - timedelta(seconds=random.uniform(8, 40)),
                              prof["phone_number"], "sms" if factor == "sms_passcode" else "phone"))
    out.append(_auth(config, user, app, now, loc=loc, result="success", reason=reason, sc=sc,
                     phone_loc=phone_loc))
    return out


def _it_admins(sc, config):
    names = [u for u, p in (sc or {}).items() if p.get("department") == "IT"]
    return names or ["it.admin"]


def _duo_admin_count(sc, config):
    """Duo administrators synced from AD: a small slice of IT, not the whole department."""
    return max(3, min(25, len(_it_admins(sc, config)) // 8))


_ADMIN_ROLES = ("Help Desk", "User Manager", "Application Manager", "Administrator", "Owner")


def _admin_role(username):
    return _ADMIN_ROLES[_h("duorole:" + username) % len(_ADMIN_ROLES)]


def _sync_dc(config):
    """The directory sync's configured name: the DC the Authentication Proxy reads from."""
    fqdn = (config.get("windows_events_config") or {}).get("domain_controller_hostname") or "DC01"
    return fqdn.split(".")[0].upper()


def _benign_admin(config, sc):
    now = datetime.now(timezone.utc)
    roll = random.random()
    if roll < 0.30:
        # User directory sync, shaped like real admin logs: the sync's name is both the
        # object and the "AD User Sync: <name>" username; only the finish is logged, plus a
        # user_update per changed user, all sharing one Sync Ref. Code.
        dc = _sync_dc(config)
        sync_user, ref = f"AD User Sync: {dc}", _sync_ref()
        changed = []
        for _ in range(random.choice((0, 0, 1, 1, 2, 3))):
            t = _pick_any_active(sc, config)
            if t:
                changed.append(t)
        seen = len(su.pickable_users(sc)) if sc else 500
        out = [_admin(config, now - timedelta(seconds=random.uniform(1, 5)), "user_update",
                      sync_user, t["username"],
                      random.choice(({"realname": t["display_name"]}, {"email": t["email"]}))
                      | {"Sync Ref. Code": ref}) for t in changed]
        out.append(_admin(config, now, "ad_sync_finish", sync_user, dc,
                          {"Duration": _duration(8, 40), "Users added": 0,
                           "Users modified": len(changed), "Users seen": seen,
                           "Users removed": 0, "Sync Ref. Code": ref}))
        return out
    if roll < 0.35:
        # Admin directory sync: a begin/finish pair with object "AD Admin Sync".
        sync, ref = "AD Admin Sync: AD Admin Sync", _sync_ref()
        return [_admin(config, now - timedelta(seconds=random.uniform(1, 4)), "admin_sync_begin",
                       sync, "AD Admin Sync", {"Sync Ref. Code": ref}),
                _admin(config, now, "admin_sync_finish", sync, "AD Admin Sync",
                       {"Duration": _duration(1, 4), "Admins added": 0, "Admins modified": 0,
                        "Admins seen": _duo_admin_count(sc, config), "Admins removed": 0,
                        "Errors": "", "Sync Ref. Code": ref})]
    admin = random.choice(_it_admins(sc, config))
    admin_user = _user_from(sc, admin, config)
    if roll < 0.65:
        loc = ac.office_egress(admin_user)
        prof = _profile(admin_user)
        by_sms = prof["factor"] == "sms_passcode" or random.random() < 0.1
        out = []
        if by_sms:
            # The Admin Panel login passcode goes out by SMS: a telephony record first.
            out.append(_telephony(config, now - timedelta(seconds=random.uniform(10, 40)),
                                  prof["phone_number"], "sms", "administrator login"))
        desc = {"ip_address": loc["ip"], "role": _admin_role(admin),
                "device": _national(prof["phone_number"]), "factor": "sms" if by_sms else "push"}
        # Admins mostly reach the Admin Panel through Okta SSO; a few use a Duo password.
        if random.random() < 0.85:
            desc |= {"saml_idp": "Okta", "primary_auth_method": "Single Sign-On"}
        else:
            desc["primary_auth_method"] = "Password"
        out.append(_admin(config, now, "admin_login", admin_user["display_name"], None, desc))
        return out
    target = _pick_any_active(sc, config)
    if not target:
        return []
    if roll < 0.85:
        # Help desk: re-enable a locked-out user, or correct an email address.
        change = random.choice(({"status": "Active"}, {"email": target["email"]}))
        return [_admin(config, now, "user_update", admin_user["display_name"], target["username"],
                       change)]
    prof = _profile(target)
    return [_admin(config, now, "phone_update", admin_user["display_name"],
                   _national(prof["phone_number"]),
                   {"postdelay": "0", "predelay": "0", "platform": prof["phone_os"]})]


def _benign_enrollment(config, sc):
    """A new hire's first Duo enrolment on their first working days."""
    if not sc:
        return []
    names = [u for u in su.pickable_users(sc) if su.is_new_hire(u)]
    if not names:
        return []
    user = _user_from(sc, random.choice(names), config)
    loc = ac.office_egress(user)
    app = _app_by_name(config, "Duo Central")
    prof = _profile(user)
    t1, t2, t3 = _times(3, gap=(40, 180))
    # The activation link goes out by SMS, the new phone is recorded, then the user enrols.
    return [_telephony(config, t1, prof["phone_number"], "sms", "enrollment"),
            _admin(config, t2, "phone_create", user["username"], _national(prof["phone_number"]),
                   _phone_desc(prof["phone_number"], prof["phone_os"])),
            _auth(config, user, app, t3, loc=loc, result="success",
                  reason=None, factor="not_available", sc=sc, event_type="enrollment")]


def _generate_benign(config, sc):
    if su.focus_user():
        # Bad User: only the target's own sign-ins (no AD sync, help desk or enrolments).
        return _benign_auth(config, sc)
    r = random.random()
    if r < 0.03:
        return _benign_admin(config, sc)
    if r < 0.035:
        return _benign_enrollment(config, sc)
    return _benign_auth(config, sc)


# ── Threat helpers ──────────────────────────────────────────────────────────────────────

def _victim(config, sc):
    f = su.focus_user()
    if f:
        return _user_from(sc, f["username"], config)
    return _pick_any_active(sc, config)


def _attack_access(loc, browser="Chrome", bver="131.0.0.0", os_="Windows", os_ver="10"):
    return {"browser": browser, "browser_version": bver, "epkey": None, "flash_version": "uninstalled",
            "hostname": None, "ip": loc.get("ip"), "is_encryption_enabled": "unknown",
            "is_firewall_enabled": "unknown", "is_password_set": "unknown",
            "java_version": "uninstalled", "location": _location(loc), "os": os_,
            "os_version": os_ver, "security_agents": "unknown"}


def _pw_fail(config, user, app, dt, loc, sc, access=None):
    """A failed primary (Duo SSO directory password) sign-in."""
    return _auth(config, user, app, dt, loc=loc, result="denied", reason="credential_denied",
                 factor="Duo Directory Password", sc=sc,
                 access=access or _attack_access(loc),
                 trust=_trust("LOW", "Consecutive failures", ["CONSECUTIVE_FAILURES"], "Novel Access IP"))


def _ok(config, user, app, dt, loc, sc, *, access=None, trust=None, phone_loc=None, reason="user_approved"):
    return _auth(config, user, app, dt, loc=loc, result="success", reason=reason, sc=sc,
                 access=access, trust=trust, phone_loc=phone_loc)


# ── Threats: the 25 Cortex Duo analytics ───────────────────────────────────────────────

def _t_brute_force(config, sc):
    user = _victim(config, sc)
    app = random.choice(_web_apps(config, user))
    loc = _hosting_loc()
    n = random.randint(10, 18)
    ts = _times(n + 1, gap=(3, 12))
    acc = _attack_access(loc)
    out = [_pw_fail(config, user, app, t, loc, sc, acc) for t in ts[:-1]]
    out.append(_ok(config, user, app, ts[-1], loc, sc, access=acc, phone_loc=_user_loc(user),
                   trust=_trust("LOW", "Consecutive failures", ["CONSECUTIVE_FAILURES"], "Novel Access IP")))
    return out


def _t_intense_failures(config, sc):
    """High-volume failures from one source against a set of accounts, one success."""
    loc = _hosting_loc()
    acc = _attack_access(loc, browser="Firefox", bver="115.0", os_="Linux", os_ver="")
    users = _sample_users(sc, config, random.randint(15, 30))
    if not users:
        return []
    app = random.choice(_web_apps(config))
    events = []
    for u in users:
        events += [(u, "fail")] * random.randint(2, 4)
    random.shuffle(events)
    events.append((random.choice(users), "ok"))
    ts = _times(len(events), gap=(0.5, 3))
    out = []
    for (u, kind), t in zip(events, ts):
        out.append(_pw_fail(config, u, app, t, loc, sc, acc) if kind == "fail"
                   else _ok(config, u, app, t, loc, sc, access=acc, phone_loc=_user_loc(u)))
    return out


def _t_password_spray(config, sc):
    loc = _hosting_loc()
    acc = _attack_access(loc)
    users = _sample_users(sc, config, random.randint(25, 60))
    if not users:
        return []
    app = random.choice(_web_apps(config))
    ts = _times(len(users) + 1, gap=(1, 6))
    out = [_pw_fail(config, u, app, t, loc, sc, acc) for u, t in zip(users, ts)]
    win = random.choice(users)
    out.append(_ok(config, win, app, ts[-1], loc, sc, access=acc, phone_loc=_user_loc(win)))
    return out


def _t_ip_rotation(config, sc):
    """A spray across many accounts that rotates through addresses in one hosting ASN."""
    base = _hosting_loc()
    prefix = base["ip"].rsplit(".", 1)[0]
    ips = [f"{prefix}.{o}" for o in random.sample(range(2, 254), random.randint(5, 9))]
    users = _sample_users(sc, config, random.randint(12, 25))
    if not users:
        return []
    app = random.choice(_web_apps(config))
    ts = _times(len(users) + 1, gap=(1, 5))
    out = []
    for i, (u, t) in enumerate(zip(users, ts)):
        loc = dict(base, ip=ips[i % len(ips)])
        out.append(_pw_fail(config, u, app, t, loc, sc, _attack_access(loc)))
    win = random.choice(users)
    loc = dict(base, ip=ips[-1])
    out.append(_ok(config, win, app, ts[-1], loc, sc, access=_attack_access(loc), phone_loc=_user_loc(win)))
    return out


_TOR_HISTORY = set()


def _t_tor(config, sc):
    user = _victim(config, sc)
    if sc and not su.focus_user():
        fresh = [u for u in su.pickable_users(sc) if u not in _TOR_HISTORY]
        if fresh:
            user = _user_from(sc, random.choice(fresh), config)
    _TOR_HISTORY.add(user["username"])
    loc = _tor_loc(config)
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_attack_access(loc, browser="Firefox", bver="128.0", os_="Windows", os_ver="10"),
                phone_loc=_user_loc(user),
                trust=_trust("LOW", "Anonymous network", [], "Novel Access IP"))]


def _t_tunnel(config, sc):
    user = _victim(config, sc)
    loc = _vpn_loc(config)
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=_user_loc(user),
                trust=_trust("LOW", "Anonymous network", [], "Novel Access IP"))]


def _t_suspicious_asn(config, sc):
    user = _victim(config, sc)
    loc = _hosting_loc()
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=_user_loc(user),
                trust=_trust("LOW", "Novel ASN", ["NOVEL_ASN"], "Novel Access IP"))]


def _t_first_asn_user(config, sc):
    """A residential ISP in another metro: new for this user, ordinary for the org."""
    user = _victim(config, sc)
    home_city = _office_city(user)
    other = [c for c in ac.HOME_POOLS if c != home_city] or list(ac.HOME_POOLS)
    metro = random.choice(other)
    isp, asn, block, city, state, _lat, _lon = random.choice(ac.HOME_POOLS[metro])
    country = next((o["countryOrRegion"] for o in ac.OFFICES if o["city"] == metro), "US")
    loc = {"ip": f'{block.rsplit(".", 1)[0]}.{random.randint(3, 252)}', "city": city, "state": state,
           "countryOrRegion": country, "asn": asn, "isp": isp}
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=loc,
                trust=_trust("NORMAL", None, [], "Novel Access IP"))]


def _t_first_asn_org(config, sc):
    user = _victim(config, sc)
    loc = ac.rare_asn_loc()
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=_user_loc(user),
                trust=_trust("LOW", "Novel ASN", ["NOVEL_ASN"], "Novel Access IP"))]


def _t_impossible_travel(config, sc):
    user = _victim(config, sc)
    app = random.choice(_web_apps(config, user))
    home = _user_loc(user)
    # Not RU: that is the suspicious-country threat's signal, keep the two apart.
    far = ac.rare_asn_loc(country=random.choice(["JP", "SG", "AU"]))
    t1, t2 = _times(2, gap=(240, 900))
    return [_ok(config, user, app, t1, home, sc, phone_loc=home),
            _ok(config, user, app, t2, far, sc, access=_access_device(user, far, sc, kind="web"),
                phone_loc=home, trust=_trust("LOW", "Unrealistic travel", ["UNREALISTIC_TRAVEL"], "Novel Access IP"))]


def _t_possible_travel(config, sc):
    user = _victim(config, sc)
    app = random.choice(_web_apps(config, user))
    home = _user_loc(user)
    away = ac.rare_asn_loc(country=random.choice(["DE", "FR", "NL", "IT"]))
    t1, t2 = _times(2, gap=(2700, 5400))
    return [_ok(config, user, app, t1, home, sc, phone_loc=home),
            _ok(config, user, app, t2, away, sc, access=_access_device(user, away, sc, kind="web"),
                phone_loc=away, trust=_trust("LOW", "Device distance", [], "Novel Access IP"))]


def _t_new_country(config, sc):
    """A country new for the user but one the org already works from (another office)."""
    user = _victim(config, sc)
    try:
        mine = ac.office_for(user)["countryOrRegion"]
    except Exception:
        mine = "US"
    sites = [o for o in ac.OFFICES if o["countryOrRegion"] != mine] or ac.OFFICES
    site = random.choice(sites)
    loc = {"ip": random.choice(site["ips"]), "city": site["city"], "state": site["state"],
           "countryOrRegion": site["countryOrRegion"], "asn": site["asn"], "isp": site["isp"]}
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=loc)]


def _t_first_country_org(config, sc):
    pool = _conf(config).get("org_first_country_pool") or ["KR", "SG", "MD"]
    user = _victim(config, sc)
    loc = ac.rare_asn_loc(country=random.choice(pool))
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, kind="web"), phone_loc=_user_loc(user),
                trust=_trust("LOW", "Novel country", [], "Novel Access IP"))]


def _t_suspicious_country(config, sc):
    """An attempt from a sanctioned/high-risk country, blocked by policy."""
    user = _victim(config, sc)
    loc = ac.rare_asn_loc(country="RU")
    app = random.choice(_web_apps(config, user))
    return [_auth(config, user, app, datetime.now(timezone.utc), loc=loc, result="denied",
                  reason="location_restricted", sc=sc, access=_attack_access(loc),
                  trust=_trust("LOW", "Restricted location", [], "Novel Access IP"))]


_ABNORMAL_OS = [("Linux", "", "Firefox", "128.0"), ("Chrome OS", "15917.71.0", "Chrome", "131.0.6778.86"),
                ("Windows", "7", "Chrome", "109.0.5414.120"), ("Linux", "", "Chrome", "120.0.6099.71")]


def _t_abnormal_os(config, sc):
    user = _victim(config, sc)
    loc = _user_loc(user)
    mine = (_access_device(user, loc, sc).get("os") or "")
    choices = [c for c in _ABNORMAL_OS if c[0] != mine] or _ABNORMAL_OS
    os_, ver, br, bver = random.choice(choices)
    app = random.choice(_web_apps(config, user))
    acc = _access_device(user, loc, sc, override={"os": os_, "os_version": ver, "browser": br,
                                                  "browser_version": bver, "epkey": None,
                                                  "hostname": None})
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc, access=acc, phone_loc=loc)]


def _t_new_os(config, sc):
    """A mobile browser for a user whose sign-ins have only ever come from a computer."""
    user = _victim(config, sc)
    loc = _user_loc(user)
    prof = _profile(user)
    if prof["phone_os"] == "iOS":
        ov = {"os": "iOS", "os_version": "18.1.1", "browser": "Mobile Safari", "browser_version": "18.1"}
    else:
        ov = {"os": "Android", "os_version": "15", "browser": "Chrome Mobile", "browser_version": "131.0.6778.81"}
    ov.update({"epkey": None, "hostname": None})
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc,
                access=_access_device(user, loc, sc, override=ov), phone_loc=loc)]


_SCRIPTED_CLIENTS = [("python-requests", "2.32.3"), ("curl", "8.7.1"), ("Go-http-client", "1.1"),
                     ("HeadlessChrome", "131.0.6778.85"), ("PostmanRuntime", "7.42.0")]


def _t_abnormal_ua(config, sc):
    user = _victim(config, sc)
    loc = _hosting_loc()
    br, bver = random.choice(_SCRIPTED_CLIENTS)
    app = random.choice(_web_apps(config, user))
    acc = _attack_access(loc, browser=br, bver=bver, os_=None, os_ver=None)
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc, access=acc,
                phone_loc=_user_loc(user))]


def _t_multi_unusual(config, sc):
    """4-6 apps outside the user's entitlements in a short burst, from their own egress."""
    user = _victim(config, sc)
    mine = {a["name"] for a in _user_apps(config, user)}
    pool = [a["name"] for a in _apps(config) if a["name"] not in mine] + list(_rare_apps(config))
    names = random.sample(pool, min(len(pool), random.randint(4, 6)))
    loc = _user_loc(user)
    ts = _times(len(names), gap=(15, 90))
    return [_ok(config, user, {"name": n, "kind": "web"}, t, loc, sc, phone_loc=loc)
            for n, t in zip(names, ts)]


def _t_first_resource_org(config, sc):
    user = _victim(config, sc)
    loc = _user_loc(user)
    app = {"name": ac.rare_app_name(), "kind": "web"}
    return [_ok(config, user, app, datetime.now(timezone.utc), loc, sc, phone_loc=loc)]


def _night_offices(now=None):
    now = now or datetime.now(timezone.utc)
    return [c for c in _OFFICE_TZ if 1 <= _local_now(c, now).hour < 5]


def _t_unusual_time(config, sc):
    """A sign-in at 01:00-04:59 in the user's office local time. The user is drawn from
    an office where it is that hour now, so the record needs no back-dated timestamp.
    The paced picker only chooses this threat while some office is in that window; a
    forced fire outside it uses the office nearest to night and may not alert."""
    now = datetime.now(timezone.utc)
    f = su.focus_user()
    if f:
        user = _user_from(sc, f["username"], config)
    else:
        def night_score(city):
            h = _local_now(city, now).hour
            return 0 if 1 <= h < 5 else min(abs(h - 3), 24 - abs(h - 3))
        cities = sorted(_OFFICE_TZ, key=night_score)
        best = [c for c in cities if night_score(c) == night_score(cities[0])]
        names = [u for u in (su.pickable_users(sc) if sc else [])
                 if su.user_office(u) in best]
        user = _user_from(sc, random.choice(names), config) if names else _victim(config, sc)
    loc = _user_loc(user)
    app = random.choice(_web_apps(config, user))
    return [_ok(config, user, app, now, loc, sc, phone_loc=loc)]


def _honey_users(config):
    return _conf(config).get("honey_users") or _DEFAULT_HONEY_USERS


def _t_honey(config, sc):
    un = random.choice(_honey_users(config))
    loc = _hosting_loc()
    app = random.choice(_web_apps(config))
    return [_auth(config, None, app, datetime.now(timezone.utc), loc=loc, result="denied",
                  reason="credential_denied", factor="Duo Directory Password", username=un,
                  email=f"{un}@examplecorp.com", groups=["Duo Users"])]


def _t_machine_account(config, sc):
    roles = list(((config or {}).get("server_roles") or {}).keys()) or ["app01", "sql01"]
    un = random.choice(roles).upper() + "$"
    loc = {"ip": ((config or {}).get("server_roles") or {}).get(un[:-1].lower(), "10.0.20.16"),
           "city": "", "state": "", "countryOrRegion": "", "asn": None, "isp": None}
    app = _app_by_name(config, "Microsoft RDP")
    return [_auth(config, None, app, datetime.now(timezone.utc), loc=loc, result="success",
                  reason="bypass_user", factor="not_available", username=un, email="",
                  groups=["Duo Users"])]


def _t_service_account(config, sc):
    un = random.choice(_conf(config).get("service_accounts") or _DEFAULT_SERVICE_ACCOUNTS)
    jump = ((config.get("management_plane") or {}).get("jump_hosts") or ["10.0.30.30"])
    loc = {"ip": random.choice(jump), "city": "", "state": "", "countryOrRegion": "",
           "asn": None, "isp": None}
    app = _app_by_name(config, "UNIX Application")
    return [_auth(config, None, app, datetime.now(timezone.utc), loc=loc, result="success",
                  reason="bypass_user", factor="not_available", username=un, email="",
                  groups=["Duo Users", "Service Accounts"])]


_DEPARTED: dict = {}


def _departed_users(config):
    key = id(config)
    if key not in _DEPARTED:
        _DEPARTED[key] = [u for u in ((config or {}).get("user_profiles") or {})
                          if ac.lifecycle_cohort(u) == "departed"]
    return _DEPARTED[key]


def _t_disabled_user(config, sc):
    names = _departed_users(config)
    if not names:
        return []
    user = _user_from(sc, random.choice(names), config)
    loc = _user_loc(user)
    app = random.choice(_web_apps(config, user))
    return [_auth(config, user, app, datetime.now(timezone.utc), loc=loc, result="denied",
                  reason="user_disabled", sc=sc)]


# ── Threats: Duo-only (background, feed correlation rules) ──────────────────────────────

def _t_push_fatigue(config, sc):
    user = _victim(config, sc)
    loc = _hosting_loc()
    app = random.choice(_web_apps(config, user))
    acc = _attack_access(loc)
    n = random.randint(6, 12)
    ts = _times(n + 1, gap=(25, 70))
    phone = _user_loc(user)
    tr = _trust("LOW", "Push harassment", ["PUSH_HARASSMENT"], "Novel Access IP")
    out = [_auth(config, user, app, t, loc=loc, result="denied",
                 reason=random.choice(["no_response", "user_cancelled"]), factor="duo_push",
                 sc=sc, access=acc, phone_loc=phone, trust=tr) for t in ts[:-1]]
    out.append(_auth(config, user, app, ts[-1], loc=loc, result="success", reason="user_approved",
                     factor="duo_push", sc=sc, access=acc, phone_loc=phone, trust=tr))
    return out


def _t_fraud_report(config, sc):
    user = _victim(config, sc)
    loc = _hosting_loc()
    app = random.choice(_web_apps(config, user))
    return [_auth(config, user, app, datetime.now(timezone.utc), loc=loc, result="fraud",
                  reason="user_marked_fraud", factor="duo_push", sc=sc, access=_attack_access(loc),
                  phone_loc=_user_loc(user),
                  trust=_trust("LOW", "User marked fraud", ["USER_MARKED_FRAUD"], "Novel Access IP"))]


def _t_new_phone_takeover(config, sc):
    """Help desk adds a new phone (social-engineered), then it approves a sign-in from
    attacker infrastructure."""
    user = _victim(config, sc)
    admin = _user_from(sc, random.choice(_it_admins(sc, config)), config)
    loc = _hosting_loc()
    new_number = f"+44 7700 900{random.randint(500, 999)}"
    t1, t_verify, t2 = _times(3, gap=(120, 450))
    app = random.choice(_web_apps(config, user))
    rec = _auth(config, user, app, t2, loc=loc, result="success", reason="user_approved",
                factor="duo_push", sc=sc, access=_attack_access(loc))
    rec["auth_device"] = {"ip": loc.get("ip"), "key": _duo_key("DP", user["username"] + ":new"),
                          "location": _location(loc), "name": new_number,
                          "serial": None, "type": None}
    return [_admin(config, t1, "phone_create", admin["display_name"], _national(new_number),
                   _phone_desc(new_number, "Generic Smartphone")),
            # Attaching the phone to the victim is logged as a user_update on them.
            _admin(config, t1 + timedelta(seconds=random.uniform(3, 15)), "user_update",
                   admin["display_name"], user["username"], {"phones": ""}),
            # Duo texts the new number to verify it before it is activated.
            _telephony(config, t_verify, new_number, "sms", "verify"),
            rec]


def _t_bypass_code(config, sc):
    user = _victim(config, sc)
    admin = _user_from(sc, random.choice(_it_admins(sc, config)), config)
    loc = _hosting_loc()
    t1, t2 = _times(2, gap=(120, 600))
    app = random.choice(_web_apps(config, user))
    # Bypass codes are issued from the user's page, so the admin log records a user_update
    # (a documented action); the description keys are best effort.
    return [_admin(config, t1, "user_update", admin["display_name"], user["username"],
                   {"bypass_codes": 1, "remaining_uses": 1, "valid_secs": 3600}),
            _auth(config, user, app, t2, loc=loc, result="success", reason="valid_passcode",
                  factor="bypass_code", sc=sc, access=_attack_access(loc))]


def _t_sms_pumping(config, sc):
    """Toll fraud: a burst of SMS passcodes to premium international numbers."""
    numbers = [f"+{random.choice(['371', '370', '355', '993', '882'])}{random.randint(10000000, 99999999)}"
               for _ in range(random.randint(3, 6))]
    ts = _times(random.randint(12, 25), gap=(2, 15))
    return [_telephony(config, t, random.choice(numbers), "sms", "authentication",
                       random.choice([1, 2, 3])) for t in ts]


def _t_policy_weakened(config, sc):
    """An admin relaxes a high-value application's policy: unenrolled users allowed,
    remembered devices for 30 days. Logged as integration_update (a documented action);
    the description keys are best effort."""
    admin = _user_from(sc, random.choice(_it_admins(sc, config)), config)
    app = random.choice([a["name"] for a in _apps(config)
                         if a["name"] in ("VMware vCenter", "Palo Alto Networks Panorama",
                                          "Veeam Backup Enterprise Manager", "Microsoft RDP")]
                        or ["Microsoft RDP"])
    return [_admin(config, datetime.now(timezone.utc), "integration_update", admin["display_name"],
                   app, {"name": app, "new_user_policy": "allow",
                         "remembered_devices_days": 30})]


# ── Registry ────────────────────────────────────────────────────────────────────────────

_THREATS = [
    # key                           generator              weight  Cortex analytic (None = background)
    ("wip_sso_brute_force",         _t_brute_force,        8, "SSO Brute Force"),
    ("wip_intense_sso_failures",    _t_intense_failures,   5, "Intense SSO failures"),
    ("wip_sso_password_spray",      _t_password_spray,     6, "SSO Password Spray"),
    ("wip_ip_rotation_sso",         _t_ip_rotation,        5, "IP Rotation Pattern in SSO Spray"),
    ("wip_sso_tor",                 _t_tor,                3, "A successful SSO sign-in from TOR"),
    ("wip_sso_tunnel_operator",     _t_tunnel,             4, "A user authenticated successfully via SSO from a suspicious tunnel operator"),
    ("wip_sso_tunnel_success",      _t_tunnel,             3, "Successful SSO authentication from a suspicious tunnel operator"),
    ("wip_sso_suspicious_asn",      _t_suspicious_asn,     4, "Suspicious SSO access from ASN"),
    ("wip_sso_first_asn_user",      _t_first_asn_user,     4, "First SSO access from ASN for user"),
    ("wip_sso_first_asn_org",       _t_first_asn_org,      3, "First SSO access from ASN in organization"),
    ("wip_sso_impossible_travel",   _t_impossible_travel,  4, "Impossible traveler - SSO"),
    ("wip_sso_possible_imp_travel", _t_possible_travel,    3, "Possible Impossible Travel Pattern - SSO"),
    ("wip_sso_new_country",         _t_new_country,        4, "A user connected from a new country"),
    ("wip_sso_first_country_org",   _t_first_country_org,  2, "First connection from a country in organization"),
    ("wip_sso_suspicious_country",  _t_suspicious_country, 3, "User attempted to connect from a suspicious country"),
    ("wip_sso_abnormal_os",         _t_abnormal_os,        3, "SSO with abnormal operating system"),
    ("wip_sso_new_os",              _t_new_os,             3, "SSO with new operating system"),
    ("wip_sso_abnormal_ua",         _t_abnormal_ua,        3, "SSO with abnormal user agent"),
    ("wip_sso_multi_unusual",       _t_multi_unusual,      3, "A user accessed multiple unusual resources via SSO"),
    ("wip_sso_first_resource_org",  _t_first_resource_org, 3, "First SSO Resource Access in the Organization"),
    ("wip_sso_unusual_time",        _t_unusual_time,       3, "A user logged in at an unusual time via SSO"),
    ("wip_honey_sso",               _t_honey,              2, "SSO authentication attempt by a honey user"),
    ("wip_sso_machine_account",     _t_machine_account,    2, "SSO authentication by a machine account"),
    ("wip_sso_service_account",     _t_service_account,    2, "SSO authentication by a service account"),
    ("wip_disabled_user_sso",       _t_disabled_user,      3, "A disabled user attempted to authenticate via SSO"),
    ("wip_push_fatigue",            _t_push_fatigue,       5, None),
    ("wip_fraud_report",            _t_fraud_report,       3, None),
    ("wip_new_phone_takeover",      _t_new_phone_takeover, 2, None),
    ("wip_bypass_code_abuse",       _t_bypass_code,        2, None),
    ("wip_sms_pumping",             _t_sms_pumping,        1, None),
    ("wip_policy_weakened",         _t_policy_weakened,    1, None),
]
_THREAT_FUNCS = {k: fn for k, fn, _w, _a in _THREATS}

# Threat -> the Cortex analytic it is built to trigger (offered on demand via
# modules/threat_catalog.py). Names are verbatim from Cortex "Alerts by data source: Duo".
ANALYTIC_ALERTS = {k: a for k, _fn, _w, a in _THREATS if a}


def get_threat_names():
    return [k for k, _fn, _w, _a in _THREATS]


def _get_threat_interval(threat_level, config):
    val = (config or {}).get("threat_generation_levels", {}).get(threat_level, 7200)
    if isinstance(val, dict):
        val = val.get("seconds", 7200)
    try:
        return float(val)
    except (TypeError, ValueError):
        return 7200.0


def _generate_threat(config, sc, forced=None):
    if forced:
        key = forced if forced in _THREAT_FUNCS else forced.lower()
        fn = _THREAT_FUNCS.get(key)
        if not fn:
            return None
    else:
        night = bool(_night_offices())
        pool = [(k, w) for k, _f, w, _a in _THREATS
                if night or k != "wip_sso_unusual_time"]
        keys = [k for k, _w in pool]
        weights = [w for _k, w in pool]
        key = random.choices(keys, weights=weights, k=1)[0]
        fn = _THREAT_FUNCS[key]
    records = fn(config, sc)
    if not records:
        return None
    return _jsonl(records), key


# ── Entry point ─────────────────────────────────────────────────────────────────────────

def generate_log(config, scenario=None, threat_level="Realistic", benign_only=False,
                 context=None, scenario_event=None):
    """A list of JSON event strings, or (list, threat_key) for a threat. An empty list
    when nobody is at work (nights and weekends are quiet)."""
    global last_threat_event_time
    config = config or {}
    sc = _session(context)

    if scenario:
        scenario_event = scenario if isinstance(scenario, str) else scenario.get("name", "")
    if scenario_event:
        return _generate_threat(config, sc, forced=scenario_event)

    linux = _linux_logons(config, sc)
    if linux:
        return _jsonl(linux)

    if benign_only or threat_level == "Benign Traffic Only":
        return _jsonl(_generate_benign(config, sc))

    if threat_level == "Insane" and random.random() < 0.5:
        res = _generate_threat(config, sc)
        if res:
            return res

    interval = _get_threat_interval(threat_level, config)
    now = time.time()
    if interval > 0 and (now - last_threat_event_time) > interval:
        last_threat_event_time = now
        res = _generate_threat(config, sc)
        if res:
            return res

    return _jsonl(_generate_benign(config, sc))
