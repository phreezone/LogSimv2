# Microsoft DHCP Server audit log (DhcpSrvLog-<Day>.log).
#
# Emits BARE CSV rows in the Windows Server 2012+ 19-column schema -- the XSIAM / Filebeat
# parser drops any line that does not match ^[0-9]+, so no syslog header is added (these are
# file-collected logs, like the Windows JSON events, not syslog). Ships raw-body via Cribl.
#
# Dataset: microsoft_dhcp_raw. Rows go under the dedicated Cribl catalog UUID for
# Microsoft DHCP (SOURCE_IDENTIFIER below). Cortex's "Data source UUIDs" page lists that
# UUID's dataset as msft_dhcp_raw, but the tenant stores it in microsoft_dhcp_raw
# (_collector_type MS_DHCP) and never creates msft_dhcp_raw: XQL on it returns
# 403 "Datasets not found" (measured 2026-12-14). Rules and queries must read
# microsoft_dhcp_raw. The generic UUID with vendor=microsoft/product=dhcp lands there too.
#
# Every lease is drawn from the shared device model (session_utils): the client host name,
# its reservation-style IP (_sticky_ip) and its stable MAC (host_mac) are the SAME tuples the
# firewall and Windows modules emit, so a DHCP Assign for 192.168.51.76 lines up with that
# host's firewall flows and 4624s. No new IPs or names are invented here.
#
# Header row (ignored by the parser, shown for reference):
#   ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name,TransactionID,QResult,
#   Probationtime,CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),
#   UserClass(ASCII),RelayAgentInformation,DnsRegError

from integrations.org import ORG
import random
import time
import hashlib
from datetime import datetime, timezone

try:
    from modules.session_utils import (correlated_or_random_user, get_random_user,
                                        ip_owner, host_mac, pickable_users, get_user_by_name)
    from modules.azure_common import activity_weight
except ImportError:
    from session_utils import (correlated_or_random_user, get_random_user,
                                ip_owner, host_mac, pickable_users, get_user_by_name)
    from azure_common import activity_weight


NAME = "Microsoft DHCP"
DESCRIPTION = "Simulates Microsoft DHCP Server audit logs (DhcpSrvLog CSV) for the XSIAM microsoft_dhcp_raw dataset."
XSIAM_VENDOR = "microsoft"
XSIAM_PRODUCT = "dhcp"
CONFIG_KEY = "microsoft_dhcp_config"
NATIVE_TRANSPORT = "cribl"
# Dedicated Cribl catalog source (integrations/cribl_direct.py "msft_dhcp"), which lands in
# microsoft_dhcp_raw in the tenant (see the header).
SOURCE_IDENTIFIER = "b55819e8959c49728d5d98a6d87eafb6"
INTEGRATION_IDENTIFIER = "logsim:microsoft_dhcp"

last_threat_event_time = 0.0


# ── Event-ID table (DhcpSrvLog "Event ID Meaning") ───────────────────────────────
# id -> (Description column text). Only the ones we emit.
_DESC = {
    0: "Started", 1: "Stopped", 2: "Paused(low disk)",
    10: "Assign", 11: "Renew", 12: "Release", 13: "Conflict", 14: "Pool exhausted",
    15: "Denied", 16: "Delete", 17: "Expired", 18: "Expired(DNS deleted)",
    24: "IP cleanup begin", 25: "IP cleanup stats",
    30: "DNS Update Request", 31: "DNS Update Failed", 32: "DNS Update Successful",
    34: "DNS update queue limit exceeded", 35: "DNS Update Failed",
    51: "Authorized", 55: "Authorized(servicing)",
}

_THREATS = [
    {"event": "dhcp_starvation",  "weight": 6},
    {"event": "dhcp_mac_spoof",   "weight": 6},
]


def get_threat_names():
    return [t["event"] for t in _THREATS]


def get_threat_info():
    """Same shape the other correlation-only modules expose (no analytic reads this data)."""
    return [{"event": t["event"], "display_name": t["event"], "analytic": False,
             "xsiam_alert": None, "weight": t["weight"]} for t in _THREATS]


# ── Config / helpers ─────────────────────────────────────────────────────────────

def _conf(config):
    return (config or {}).get(CONFIG_KEY, {}) or {}


def _domain(config):
    return _conf(config).get("domain") or f"{ORG}.local"


def _now():
    return datetime.now(timezone.utc)


def _date(dt):
    return dt.strftime("%m/%d/%y")


def _time(dt):
    return dt.strftime("%H:%M:%S")


def _mac(colon_mac):
    """session_utils MAC 'f4:8e:38:ab:12:cd' -> DHCP audit column 'F48E38AB12CD'."""
    return (colon_mac or "").replace(":", "").replace("-", "").upper()


def _txid():
    # The DhcpSrvLog TransactionID column is the DHCP message xid printed as a DECIMAL
    # uint32 (e.g. 2179854785), never hex. Verified against real audit rows.
    return str(random.randint(1, 0xFFFFFFFF))


def _dhcid(host):
    """A DHCID-style token (base of a hash), as event 10/32 carry for DNS-registered leases."""
    return "00" + hashlib.sha256(("dhcid:" + str(host)).encode()).hexdigest()[:30].upper()


def _row(event_id, dt=None, ip="", host="", mac="", user="", txid="0", qresult="6",
         dhcid="", dnsreg="0", desc=None):
    """One DHCP audit CSV row (WS2012+ 19 columns). Blank columns are Probationtime,
    CorrelationID, VendorClass(Hex/ASCII), UserClass(Hex/ASCII), RelayAgentInformation.

    QResult defaults to 6 (No Quarantine / NAP not applicable) -- the value modern
    (post-2012-R2, NAP-removed) servers emit on every event; a real 2026-dated 'Started'
    row shows 6. TransactionID defaults to 0, which is what server-level events (Started,
    Authorized, cleanup) carry when there is no client transaction (verified against a real
    '00,...,Started,,,,,0,6,...' row); client lease events pass an explicit decimal xid."""
    dt = dt or _now()
    d = desc if desc is not None else _DESC.get(event_id, "")
    return (f"{event_id:02d},{_date(dt)},{_time(dt)},{d},{ip},{host},{mac},{user},"
            f"{txid},{qresult},,,{dhcid},,,,,,{dnsreg}")


def _scope(ip):
    """The client's /24 -- a DHCP lease's scope. Cosmetic (no column), used for threats."""
    try:
        return ".".join(ip.split(".")[:3]) + ".0"
    except Exception:
        return "0.0.0.0"


def _client(config, ctx):
    """(host, ip, mac, user) for a real estate workstation, from the shared device model so
    the IP/MAC/name match every other feed. Falls back to a synthesized client off-session."""
    info = correlated_or_random_user(ctx, prob=0.5, preferred_device_type="workstation") if ctx else None
    if not (info and info.get("ip") and info.get("hostname")):
        info = get_random_user(ctx, preferred_device_type="workstation") if ctx else None
    if info and info.get("ip") and info.get("hostname"):
        host = str(info["hostname"]).split(".")[0]
        mac = _mac(host_mac(info["hostname"], info.get("device_type"), info.get("os_type")))
        return host, info["ip"], mac, info.get("username") or ""
    # Off-session fallback: a stable fabricated client in a workstation subnet.
    n = random.randint(20, 250)
    host = f"WS-{random.randint(1, 999):03d}"
    ip = f"192.168.{random.randint(10, 160)}.{n}"
    return host, ip, _mac(host_mac(host, "workstation", "Windows")), ""


def _fqdn(host, config):
    return f"{host}.{_domain(config)}"


# ── Benign generators (each returns a list of bare CSV rows) ─────────────────────

def _b_renew(config, ctx):
    """The dominant event: a client renews its lease at T1 (event 11)."""
    host, ip, mac, _ = _client(config, ctx)
    return [_row(11, ip=ip, host=host, mac=mac, txid=_txid())]


def _b_full_lease(config, ctx):
    """A client powering on gets a new address (event 10 Assign), then the server registers
    its forward/reverse DNS (30 request -> 32 success). The DISCOVER/OFFER/REQUEST/ACK packets
    are NOT in the audit log -- only the lease outcome and the DNS dynamic update are."""
    host, ip, mac, _ = _client(config, ctx)
    txid = _txid()
    dt = _now()
    out = [_row(10, dt=dt, ip=ip, host=host, mac=mac, txid=txid, dhcid=_dhcid(host))]
    out.append(_row(30, dt=dt, ip=ip, host=_fqdn(host, config), mac=mac, txid=txid))
    if random.random() < 0.95:
        out.append(_row(32, dt=dt, ip=ip, host=_fqdn(host, config), mac=mac, txid=txid,
                        dhcid=_dhcid(host)))
    else:
        out.append(_row(31, dt=dt, ip=ip, host=_fqdn(host, config), mac=mac, txid=txid,
                        dnsreg="1"))
    return out


def _b_release(config, ctx):
    """A client releases its lease (shutdown) -- event 12."""
    host, ip, mac, _ = _client(config, ctx)
    return [_row(12, ip=ip, host=host, mac=mac, txid=_txid())]


def _b_dns_update(config, ctx):
    """A standalone DNS dynamic-update pair (30 -> 32), e.g. on renewal with name change."""
    host, ip, mac, _ = _client(config, ctx)
    txid = _txid()
    dt = _now()
    return [_row(30, dt=dt, ip=ip, host=_fqdn(host, config), mac=mac, txid=txid),
            _row(32, dt=dt, ip=ip, host=_fqdn(host, config), mac=mac, txid=txid, dhcid=_dhcid(host))]


def _b_expire(config, ctx):
    """A stale lease expires; DNS records kept (17) or deleted (18)."""
    host, ip, mac, _ = _client(config, ctx)
    return [_row(random.choice((17, 18)), ip=ip, host=host, mac=mac, txid=_txid())]


def _b_server_lifecycle(config, ctx):
    """Server-level rows: start/stop and the periodic database cleanup (no client fields)."""
    roll = random.random()
    if roll < 0.4:
        return [_row(24), _row(25)]          # cleanup begin + stats
    return [_row(random.choice((0, 1)))]     # Started / Stopped


def _b_authorization(config, ctx):
    """The server confirming its AD authorization (51 / 55) -- occasional."""
    return [_row(random.choice((51, 55)), host=_domain(config))]


def _b_conflict(config, ctx):
    """An address found already in use during offer (event 13) -- rare."""
    host, ip, mac, _ = _client(config, ctx)
    return [_row(13, ip=ip, host=host, mac=mac, txid=_txid())]


def _b_denied(config, ctx):
    """A client denied a lease (event 15) -- e.g. a MAC on a deny filter or a scope with no
    matching policy. No address is handed out, so the IP column is blank."""
    host, _, mac, _ = _client(config, ctx)
    return [_row(15, host=host, mac=mac, txid=_txid())]


_DEFAULT_BENIGN_MIX = [
    (_b_renew, 200), (_b_full_lease, 45), (_b_release, 18), (_b_dns_update, 50),
    (_b_expire, 10), (_b_server_lifecycle, 3), (_b_authorization, 2), (_b_conflict, 3),
    (_b_denied, 2),
]
# Human-driven families follow office hours; machine families (renew, dns_update, lifecycle)
# run around the clock.
_HUMAN = {_b_full_lease, _b_release}


def _benign(config, ctx):
    human_ok = random.random() <= activity_weight()
    pool = [(f, w) for f, w in _DEFAULT_BENIGN_MIX if human_ok or f not in _HUMAN]
    fn = random.choices([f for f, _ in pool], weights=[w for _, w in pool], k=1)[0]
    return fn(config, ctx)


# ── Threats (correlation-only; validated 2026-12-14, rules 1855/1856) ────────────

def _rogue_mac():
    """A spoofed MAC with a random (non-enterprise) OUI -- what a starvation tool emits."""
    return "".join(f"{random.randint(0, 255):02X}" for _ in range(6))


def _t_dhcp_starvation(config, ctx):
    """A rogue client exhausts the scope: a burst of new leases (event 10) to many spoofed
    MACs on one scope, then the pool-exhausted event (14). Not attributable to a real user."""
    host0, ip0, _, _ = _client(config, ctx)
    scope = _scope(ip0)
    base = ".".join(scope.split(".")[:3])
    out = []
    dt = _now()
    for i in range(random.randint(20, 40)):
        ip = f"{base}.{random.randint(20, 250)}"
        name = f"android-{random.randint(10**9, 10**10 - 1):x}"[:15]
        out.append(_row(10, dt=dt, ip=ip, host=name, mac=_rogue_mac(), txid=_txid()))
    out.append(_row(14, dt=dt, host=base + ".0"))      # scope pool exhausted
    return out


def _t_dhcp_mac_spoof(config, ctx):
    """A known host name requests a lease from a MAC that is NOT its stable NIC (impersonation /
    NIC spoofing): an Assign (10) for host X with the wrong MAC, and the resulting address
    conflict (13) when the real host is still online."""
    host, ip, real_mac, user = _client(config, ctx)
    spoof = _rogue_mac()
    while spoof == real_mac:
        spoof = _rogue_mac()
    dt = _now()
    return [_row(10, dt=dt, ip=ip, host=host, mac=spoof, txid=_txid(), dhcid=_dhcid(host)),
            _row(13, dt=dt, ip=ip, host=host, mac=spoof, txid=_txid())]


_THREAT_FUNCS = {
    "dhcp_starvation": _t_dhcp_starvation,
    "dhcp_mac_spoof":  _t_dhcp_mac_spoof,
}


# ── Entry point (paced like the ESXi / Linux modules) ────────────────────────────

def _generate_threat_log(config, ctx, forced_event=None):
    if forced_event:
        fn = _THREAT_FUNCS.get(forced_event)
        return (fn(config, ctx), forced_event) if fn else None
    choice = random.choices([t["event"] for t in _THREATS],
                            weights=[t["weight"] for t in _THREATS], k=1)[0]
    return _THREAT_FUNCS[choice](config, ctx), choice


def _get_threat_interval(threat_level, config):
    val = (config.get("threat_generation_levels", {}) or {}).get(threat_level, 0)
    if isinstance(val, dict):
        val = val.get("seconds", 0)
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0


def generate_log(config, scenario=None, threat_level="Realistic", benign_only=False,
                 context=None, scenario_event=None):
    """One burst of DHCP audit rows (a list), or (rows, threat) for a threat."""
    global last_threat_event_time
    ctx = (context or {}).get("session_context")

    if scenario:
        scenario_event = scenario if isinstance(scenario, str) else scenario.get("name", "")
    if scenario_event:
        return _generate_threat_log(config, ctx, forced_event=scenario_event)

    if benign_only or threat_level == "Benign Traffic Only":
        return _benign(config, ctx)

    if threat_level == "Insane" and random.random() < 0.8:
        return _generate_threat_log(config, ctx)

    interval = _get_threat_interval(threat_level, config)
    now = time.time()
    if interval > 0 and (now - last_threat_event_time) > interval:
        last_threat_event_time = now
        return _generate_threat_log(config, ctx)

    return _benign(config, ctx)
