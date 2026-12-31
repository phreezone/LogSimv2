# Microsoft DNS Server debug log (native, single-line "standard" format -- not Details).
#
# Emits BARE single-line PACKET/EVENT records (no syslog header -- these are file-collected,
# like the Windows JSON events). Ships raw-body via Cribl generic -> microsoft_dns_raw
# (vendor=microsoft, product=dns); there is no dedicated Cribl catalog UUID for MS DNS.
#
# Line shape (parsed by the XSIAM Windows DNS Debug parser / nxlog xm_msdns):
#   <M/D/YYYY> <H:MM:SS> <AM|PM> <ThreadHex> PACKET  <CtxHex> <UDP|TCP> <Snd|Rcv> <RemoteIP>
#     <xid> <R? >Q [<FlagsHex> <FlagChars> <Rcode>] <QType> <QName length-prefixed>
# e.g.
#   12/6/2026 8:14:05 AM 0F60 PACKET  000000B9A1C2D3E0 UDP Rcv 192.168.51.76    a1b2   Q [0001   D   NOERROR] A      (3)www(10)examplecorp(5)local(0)
#
# Clients and query names come from the shared estate so they match the firewall/Windows/DHCP
# feeds: client IPs from the device model, internal names from host names + server_roles + the
# DCs, external names from benign_domains via the resolver, threat names from threat_domains.
# Every query is a Rcv (client->server) paired with the server's Snd response sharing the xid.

from integrations.org import ORG
import random
import time
import hashlib
from datetime import datetime, timezone

try:
    from modules.session_utils import (correlated_or_random_user, get_random_user,
                                        ip_owner, weighted_dns_domain, rare_external_ip, xfeed_take)
    from modules.azure_common import activity_weight
    from modules import threat_domains
except ImportError:
    from session_utils import (correlated_or_random_user, get_random_user,
                                ip_owner, weighted_dns_domain, rare_external_ip, xfeed_take)
    from azure_common import activity_weight
    import threat_domains


NAME = "Microsoft DNS"
DESCRIPTION = "Simulates Microsoft DNS Server debug logs for the XSIAM microsoft_dns_raw dataset."
XSIAM_VENDOR = "microsoft"
XSIAM_PRODUCT = "dns"
CONFIG_KEY = "microsoft_dns_config"
NATIVE_TRANSPORT = "cribl"
SOURCE_IDENTIFIER = "af01292940d7426594d3d3e55ae17ee0"   # GENERIC_UUID -> microsoft_dns_raw
INTEGRATION_IDENTIFIER = "logsim:microsoft_dns"

last_threat_event_time = 0.0

_THREADS = ("0F60", "0A3C", "1B88", "0C14", "1D04")

_THREATS = [
    {"event": "wip_dns_tunneling",      "weight": 5},
    {"event": "wip_dns_dga",            "weight": 5},
    {"event": "wip_dns_c2",             "weight": 5},
    {"event": "wip_dns_zone_transfer",  "weight": 4},
    {"event": "wip_dns_nxdomain_recon", "weight": 4},
]


def get_threat_names():
    return [t["event"] for t in _THREATS]


def get_threat_info():
    return [{"event": t["event"], "display_name": t["event"], "analytic": False,
             "xsiam_alert": None, "weight": t["weight"]} for t in _THREATS]


# ── Config / low-level formatting ────────────────────────────────────────────────

def _conf(config):
    return (config or {}).get(CONFIG_KEY, {}) or {}


def _domain(config):
    return _conf(config).get("domain") or f"{ORG}.local"


def _now():
    return datetime.now(timezone.utc)


def _ts(dt):
    """Windows debug-log stamp: M/D/YYYY H:MM:SS AM|PM (12-hour, no leading zeros)."""
    h = dt.hour % 12 or 12
    ampm = "AM" if dt.hour < 12 else "PM"
    return f"{dt.month}/{dt.day}/{dt.year} {h}:{dt:%M:%S} {ampm}"


def _thread():
    return random.choice(_THREADS)


def _ctx():
    return f"{random.randint(0, 0xFFFFFFFFFFFF):016X}"


def _xid():
    return f"{random.randint(0, 0xFFFF):04x}"


def _labels(name):
    """'www.examplecorp.local' -> '(3)www(10)examplecorp(5)local(0)'."""
    name = (name or "").rstrip(".")
    if not name:
        return "(0)"
    return "".join(f"({len(lbl)}){lbl}" for lbl in name.split(".")) + "(0)"


def _flags(is_response, authoritative):
    """(FlagsHex, FlagChars) for the bracketed flags block.

    Microsoft prints the set flags as single letters in fixed header-bit order
    A(AuthoritativeAnswer) T(Truncated) D(RecursionDesired) R(RecursionAvailable) -- so an
    authoritative answer from a recursion-enabled DC is 'ADR', never 'DA'. Verified against a
    real recursive response '[8081   DR  NOERROR]' (QR+RD+RA) and the header-bit dump order
    QR,OPCODE,AA,TC,RD,RA; the authoritative case adds the AA bit (0x0400 -> 0x8481)."""
    if not is_response:
        return "0001", "D"                      # client query: RD set
    return ("8481", "ADR") if authoritative else ("8081", "DR")


def _packet(dt, thread, ctxp, proto, sndrcv, ip, xid, is_response, rcode, qtype, qname,
            authoritative=False, opcode="Q"):
    flags, chars = _flags(is_response, authoritative)
    qr = ("R " if is_response else "  ") + opcode
    return (f"{_ts(dt)} {thread} PACKET  {ctxp} {proto} {sndrcv} {ip:<15} {xid} {qr} "
            f"[{flags}   {chars:<3} {rcode}] {qtype:<6} {qname}")


def _pair(client_ip, name, qtype, rcode="NOERROR", authoritative=False, proto="UDP", opcode="Q"):
    """A client query (Rcv) and the server's response (Snd), sharing thread/ctx/xid."""
    dt, th, ctxp, xid = _now(), _thread(), _ctx(), _xid()
    labels = _labels(name)
    return [
        _packet(dt, th, ctxp, proto, "Rcv", client_ip, xid, False, "NOERROR", qtype, labels,
                opcode=opcode),
        _packet(dt, th, ctxp, proto, "Snd", client_ip, xid, True, rcode, qtype, labels,
                authoritative=authoritative, opcode=opcode),
    ]


# ── Estate name/client sources (match every other feed) ─────────────────────────

def _client_ip(config, ctx):
    info = correlated_or_random_user(ctx, prob=0.5, preferred_device_type="workstation") if ctx else None
    if not (info and info.get("ip")):
        info = get_random_user(ctx, preferred_device_type="workstation") if ctx else None
    if info and info.get("ip"):
        return info["ip"]
    return f"192.168.{random.randint(10, 160)}.{random.randint(20, 250)}"


def _internal_name(config, ctx):
    """A name in the AD zone: a workstation/server host, a server role, or a DC."""
    d = _domain(config)
    roll = random.random()
    if roll < 0.45 and ctx:
        info = get_random_user(ctx, preferred_device_type="workstation")
        h = (info or {}).get("hostname")
        if h:
            return f"{str(h).split('.')[0]}.{d}"
    roles = list((config.get("server_roles") or {}).keys())
    if roll < 0.85 and roles:
        return f"{random.choice(roles)}.{d}"
    dcs = list((config.get("domain_controller_hosts") or {}).keys()) or ["DC01"]
    return f"{random.choice(dcs)}.{d}"


_SITE_CODES = None


def _sites(config):
    global _SITE_CODES
    if _SITE_CODES is None:
        _SITE_CODES = [s.get("city", s.get("code", "Default-First-Site-Name")).replace(" ", "")
                       for s in (config.get("sites") or [])] or ["Default-First-Site-Name"]
    return _SITE_CODES


def _recursion(config):
    return _conf(config).get("recursion", True)


def _forwarders(config):
    """Upstream resolvers the DNS server forwards recursive queries to. A real DNS debug log
    shows the server's Snd/Rcv legs to these when it recurses, so they appear as the remote IP
    on the forwarder half of an external resolution."""
    fw = _conf(config).get("forwarders")
    return fw if isinstance(fw, list) and fw else ["8.8.8.8", "1.1.1.1", "9.9.9.9"]


# ── Benign generators ────────────────────────────────────────────────────────────

def _b_internal_a(config, ctx):
    """A workstation resolving an internal name -> authoritative A (AD-integrated zone)."""
    return _pair(_client_ip(config, ctx), _internal_name(config, ctx),
                 random.choice(("A", "A", "AAAA")), authoritative=True)


def _b_ad_srv(config, ctx):
    """The constant AD locator chatter every domain member emits -> authoritative SRV."""
    d = _domain(config)
    site = random.choice(_sites(config))
    name = random.choice((
        f"_ldap._tcp.dc._msdcs.{d}", f"_kerberos._tcp.dc._msdcs.{d}", f"_gc._tcp.{d}",
        f"_ldap._tcp.{site}._sites.dc._msdcs.{d}", f"_kerberos._tcp.{site}._sites.{d}",
        f"_ldap._tcp.{d}", f"_kpasswd._tcp.{d}", f"_gc._tcp.{site}._sites.{d}",
    ))
    return _pair(_client_ip(config, ctx), name, "SRV", authoritative=True)


def _b_ptr(config, ctx):
    """Reverse lookup of an internal IP -> authoritative PTR."""
    ip = _client_ip(config, ctx)
    octs = ip.split(".")
    if len(octs) != 4:
        return _b_internal_a(config, ctx)
    name = ".".join(reversed(octs)) + ".in-addr.arpa"
    return _pair(ip, name, "PTR", authoritative=True)


def _b_external(config, ctx):
    """Recursive resolution of a public name -> non-authoritative (RA).

    When the server recurses (recursion enabled), a real debug log shows FOUR packets: the
    client's query (Rcv), the server's query to a forwarder (Snd), the forwarder's answer
    (Rcv), and the server's answer back to the client (Snd). The forwarder legs carry the
    upstream resolver IP and their own xid/context. Roughly 40% of externals show that full
    round-trip; the rest show just the client query/response pair (answer served from cache)."""
    info = get_random_user(ctx, preferred_device_type="workstation") if ctx else None
    user = (info or {}).get("username") or "user"
    domain = weighted_dns_domain(user, config.get("benign_domains")) or "microsoft.com"
    host = random.choice(("", "www.", "api.", "cdn.", "mail."))
    # Win10/11 emit HTTPS (type 65) alongside A/AAAA for most web names.
    qtype = random.choice(("A", "A", "A", "AAAA", "HTTPS"))
    name = host + domain
    client = _client_ip(config, ctx)

    if _recursion(config) and random.random() < 0.4:
        labels = _labels(name)
        dt, th = _now(), _thread()
        cctx, cxid = _ctx(), _xid()          # client<->server transaction
        fctx, fxid = _ctx(), _xid()          # server<->forwarder transaction
        fwd = random.choice(_forwarders(config))
        return [
            _packet(dt, th, cctx, "UDP", "Rcv", client, cxid, False, "NOERROR", qtype, labels),
            _packet(dt, th, fctx, "UDP", "Snd", fwd, fxid, False, "NOERROR", qtype, labels),
            _packet(dt, th, fctx, "UDP", "Rcv", fwd, fxid, True, "NOERROR", qtype, labels,
                    authoritative=False),
            _packet(dt, th, cctx, "UDP", "Snd", client, cxid, True, "NOERROR", qtype, labels,
                    authoritative=False),
        ]
    return _pair(client, name, qtype, authoritative=False)


_WIN_PROBES = ("dns.msftncsi.com", "www.msftconnecttest.com", "ctldl.windowsupdate.com",
               "time.windows.com", "settings-win.data.microsoft.com", "login.microsoftonline.com")


def _b_windows_probe(config, ctx):
    """Windows connectivity / update probes every domain PC emits -> recursive."""
    return _pair(_client_ip(config, ctx), random.choice(_WIN_PROBES),
                 random.choice(("A", "A", "AAAA", "HTTPS")), authoritative=False)


def _b_dynamic_update(config, ctx):
    """A client registering its own record (secure dynamic update) -> NOERROR. Pairs with the
    DHCP server's DNS-update events (ms_dhcp 30/32)."""
    ip = _client_ip(config, ctx)
    owner = ip_owner(ip)
    info = {"hostname": None}
    if ctx and owner:
        from_ctx = ctx.get(owner) if isinstance(ctx, dict) else None
        if from_ctx:
            info["hostname"] = from_ctx.get("primary_hostname")
    host = (info["hostname"] or f"WS-{random.randint(1,999):03d}")
    name = f"{str(host).split('.')[0]}.{_domain(config)}"
    return _pair(ip, name, random.choice(("A", "AAAA")), authoritative=True, opcode="U")


def _b_external_tail(config, ctx):
    """CNAME / MX / TXT / NS / SOA long tail on public names."""
    info = get_random_user(ctx, preferred_device_type="workstation") if ctx else None
    user = (info or {}).get("username") or "user"
    domain = weighted_dns_domain(user, config.get("benign_domains")) or "google.com"
    return _pair(_client_ip(config, ctx), domain,
                 random.choice(("CNAME", "MX", "TXT", "NS", "SOA")), authoritative=False)


def _b_nxdomain(config, ctx):
    """A benign miss: a typo or a stale search-suffix name -> NXDOMAIN."""
    d = _domain(config)
    stale = random.choice(("wpad", "isatap", "teredo", "localhost", "printserver",
                           f"{''.join(random.choice('abcdefghijklmnop') for _ in range(7))}"))
    suffix = random.choice((d, "corp." + d, ""))
    name = f"{stale}.{suffix}".rstrip(".") if suffix else stale
    return _pair(_client_ip(config, ctx), name, "A", rcode="NXDOMAIN", authoritative=False)


def _b_servfail(config, ctx):
    """A recursive resolution failure -> SERVFAIL (rare)."""
    return _pair(_client_ip(config, ctx), "broken-" + rare_external_ip() + ".example",
                 "A", rcode="SERVFAIL", authoritative=False)


def _b_event(config, ctx):
    """A non-PACKET operational record (zone load / server start) -- EVENT context."""
    dt, th = _now(), _thread()
    d = _domain(config)
    msg = random.choice((
        f"The DNS server has finished the background loading of zones. "
        f"All zones are now available for DNS updates and zone transfers.",
        f"The DNS server has started.",
        f"Zone {d} loaded from Active Directory. The zone is now ready to answer queries.",
        f"The DNS server wrote version {random.randint(100,999)} of the zone {d} to file.",
    ))
    return [f"{_ts(dt)} {th} EVENT   {msg}"]


_DEFAULT_BENIGN_MIX = [
    (_b_internal_a, 2600), (_b_ad_srv, 1500), (_b_external, 2200), (_b_ptr, 500),
    (_b_windows_probe, 700), (_b_dynamic_update, 250), (_b_external_tail, 300),
    (_b_nxdomain, 180), (_b_servfail, 15), (_b_event, 25),
]
# Human-browsing families follow office hours; machine chatter (AD SRV, probes, dynamic
# update, PTR, events) runs around the clock.
_HUMAN = {_b_external, _b_external_tail}


def _benign(config, ctx):
    human_ok = random.random() <= activity_weight()
    pool = [(f, w) for f, w in _DEFAULT_BENIGN_MIX if human_ok or f not in _HUMAN]
    fn = random.choices([f for f, _ in pool], weights=[w for _, w in pool], k=1)[0]
    return fn(config, ctx)


# ── Threats (correlation-only wip_) ──────────────────────────────────────────────

def _b32(n):
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(n))


def _t_dns_tunneling(config, ctx):
    """A host exfiltrating over DNS: a burst of queries to one attacker-controlled domain, each
    with a long encoded subdomain (TXT/A/NULL), far more than any benign client."""
    ip = _client_ip(config, ctx)
    base = threat_domains.threat_domain() or ("tun-" + _b32(8) + ".net")
    out = []
    for _ in range(random.randint(20, 40)):
        sub = _b32(random.randint(28, 50))
        qtype = random.choice(("TXT", "A", "NULL", "CNAME"))
        out += _pair(ip, f"{sub}.{base}", qtype, authoritative=False)
    return out


def _t_dns_dga(config, ctx):
    """Malware cycling through algorithmic domains looking for its C2 rendezvous: a burst of
    high-entropy names, nearly all NXDOMAIN."""
    ip = _client_ip(config, ctx)
    out = []
    for _ in range(random.randint(15, 30)):
        name = threat_domains.dga_domain() or (_b32(random.randint(10, 18)) + ".com")
        rcode = "NOERROR" if random.random() < 0.05 else "NXDOMAIN"
        out += _pair(ip, name, "A", rcode=rcode, authoritative=False)
    return out


def _t_dns_c2(config, ctx):
    """A few resolutions of a known-bad C2 domain from an internal host -> they resolve."""
    ip = _client_ip(config, ctx)
    out = []
    for _ in range(random.randint(2, 5)):
        dom = threat_domains.threat_domain() or ("c2-" + _b32(6) + ".top")
        out += _pair(ip, random.choice(("", "cdn.", "api.")) + dom, "A", authoritative=False)
    return out


def _t_dns_zone_transfer(config, ctx):
    """An AXFR of the AD zone requested from a workstation over TCP -- reconnaissance/exfil the
    server should only allow to its secondaries; here it is REFUSED (or succeeds if misconfig)."""
    ip = _client_ip(config, ctx)
    rcode = "NOERROR" if random.random() < 0.15 else "REFUSED"
    return _pair(ip, _domain(config), "AXFR", rcode=rcode, authoritative=True, proto="TCP")


def _t_dns_nxdomain_recon(config, ctx):
    """Internal name enumeration: a host brute-forcing likely server names under the AD zone
    (vpn, gitlab, backup, owa, ...). The server is authoritative, so misses come back as
    authoritative NXDOMAIN -- a burst of NXDOMAIN for one zone from one client, distinct from
    DGA (random base domains, public recursion)."""
    ip = _client_ip(config, ctx)
    d = _domain(config)
    guesses = ("vpn", "mail", "admin", "test", "dev", "gitlab", "jenkins", "backup", "db",
               "api", "fileserver", "intranet", "portal", "remote", "citrix", "owa", "ftp",
               "ns1", "proxy", "vault", "git", "sql", "staging", "jira", "confluence")
    out = []
    for g in random.sample(guesses, k=random.randint(12, 20)):
        rc = "NOERROR" if random.random() < 0.12 else "NXDOMAIN"
        out += _pair(ip, f"{g}.{d}", "A", rcode=rc, authoritative=True)
    return out


_THREAT_FUNCS = {
    "wip_dns_tunneling":     _t_dns_tunneling,
    "wip_dns_dga":           _t_dns_dga,
    "wip_dns_c2":            _t_dns_c2,
    "wip_dns_zone_transfer": _t_dns_zone_transfer,
    "wip_dns_nxdomain_recon": _t_dns_nxdomain_recon,
}


# ── Entry point ──────────────────────────────────────────────────────────────────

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


def _consume_c2_lookups(config):
    """Cross-module: resolve the C2 domains a compromised host (another feed) is beaconing to, so
    the same domain surfaces in the DNS feed. Drains session_utils topic dns_c2_lookup and emits
    a successful recursive resolution per (client_ip, domain) -- tying the Linux reverse shell and
    the firewall egress (both keyed on the external IP) to a DNS resolution of the C2 domain."""
    out = []
    for item in xfeed_take("dns_c2_lookup", "microsoft_dns", limit=20):
        ip, dom = item.get("client_ip"), item.get("domain")
        if ip and dom:
            out += _pair(ip, dom, random.choice(("A", "A", "AAAA")), authoritative=False)
    return out


def generate_log(config, scenario=None, threat_level="Realistic", benign_only=False,
                 context=None, scenario_event=None):
    """One burst of DNS debug lines (a list), or (lines, threat) for a threat."""
    global last_threat_event_time
    ctx = (context or {}).get("session_context")

    if scenario:
        scenario_event = scenario if isinstance(scenario, str) else scenario.get("name", "")
    if scenario_event:
        return _generate_threat_log(config, ctx, forced_event=scenario_event)

    consumed = _consume_c2_lookups(config)
    if consumed:
        return consumed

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
