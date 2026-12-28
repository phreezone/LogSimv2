"""Azure AD / Entra multi-stage threat SEQUENCES (identity kill-chains).

Each sequence threads one victim/attacker identity through an ordered chain of events that
each trip a real XSIAM identity detector, so XSIAM correlates them into a high-severity
incident. Events span BOTH native datasets:
  - Graph sign-ins       -> msft_azure_ad_raw      (azuread_signin builders)
  - O365 Management Act.  -> msft_o365_azure_ad_raw (o365_azuread _signin RT15 / _audit RT8)

A sequence returns a list of (source_identifier, integration_identifier, record) tuples in
chronological order. No NAME attribute -> not auto-loaded as a continuous module; fired
on-demand via fire()/fire_all() (the way named threats run).

Mapped to the highest-severity identity detectors / ATT&CK techniques on the Analytics
pages (TOR sign-in High; federation/consent/credential/role persistence; account takeover).
"""
from integrations.org import ORG
import collections
import contextlib
import inspect
import json
import random
import time

from modules import azure_common as ac
from modules import o365_azuread as o365
from modules import azuread_signin as aad
from modules import azuread_audit as aaud
from modules import o365_exchange as exch
from modules import windows_events as winev

O365_SRC, O365_INT = o365.SOURCE_IDENTIFIER, o365.INTEGRATION_IDENTIFIER
AAD_SRC, AAD_INT = aad.SOURCE_IDENTIFIER, aad.INTEGRATION_IDENTIFIER
AUD_SRC, AUD_INT = aaud.SOURCE_IDENTIFIER, aaud.INTEGRATION_IDENTIFIER
EX_SRC, EX_INT = exch.SOURCE_IDENTIFIER, exch.INTEGRATION_IDENTIFIER
# Sentinel source for on-prem Windows events: these ride the WEC transport (not Cribl), so fire()
# and the harness route a WIN_SRC tuple's record (a windows event dict) through the WEC path.
WIN_SRC, WIN_INT = "__wec__", "logsim:windows"

# Attacker sources are drawn per run (_tor: live Tor exits; _host: fresh hosting/VPS IPs). The old
# fixed RISKY_IPS / HOME_US (108.245.61.200, the lab's real egress) / FOREIGN were shared by every
# run, which merged unrelated runs into one case; they are gone on purpose.


def _tor(config):
    try:
        from modules.tor_enrichment import live_tor_nodes
    except ImportError:  # pragma: no cover - script-style import
        from tor_enrichment import live_tor_nodes
    nodes = live_tor_nodes(config)
    if nodes and not ac.focus_loc():
        n = random.choice(nodes)
        return n.get("ip") if isinstance(n, dict) else n
    # No live list (or Bad User mode): a fresh hosting address, not one of the static RISKY_IPS,
    # which every run shared and so merged unrelated runs into one case.
    return _host()["ip"]


# Rough country centres for a hosting block's sign-in location (rare_asn_loc gives the country only).
_CC_GEO = {"US": (39.0, -97.0), "DE": (51.2, 10.4), "FR": (46.6, 2.2), "RU": (55.8, 37.6),
           "NL": (52.4, 4.9), "JP": (35.7, 139.7), "SG": (1.29, 103.85), "KR": (37.6, 127.0),
           "GB": (51.5, -0.1), "IT": (41.9, 12.5), "BR": (-23.5, -46.6), "MD": (47.0, 28.9),
           "CA": (43.7, -79.4)}


def _far_loc():
    """Impossible travel's far leg: a fresh host in the DigitalOcean Singapore /24 (RIPEstat origin
    + GeoLite city verified 2026-10-22) that has raised 'Impossible traveler - SSO' here. Other
    hosting blocks did not (2026-12-22, a Google Cloud SG IP): Cortex treats some as VPN/proxy and
    raises the Informational 'from a VPN or proxy' variant, which never reaches the alerts table."""
    return {"ip": f"128.199.116.{random.randint(2, 254)}", "city": "Singapore", "state": "",
            "countryOrRegion": "SG", "geoCoordinates": {"latitude": 1.29, "longitude": 103.85},
            "asn": 14061, "isp": "DigitalOcean, LLC"}


def _host(country=None):
    """Sign-in location on never-seen hosting/VPS infrastructure, one fresh IP per call: where
    attackers mostly operate, and what the 'first SSO access from ASN' / 'suspicious tunnel
    operator' analytics key on. Each run gets new infrastructure, so runs do not merge.

    With no country given, US blocks are skipped: the estate is US-based, and the 'Suspicious'
    identity analytics treat US cloud space as normal here (2026-12-22: mfa_tamper from AWS US
    3.224.178.206 raised nothing; the same campaign from OVH FR raised both its alerts)."""
    loc = dict(ac.rare_asn_loc(country=country))
    for _ in range(20):
        if country or ac.focus_loc() or loc.get("countryOrRegion") != "US":
            break
        loc = dict(ac.rare_asn_loc())
    lat, lon = _CC_GEO.get(loc.get("countryOrRegion"), (0, 0))
    loc["geoCoordinates"] = {"latitude": lat, "longitude": lon}
    return loc


def _loc(ip, city="Unknown", country="US", lat=0, lon=0):
    return {"ip": ip, "city": city, "state": "", "countryOrRegion": country,
            "geoCoordinates": {"latitude": lat, "longitude": lon}}


def _aad(rec):
    return (AAD_SRC, AAD_INT, rec)


def _o365(rec):
    return (O365_SRC, O365_INT, rec)


def _aaud(rec):
    return (AUD_SRC, AUD_INT, rec)


def _exch(rec):
    return (EX_SRC, EX_INT, rec)


def _mfa_registered(u, ip, method):
    """The attacker registering an MFA method on a taken-over account, in the Graph directory audit
    (Authentication Methods / "User registered security info", from the attacker's IP): the feed
    'Authentication method was added to Azure account' reads. The O365 audit copy alone raised
    nothing in the 2026-12-22 walk."""
    return _aaud(aaud.audit(
        "User registered security info", "UserManagement", "Authentication Methods", "Add",
        aaud.by_user(u, ip), [aaud.t_user(u, [aaud.mp("StrongAuthenticationMethod", None, method)])],
        [{"key": "InitiatedFrom", "value": "Microsoft App Access Panel (0000000c-0000-0000-c000-000000000000)"}],
        reason="User registered security info"))


def _from_ip(rec, ip):
    """Pin an Exchange record to the attacker's address. The builders take the owner's normal
    egress, so a campaign's mailbox steps shared no IP with its takeover sign-in and split into
    separate cases."""
    if "ClientIP" in rec:
        rec["ClientIP"] = exch._ip_port(ip) if rec.get("RecordType") == 1 else ip
    if "ClientIPAddress" in rec:
        rec["ClientIPAddress"] = ip
    return rec


def _as_admin(records, admin, ip):
    """The aaud.scenario_* builders pick their own initiator from the 23 baseline admins
    (ADMIN_ROLES), so a cross-tenant campaign's directory changes were made by a.reed & co. rather than
    the admin it took over, and campaigns shared admins. Re-attribute the records an internal user
    initiated to the campaign's admin and takeover IP. Partner (#EXT#) and service-principal
    initiators stay as built."""
    out = []
    for rec in records:
        u = (rec.get("initiatedBy") or {}).get("user") or {}
        if u.get("userPrincipalName") and "#EXT#" not in u["userPrincipalName"]:
            rec["initiatedBy"] = aaud.by_user(admin, ip)
            rec["additionalDetails"] = [aaud._ua(admin) if d.get("key") == "User-Agent" else d
                                        for d in rec.get("additionalDetails") or []]
        out.append(_aaud(rec))
    return out


def _graph(records, actor, ip, target=None):
    """Graph directory-audit records (msft_azure_ad_audit_raw, plus the Event Hub AuditLogs copy)
    re-attributed to the campaign's own actor/IP and, if given, its target user. The identity
    analytics here (federation, unverified domain, admin consent, role escalation, PIM, MFA) read
    this feed, not the O365 Management Activity copy, so a campaign's admin step needs both."""
    out = []
    for rec in records:
        rec["initiatedBy"] = aaud.by_user(actor, ip)
        rec["additionalDetails"] = [aaud._ua(actor) if d.get("key") == "User-Agent" else d
                                    for d in rec.get("additionalDetails") or []]
        if target is not None:
            rec["targetResources"] = [aaud.t_user(target, t.get("modifiedProperties"))
                                      if t.get("type") == "User" else t
                                      for t in rec.get("targetResources") or []]
        out.append(_aaud(rec))
    return out


# Privileged identities a campaign's compromised admin is drawn from: roles that really carry
# directory or cloud admin rights (~186 active users, vs the 23 in azuread_audit.ADMIN_ROLES).
# ADMIN_ROLES stays the BENIGN admin baseline ("who normally does this"): widening it would thin every
# admin's history and change what the analytics learn as normal. A campaign takes over some privileged
# account, which need not be one of the usual admins.
_PRIV_ROLES = frozenset({
    "IT Administrator", "Systems Administrator", "Systems Engineer", "Cloud Administrator",
    "Identity and Access Engineer", "IT Manager", "IT Director", "Chief Information Officer",
    "Network Engineer", "Endpoint Engineer", "Security Engineer", "Senior Security Engineer",
    "Security Architect", "Security Manager", "CISO", "Director of Security Operations",
    "DevOps Engineer", "Senior DevOps Engineer", "Site Reliability Engineer"})
_RECENT_ADMINS = collections.deque(maxlen=40)   # no admin is reused within 40 campaign picks
_PRIV_POOL = {}


def _campaign_admin(config):
    """A compromised privileged identity for one campaign: from the wide _PRIV_ROLES pool, active
    cohort only, never one of the last 40 handed out (so back-to-back campaigns never share an
    admin and cannot merge into one case through it). In Bad User mode, the target."""
    fi = ac.focus_identity()
    if fi:
        return fi
    profiles = (config or {}).get("user_profiles") or {}
    key = id(profiles)
    if key not in _PRIV_POOL:
        _PRIV_POOL.clear()
        _PRIV_POOL[key] = sorted(u for u, p in profiles.items()
                                 if p.get("role") in _PRIV_ROLES and ac.lifecycle_cohort(u) == "active")
    pool = _PRIV_POOL[key]
    if not pool:
        return ac.pick_by_role(config, aaud.ADMIN_ROLES, ("IT", "Security"))
    fresh = [u for u in pool if u not in _RECENT_ADMINS] or pool
    u = random.choice(fresh)
    _RECENT_ADMINS.append(u)
    return ac._norm(u, profiles[u])


def _win(rec):
    """Wrap an on-prem Windows event DICT for the WEC transport (rendered to XML at fire time)."""
    return (WIN_SRC, WIN_INT, rec)


# ── chain steps ───────────────────────────────────────────────────────────────────────
# Each campaign threads ONE actor and ONE attacker IP through every step, and every step is an event
# shape that has raised its analytic here from LogSim data, so a run lands as several alerts in one
# case (they group on the shared user/IP). Rebuilt 2026-12-23 from the 14 thin campaigns (most raised
# 1-2 alerts) into 7 chains; steps no analytic covers are left to the correlation rules drafted in
# _local_validation/scenario_case_walk/CAMPAIGN_REBUILD_PLAN.md.

def _takeover(u, ip, offset_s):
    """Interactive high-risk sign-in from the attacker's IP: 'A successful SSO sign-in from TOR'
    (when ip is a Tor exit) + 'Azure Risky Login with Suspicious Characteristics'."""
    s = aad._signin(u, _loc(ip), interactive=True, risk_level="high", risk_state="atRisk",
                    offset_s=offset_s)
    s["riskEventTypes_v2"] = ["anonymizedIPAddress", "unfamiliarFeatures"]
    return _aad(s)


def _api_from_tor(u, ip, offset_s):
    """Non-interactive token use of a Microsoft API from the same Tor exit: 'Suspicious SaaS API
    call from a Tor exit node' (azuread_signin.scenario_saas_api_from_tor, pinned to the actor)."""
    rec = aad._signin(u, _loc(ip), interactive=False,
                      resource=random.choice(["Microsoft Graph", "Office 365 Exchange Online",
                                              "Office 365 SharePoint Online"]),
                      app=random.choice(ac.APPS_NONINTERACTIVE),
                      client_app="Mobile Apps and Desktop clients",
                      risk_level="high", risk_state="atRisk", offset_s=offset_s)
    rec["riskEventTypes_v2"] = ["anonymizedIPAddress"]
    return _aad(rec)


def _first_resource(u, ip, app, offset_s):
    """Sign-in to an app nobody in the org has used: 'Abnormal first access to a resource via SSO in
    the organization' (scenario_first_sso_resource_org, from the attacker's IP)."""
    return _aad(aad._signin(u, _loc(ip), interactive=True, app=app, resource=app, ca_result="success",
                            offset_s=offset_s))


def _mfa_added(u, ip):
    """The attacker's MFA method, in both audit feeds: 'Suspicious authentication method addition to
    Azure account' reads the Graph copy (_mfa_registered)."""
    return [_o365(o365._audit("User registered security info.", u, ip,
                              modified=[{"Name": "SecurityInfo.Method", "NewValue": "Phone (SMS)", "OldValue": ""}])),
            _mfa_registered(u, ip, "OneWaySMS")]


def _hiding_rule(u, ip, ext, offset_s):
    """'Suspicious Exchange email-hiding inbox rule' + 'Suspicious Exchange inbox forwarding rule
    configured': one New-InboxRule that forwards finance mail out and deletes it."""
    return _exch(_from_ip(exch.admin_cmdlet("New-InboxRule", u, exch._param(
        Name=".", SubjectOrBodyContainsWords="invoice;wire;payment;bank;routing",
        ForwardTo=ext, DeleteMessage="True", StopProcessingRules="True"),
        target_user=u, external=True, offset_s=offset_s), ip))


def _mailbox_forward(u, ip, ext, offset_s):
    """Set-Mailbox external SMTP forwarding: 'Exchange user mailbox forwarding'."""
    return _exch(_from_ip(exch.admin_cmdlet("Set-Mailbox", u, exch._param(
        Identity=u["upn"], ForwardingSmtpAddress=f"smtp:{ext}", DeliverToMailboxAndForward="False"),
        target_user=u, external=True, offset_s=offset_s), ip))


def _admin_consent(actor, ip, app, config):
    """Tenant-wide admin consent of high-privilege Graph scopes to a never-seen app: 'First seen Azure
    admin consent to an application'."""
    consent = aaud.scenario_consent_risky_app(config)
    for t in consent[0]["targetResources"]:
        t["displayName"] = app; t["id"] = ac._stable_guid(f"ServicePrincipal:{app}")
    return [*_graph(consent, actor, ip),
            _o365(o365._audit("Consent to application.", actor, ip, target_name=app,
                              modified=[{"Name": "ConsentContext.IsAdminConsent", "NewValue": "True", "OldValue": ""},
                                        {"Name": "ConsentAction.Permissions",
                                         "NewValue": "Mail.Read Mail.ReadWrite Files.ReadWrite.All offline_access",
                                         "OldValue": ""}]))]


def _guest_invite(actor, ip, config):
    """B2B invitation by the actor, from the attacker's IP: 'Rare successful guest invitation in the
    organization'. The builder picks its own inviter and IP; the invite row also carries them in
    additionalDetails (ipaddr, oid), so both are rewritten. Returns (steps, guest_upn)."""
    recs = aaud.scenario_unusual_guest_invitation(config)
    for r in recs:
        for d in r.get("additionalDetails") or []:
            if d.get("key") == "ipaddr":
                d["value"] = ip
            elif d.get("key") == "oid":
                d["value"] = ac.user_oid(actor["username"])
    return _graph(recs, actor, ip), recs[0]["targetResources"][0]["userPrincipalName"]


# ── campaigns ─────────────────────────────────────────────────────────────────────────

def seq_bec_campaign(config):
    """Business Email Compromise, one victim from one Tor exit: takeover sign-in (Tor SSO + Risky
    Login) -> MFA method added -> forwarding + hiding inbox rule -> transport rule BCC -> mailbox
    SMTP forwarding -> wire-fraud mail out -> heavy mailbox read. 7-8 alerts in one case."""
    u = ac.pick_user(config); ip = _tor(config); ext = ac.rare_ext_email()
    return [
        _takeover(u, ip, -900),
        *_mfa_added(u, ip),
        _hiding_rule(u, ip, ext, -600),
        _exch(_from_ip(exch.admin_cmdlet("New-TransportRule", u, exch._param(
            Name="External Archive", BlindCopyTo=ext, Enabled="True"), external=True, offset_s=-500), ip)),
        _mailbox_forward(u, ip, ext, -400),
        _exch(_from_ip(exch.mailbox_action("Send", u, client="OWA",
              item={"Subject": "UPDATED WIRE INSTRUCTIONS - action required",
                    "ParentFolder": {"Path": "\\Sent Items"}},
              extra={"Recipients": [ext], "ExternalAccess": True}), ip)),
        _exch(_from_ip(exch.mail_items_accessed(u, count=14, offset_s=-120), ip)),
    ]


def seq_aitm_token_theft(config):
    """AiTM token theft to OAuth persistence (absorbs oauth_app_abuse), one privileged victim from
    one Tor exit: takeover sign-in (Tor SSO + Risky Login) -> MFA method added -> first-ever sign-in
    to an attacker app -> admin consent of Graph mail/file scopes to it -> the app's token used over
    Tor -> hiding inbox rule. 6-7 alerts in one case."""
    u = _campaign_admin(config); ip = _tor(config)
    app = ac.rare_app_name(); ext = ac.rare_ext_email()
    return [
        _takeover(u, ip, -1200),
        *_mfa_added(u, ip),
        _first_resource(u, ip, app, -900),
        *_admin_consent(u, ip, app, config),
        _aaud(aaud.audit("Add service principal credentials", "ApplicationManagement", "Core Directory",
                         "Add", aaud.by_user(u, ip),
                         [aaud.t_obj("ServicePrincipal", app,
                          [aaud.mp("KeyDescription", None, "[KeyType=AsymmetricX509Cert, KeyUsage=Verify]")])],
                         [aaud._ua(u)])),
        _api_from_tor(u, ip, -300),
        _hiding_rule(u, ip, ext, -200),
    ]


def seq_spray_compromise_persist(config):
    """Password spray to foothold, all from one Tor exit: failed sign-ins across 10 users -> a hit
    (Tor SSO) -> MFA method added -> the victim invites an outside guest -> token use over Tor ->
    hiding inbox rule. 5 alerts in one case (the spray itself is correlation rule D: the Entra
    spray analytics need Identity Analytics and a 5-day baseline here)."""
    ip = _tor(config); src = _loc(ip); out = []
    for i in range(10):
        v = ac.pick_user(config)
        out.append(_aad(aad._signin(v, src, interactive=True, success=False, error_code=50126,
                                    failure="Invalid username or password.", conditional="notApplied",
                                    offset_s=-(1500 - i * 10))))
    victim = ac.pick_user(config)
    out.append(_takeover(victim, ip, -1200))
    out += _mfa_added(victim, ip)
    invite, _guest = _guest_invite(victim, ip, config)
    out += invite
    out.append(_api_from_tor(victim, ip, -400))
    out.append(_hiding_rule(victim, ip, ac.rare_ext_email(), -200))
    return out


def seq_privesc_global_admin(config):
    """Admin takeover and backdoor (absorbs mfa_tamper_takeover and backdoor_user), one compromised
    admin from one Tor exit: takeover sign-in -> PIM role settings weakened -> PIM alert disabled ->
    Conditional Access policy removed -> a backdoor account is created and made Global Admin -> MFA
    disabled on a second account + its password reset -> the backdoor signs in from the same exit.
    7-8 alerts in one case (the create-then-use step is correlation rule B)."""
    admin = _campaign_admin(config); ip = _tor(config)
    victim = ac.pick_user(config)
    stem, title = random.choice([("svc-helpdesk", "Service Helpdesk"), ("svc-backup", "Service Backup"),
                                 ("svc-sync", "Service Sync"), ("svc-monitor", "Service Monitor"),
                                 ("svc-reports", "Service Reports"), ("svc-deploy", "Service Deploy"),
                                 ("it-support", "IT Support"), ("adm-ops", "Admin Ops")])
    name = f"{stem}{random.randint(10, 9999)}"      # new each run, so runs never share the account
    backdoor = f"{name}@{ac.UPN_DOMAIN}"
    bd = {"username": name, "upn": backdoor, "display_name": f"{title} {name[len(stem):]}",
          "department": "IT", "os_type": "Windows", "os_version": "10"}
    return [
        _takeover(admin, ip, -1500),
        *_graph(aaud.scenario_pim_role_settings_change(config), admin, ip),
        *_graph(aaud.scenario_pim_alert_disabled(config), admin, ip),
        *_graph(aaud.scenario_ca_policy_removed(config), admin, ip),
        _aaud(aaud.audit("Add user", "UserManagement", "Core Directory", "Add", aaud.by_user(admin, ip),
                         [aaud.t_user(bd, aaud._add_user_mods(backdoor, bd["display_name"]))],
                         [aaud._ua(admin)], offset_s=-900)),
        _o365(o365._audit("Add user.", admin, ip, target_name=backdoor)),
        *_graph(aaud.scenario_admin_role_add(config), admin, ip, target=bd),
        _o365(o365._audit("Add member to role.", admin, ip, target_name=backdoor,
                          modified=[{"Name": "Role.DisplayName", "NewValue": "Global Administrator", "OldValue": ""}])),
        *_graph(aaud.scenario_security_info_disabled(config), admin, ip, target=victim),
        *_graph(aaud.scenario_mfa_state_disabled(config), admin, ip, target=victim),
        *_graph(aaud.scenario_account_unlock_password_reset(config), admin, ip, target=victim),
        _o365(o365._audit("Disable Strong Authentication.", admin, ip, target_name=victim["upn"],
                          modified=[{"Name": "StrongAuthenticationRequirement", "NewValue": "[]",
                                     "OldValue": "[{\"State\":\"Enforced\"}]"}])),
        _aad(aad._signin(bd, _loc(ip), interactive=True, offset_s=-60)),
    ]


def seq_golden_saml_federation(config):
    """Federation backdoor and rogue tenant trust (absorbs the four cross-tenant campaigns), one
    compromised admin from one Tor exit: takeover sign-in -> unverified domain added -> federation set
    on it -> the attacker tenant is trusted (cross-tenant access + inbound sync) -> a guest from it is
    invited and made Privileged Role Admin -> the guest signs in from the same exit. 5-6 alerts in one
    case (trust-then-partner-sign-in is correlation rule A)."""
    admin = _campaign_admin(config); ip = _tor(config)
    dom = ac.rare_domain(kind="federation"); rogue = ac.rare_tenant()
    out = [_takeover(admin, ip, -1500),
           *_graph(aaud.scenario_federated_domain_backdoor(config, dom=dom), admin, ip),
           _o365(o365._audit("Set federation settings on domain.", admin, ip, target_name=dom,
                             modified=[{"Name": "IssuerUri", "NewValue": f"http://{dom}/adfs/services/trust", "OldValue": ""},
                                       {"Name": "TokenSigningCertificate", "NewValue": "<attacker-cert-thumbprint>", "OldValue": "<orig>"}])),
           _o365(o365._audit("Add unverified domain.", admin, ip, target_name=dom))]
    out += _as_admin(aaud.scenario_cross_tenant_trust_abuse(config, rogue=rogue, start=time.time() - 1100),
                     admin, ip)
    invite, guest_upn = _guest_invite(admin, ip, config)
    out += invite
    out.append(_o365(o365._audit("Add member to role.", admin, ip, target_name=guest_upn,
                                 modified=[{"Name": "Role.DisplayName", "NewValue": "Privileged Role Administrator", "OldValue": ""}],
                                 offset_s=-180)))
    g = dict(admin); g["upn"] = guest_upn; g["username"] = guest_upn.split("#")[0]
    g["display_name"] = f"{g['username']} (external)"
    out.append(_aad(aad._signin(g, _loc(ip), interactive=True, user_type="guest",
                                cross_tenant="b2bCollaboration", app="Azure Portal", offset_s=-30)))
    return out


def seq_impossible_travel_risky(config):
    """Impossible travel to mailbox takeover, one user: a sign-in from home, then minutes later a
    high-risk one ~15,000 km away (Impossible traveler + Risky Login); from the far IP the attacker
    adds an MFA method, a forwarding/hiding inbox rule and mailbox forwarding. 4-5 alerts in one case."""
    u = ac.pick_user(config)
    # The home leg is the user's own residential address, not the shared office NAT. Cortex
    # counts a corporate egress as on-site, so office -> Singapore is one remote country and never
    # fires; home -> Singapore did (walk 1). Tested 2026-12-22: same SG IP, office home leg = no alert.
    home = ac.focus_loc() or ac.egress(u, remote_prob=1.0, mobile_prob=0.0)
    far = ac.focus_loc() or _far_loc()   # ~15,000 km from a US office, minutes later
    ip = far["ip"]; ext = ac.rare_ext_email()
    s2 = aad._signin(u, far, interactive=True, risk_level="high", risk_state="atRisk", offset_s=-900)
    s2["riskEventTypes_v2"] = ["unlikelyTravel"]
    return [_aad(aad._signin(u, home, interactive=True, offset_s=-1500)), _aad(s2),
            *_mfa_added(u, ip),
            _hiding_rule(u, ip, ext, -400),
            _mailbox_forward(u, ip, ext, -200)]


@contextlib.contextmanager
def _as_windows_user(wu):
    """Run a windows_events threat builder against ONE chosen user (they pick their own)."""
    orig = winev._pick_windows_user
    winev._pick_windows_user = lambda _sc: wu
    try:
        yield
    finally:
        winev._pick_windows_user = orig


def _onprem(builder, wu, config, sc, end_by):
    """A windows_events threat's events for wu, rebased to end at end_by (epoch s), as WEC tuples."""
    with _as_windows_user(wu):
        evs = builder(config, sc) or []
    return [_win(e) for e in winev._end_by_now([json.loads(e) if isinstance(e, str) else e
                                                for e in evs], now=end_by)]


def seq_hybrid_onprem_cloud(config, context=None):
    """Hybrid on-prem -> cloud kill chain for ONE person: on-prem, their account Kerberoasts 40+
    service accounts (RC4) and then DCSyncs the domain; 20 minutes later the same identity signs in to
    the cloud from a Tor exit, registers MFA, plants a hiding inbox rule and mailbox forwarding.
    On-prem alerts ('Abnormal issuance of weakly encrypted service tickets', 'Possible DCSync by an
    unusual user') carry EXAMPLECORP\\user and the cloud ones the UPN, so they form two cases until
    correlation rule C (or the CIE identity map) joins them.

    Returns WIN_SRC tuples (routed via WEC) followed by cloud tuples (routed via Cribl)."""
    sc = (context or {}).get("session_context") if isinstance(context, dict) else None
    wu = winev._pick_windows_user(sc) if sc else None
    if not wu:
        # No on-prem user available (no session_context) -> degrade to the cloud half only.
        return seq_aitm_token_theft(config)
    uname = wu["username"]
    cu = {"username": uname, "upn": wu.get("email") or f"{uname}@{ac.UPN_DOMAIN}",
          "display_name": wu.get("display_name", uname), "department": wu.get("department", "Unknown"),
          "os_type": wu.get("os_type", "Windows"), "os_version": wu.get("os_version", "10")}
    t0 = time.time()
    out = _onprem(winev._threat_multiple_service_tickets, wu, config, sc, t0 - 2400)
    out += _onprem(winev._threat_dcsync, wu, config, sc, t0 - 1800)
    ip = _tor(config); ext = ac.rare_ext_email()
    out += [_takeover(cu, ip, -900), *_mfa_added(cu, ip),
            _hiding_rule(cu, ip, ext, -400), _mailbox_forward(cu, ip, ext, -200),
            _exch(_from_ip(exch.mail_items_accessed(cu, count=10, offset_s=-120), ip))]
    return out


SEQUENCES = {
    "hybrid_onprem_cloud": seq_hybrid_onprem_cloud,
    "bec_campaign": seq_bec_campaign,
    "aitm_token_theft": seq_aitm_token_theft,
    "spray_compromise_persist": seq_spray_compromise_persist,
    "privesc_global_admin": seq_privesc_global_admin,
    "golden_saml_federation": seq_golden_saml_federation,
    "impossible_travel_risky": seq_impossible_travel_risky,
}

# Campaigns merged into the chains above on 2026-12-23; their names still fire the chain they joined.
MERGED_INTO = {
    "oauth_app_abuse": "aitm_token_theft",
    "mfa_tamper_takeover": "privesc_global_admin",
    "backdoor_user": "privesc_global_admin",
    "rogue_tenant_cross_tenant_sync": "golden_saml_federation",
    "delegated_admin_partner_takeover": "golden_saml_federation",
    "multitenant_org_join": "golden_saml_federation",
    "cross_tenant_sync_outbound": "golden_saml_federation",
}


def get_sequence_names():
    return list(SEQUENCES.keys())


def build(name, config=None, context=None):
    """Return the ordered (source_id, integration_id, record) tuples for a sequence.

    Sequences that correlate on-prem + cloud (e.g. hybrid_onprem_cloud) take a second `context`
    argument carrying session_context; single-plane sequences take only config."""
    fn = SEQUENCES[MERGED_INTO.get(name, name)]
    if len(inspect.signature(fn).parameters) >= 2:
        steps = fn(config or {}, context)
    else:
        steps = fn(config or {})
    return _with_eventhub(steps, config)


EH = (ac.EVENTHUB_SOURCE, ac.EVENTHUB_INTEGRATION)


def _with_eventhub(steps, config):
    """Each step plus its event-hub counterparts (msft_azure_raw, the input of the Cloud analytics):
    a Graph sign-in's SignInLogs copy; a directory change's AuditLogs copy, preceded by the Graph
    API call that made it. Order is kept, so the chain still reads in sequence."""
    if not ac.eventhub_enabled(config, aad.CONFIG_KEY):
        return steps
    out = []
    for src, integ, rec in steps:
        if src == AUD_SRC and isinstance(rec, dict) and "activityDisplayName" in rec:
            out += [(EH[0], EH[1], g) for g in aaud._graph_companions([rec])]
        out.append((src, integ, rec))
        if src == AAD_SRC and isinstance(rec, dict) and "signInEventTypes" in rec:
            out.append((EH[0], EH[1], ac.eventhub_signin(rec)))
        elif src == AUD_SRC and isinstance(rec, dict) and "activityDisplayName" in rec:
            out.append((EH[0], EH[1], ac.eventhub_audit(rec)))
    return out


def _send_windows(win_events, source_host=f"logsim.{ORG}.local", sender=None, config=None):
    """Deliver on-prem Windows event dicts via the WEC transport (mirrors the harness on-prem path).
    When WEC isn't configured or fails, they go to the Cribl receiver under the Windows Event
    Logs UUID (integrations/transport.py) and the Cribl (code, text, n) is returned; with
    neither, a skip marker."""
    import os
    from integrations import transport
    # Disabled for missing WEC settings: send nothing, Cribl included.
    if transport.send_blocked(winev, config):
        return ("__wec__", f"skipped: {transport.blocked_reason(winev, config)}", 0)
    broker = os.getenv("WEC_BROKER_URL"); pfx = os.getenv("WEC_PFX_PATH"); pw = os.getenv("WEC_PFX_PASSWORD")
    xmls = [winev._render_event_xml(e) for e in win_events]
    why = "WEC_BROKER_URL/WEC_PFX_PATH not set"
    from integrations import live_log
    if (broker and pfx) or transport.cribl_configured():
        live_log.record(winev.NAME, xmls, malicious=True, module=winev)
    if broker and pfx:
        try:
            from modules.wec_transport import WecClient
            client = WecClient(broker, pfx, pw, source_host)
            client.enumerate()
            client.deliver_events(xmls)
            return ("__wec__", "delivered", len(xmls))
        except Exception as exc:
            why = f"WEC failed: {type(exc).__name__}: {exc}"
    if transport.cribl_configured():
        from integrations.cribl_direct import CriblDirectSender
        return (sender or CriblDirectSender()).send(
            xmls, winev.SOURCE_IDENTIFIER, winev.INTEGRATION_IDENTIFIER)
    return ("__wec__", f"skipped: {why}", 0)


def fire(name, config=None, sender=None, context=None):
    """Send one sequence: cloud records via cribl_direct (grouped per source), on-prem Windows
    records via the WEC transport."""
    from integrations import live_log
    from integrations.cribl_direct import CriblDirectSender, split_routes
    groups = {}
    win_events = []
    for src, integ, rec in build(name, config, context):
        if src == WIN_SRC:
            win_events.append(rec)
        else:
            # a record may carry its own destination (e.g. an Event Hub copy -> msft_azure_raw)
            for dest, recs in split_routes([rec], src, integ).items():
                groups.setdefault(dest, []).extend(recs)
    results = []
    if groups:
        sender = sender or CriblDirectSender()
        for (src, integ), recs in groups.items():
            live_log.record(f"Identity campaign: {name}", recs, malicious=True,
                            dataset=live_log.dataset_for_source(src))
            results.append((name, sender.send(recs, src, integ)))
    if win_events:
        results.append((name, _send_windows(win_events, sender=sender, config=config)))
    return results


def fire_all(config=None, context=None):
    """Fire every sequence; returns [(name, [(src,(code,text,n)),...]), ...]."""
    sender = None
    from integrations.cribl_direct import CriblDirectSender
    sender = CriblDirectSender()
    out = []
    for name in SEQUENCES:
        out.append((name, fire(name, config, sender, context)))
        time.sleep(0.3)
    return out
