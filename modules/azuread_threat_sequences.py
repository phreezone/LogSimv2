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
import collections
import inspect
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
    operator' analytics key on. Each run gets new infrastructure, so runs do not merge."""
    loc = dict(ac.rare_asn_loc(country=country))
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


# ── sequences ─────────────────────────────────────────────────────────────────────────

def seq_aitm_token_theft(config):
    """AiTM/token-theft takeover: TOR sign-in (High) -> attacker registers MFA -> token reset."""
    u = ac.pick_user(config); ip = _tor(config); loc = _loc(ip)
    s = aad._signin(u, loc, interactive=True, risk_level="high", risk_state="atRisk", offset_s=-600)
    s["riskEventTypes_v2"] = ["anonymizedIPAddress", "unfamiliarFeatures"]
    return [_aad(s),
            _o365(o365._audit("User registered security info.", u, ip,
                              modified=[{"Name": "SecurityInfo.Method", "NewValue": "Mobile app notification", "OldValue": ""}])),
            _mfa_registered(u, ip, "PhoneAppNotification"),
            _o365(o365._audit("Update StsRefreshTokenValidFrom Timestamp.", u, ip))]


def seq_spray_compromise_persist(config):
    """Password spray (Medium) -> success -> attacker adds MFA method (persistence)."""
    ip = _tor(config); src = _loc(ip); out = []
    for i in range(10):
        v = ac.pick_user(config)
        out.append(_aad(aad._signin(v, src, interactive=True, success=False, error_code=50126,
                                    failure="Invalid username or password.", conditional="notApplied",
                                    offset_s=-(300 - i * 10))))
    victim = ac.pick_user(config)
    out.append(_aad(aad._signin(victim, src, interactive=True, offset_s=-30)))
    out.append(_o365(o365._audit("User registered security info.", victim, ip,
                                 modified=[{"Name": "SecurityInfo.Method", "NewValue": "Mobile app notification", "OldValue": ""}])))
    out.append(_mfa_registered(victim, ip, "PhoneAppNotification"))
    return out


def seq_golden_saml_federation(config):
    """Federation backdoor (T1484 Domain/Tenant Policy Modification): admin -> set federation -> add domain."""
    admin = _campaign_admin(config)
    home = ac.focus_loc() or ac.egress(admin); ip = home["ip"]
    dom = ac.rare_domain(kind="federation")
    return [_aad(aad._signin(admin, home, interactive=True, ca_result="success", offset_s=-400)),
            *_graph(aaud.scenario_federated_domain_backdoor(config, dom=dom), admin, ip),
            _o365(o365._audit("Set federation settings on domain.", admin, ip, target_name=ac.UPN_DOMAIN,
                              modified=[{"Name": "IssuerUri", "NewValue": "http://any.sts/adfs/services/trust", "OldValue": ""},
                                        {"Name": "TokenSigningCertificate", "NewValue": "<attacker-cert-thumbprint>", "OldValue": "<orig>"}])),
            _o365(o365._audit("Add unverified domain.", admin, ip, target_name=dom))]


def seq_privesc_global_admin(config):
    """Privilege escalation: compromised user -> granted Global Admin -> PIM MFA requirement removed."""
    admin = _campaign_admin(config)
    u = ac.pick_user(config); ip = _tor(config)
    return [_aad(aad._signin(admin, _loc(ip), interactive=True,
                             risk_level="medium", risk_state="atRisk", offset_s=-400)),
            *_graph(aaud.scenario_admin_role_add(config), admin, ip, target=u),
            *_graph(aaud.scenario_pim_role_settings_change(config), admin, ip),
            _o365(o365._audit("Add member to role.", admin, ip, target_name=u["upn"],
                              modified=[{"Name": "Role.DisplayName", "NewValue": "Global Administrator", "OldValue": ""}])),
            _o365(o365._audit("Update role setting in PIM.", admin, ip, target_name="Global Administrator",
                              modified=[{"Name": "RequireMfaOnActivation", "NewValue": "False", "OldValue": "True"}]))]


def seq_mfa_tamper_takeover(config):
    """Defense evasion + takeover: attacker disables MFA for target, resets password, signs in as them."""
    attacker = _campaign_admin(config); target = ac.pick_user(config); src = _host(); ip = src["ip"]
    return [_aad(aad._signin(attacker, src, interactive=True, offset_s=-300)),
            *_graph(aaud.scenario_security_info_disabled(config), attacker, ip, target=target),
            *_graph(aaud.scenario_mfa_state_disabled(config), attacker, ip, target=target),
            *_graph(aaud.scenario_account_unlock_password_reset(config), attacker, ip, target=target),
            _o365(o365._audit("Disable Strong Authentication.", attacker, ip, target_name=target["upn"],
                              modified=[{"Name": "StrongAuthenticationRequirement", "NewValue": "[]", "OldValue": "[{\"State\":\"Enforced\"}]"}])),
            _o365(o365._audit("Reset user password.", attacker, ip, target_name=target["upn"])),
            _aad(aad._signin(target, src, interactive=True, offset_s=-30))]


def seq_impossible_travel_risky(config):
    """Impossible traveler: success in US then minutes later a high-risk success abroad."""
    u = ac.pick_user(config)
    # The home leg is the user's own residential address, not the shared office NAT. Cortex
    # counts a corporate egress as on-site, so office -> Singapore is one remote country and never
    # fires; home -> Singapore did (walk 1). Tested 2026-12-22: same SG IP, office home leg = no alert.
    home = ac.focus_loc() or ac.egress(u, remote_prob=1.0, mobile_prob=0.0)
    far = ac.focus_loc() or _far_loc()   # ~15,000 km from a US office, minutes later
    s2 = aad._signin(u, far, interactive=True, risk_level="high", risk_state="atRisk", offset_s=-60)
    s2["riskEventTypes_v2"] = ["unlikelyTravel"]
    return [_aad(aad._signin(u, home, interactive=True, offset_s=-600)), _aad(s2)]


def seq_backdoor_user(config):
    """Persistence via new account: admin creates a user and grants it a privileged role; it signs in."""
    admin = _campaign_admin(config); ip = ac.egress(admin)["ip"]
    # A new name each run, so this run's case never groups with an earlier backdoor_user case
    # through the account (the fixed svc-helpdesk merged run 4 into old case 80569).
    stem, title = random.choice([("svc-helpdesk", "Service Helpdesk"), ("svc-backup", "Service Backup"),
                                 ("svc-sync", "Service Sync"), ("svc-monitor", "Service Monitor"),
                                 ("svc-reports", "Service Reports"), ("svc-deploy", "Service Deploy"),
                                 ("it-support", "IT Support"), ("adm-ops", "Admin Ops")])
    name = f"{stem}{random.randint(10, 9999)}"
    backdoor = f"{name}@{ac.UPN_DOMAIN}"
    bd = {"username": name, "upn": backdoor, "display_name": f"{title} {name[len(stem):]}",
          "department": "IT", "os_type": "Windows", "os_version": "10"}
    return [_aad(aad._signin(admin, ac.egress(admin), interactive=True, ca_result="success", offset_s=-500)),
            _aaud(aaud.audit("Add user", "UserManagement", "Core Directory", "Add", aaud.by_user(admin, ip),
                             [aaud.t_user(bd, aaud._add_user_mods(backdoor, bd["display_name"]))],
                             [aaud._ua(admin)], offset_s=-400)),
            *_graph(aaud.scenario_admin_role_add(config), admin, ip, target=bd),
            _o365(o365._audit("Add user.", admin, ip, target_name=backdoor)),
            _o365(o365._audit("Add member to role.", admin, ip, target_name=backdoor,
                              modified=[{"Name": "Role.DisplayName", "NewValue": "Privileged Role Administrator", "OldValue": ""}])),
            _aad(aad._signin(bd, _loc(_tor(config)), interactive=True, offset_s=-30))]


def seq_rogue_tenant_cross_tenant_sync(config):
    """Rogue-tenant trust (cloud 'rogue forest join', T1484.002 Trust Modification): a compromised
    admin trusts an attacker-controlled external tenant via cross-tenant access + cross-tenant sync,
    inbound B2B users are provisioned from it, one is granted a privileged role, then signs in from
    the rogue tenant. Spans sign-ins, O365 directory audit, and the Graph directory-audit feed."""
    admin = _campaign_admin(config)
    ip = _tor(config)
    rogue = ac.rare_tenant()            # one never-seen rogue tenant threaded through every step
    guest_upn = f"intern_{rogue['domain'].split('.')[0]}#EXT#@{ac.UPN_DOMAIN}"
    out = []
    # 1) admin account takeover from an anonymized/foreign IP (High)
    s = aad._signin(admin, _loc(ip), interactive=True, risk_level="high", risk_state="atRisk",
                    offset_s=-900)
    s["riskEventTypes_v2"] = ["anonymizedIPAddress", "unfamiliarFeatures"]
    out.append(_aad(s))
    # 2) trust the rogue external tenant: cross-tenant access + cross-tenant sync (3 audit records)
    # (between the -900 s takeover and the guest steps below; the trust chain ends <= -240 s)
    out += _as_admin(aaud.scenario_cross_tenant_trust_abuse(config, rogue=rogue, start=time.time() - 840),
                     admin, ip)
    # 3) inbound B2B guest provisioned from the rogue tenant
    out.append(_o365(o365._audit("Add user.", admin, ip, target_name=guest_upn,
                                 modified=[{"Name": "UserType", "NewValue": "Guest", "OldValue": ""},
                                           {"Name": "Source", "NewValue": rogue["domain"], "OldValue": ""}],
                                 offset_s=-180)))
    # 4) privileged role granted to the provisioned guest (privilege path through the trust)
    out.append(_o365(o365._audit("Add member to role.", admin, ip, target_name=guest_upn,
                                 modified=[{"Name": "Role.DisplayName", "NewValue": "Privileged Role Administrator", "OldValue": ""}],
                                 offset_s=-120)))
    # 5) the rogue-tenant guest signs in cross-tenant and uses the access
    g = dict(admin); g["upn"] = guest_upn; g["username"] = "intern_rogue"; g["display_name"] = "intern (external)"
    out.append(_aad(aad._signin(g, _loc(ip), interactive=True, user_type="guest",
                                cross_tenant="b2bCollaboration", app="My Apps", offset_s=-30)))
    return out


def seq_delegated_admin_partner_takeover(config):
    """GDAP/DAP partner takeover: admin takeover -> an external partner is added and promoted with
    Global Admin over the tenant -> the partner acts (adds a role) -> partner signs in cross-tenant."""
    admin = _campaign_admin(config); ip = _tor(config)
    rogue = ac.rare_tenant()
    out = [_aad(aad._signin(admin, _loc(ip), interactive=True, risk_level="high",
                            risk_state="atRisk", offset_s=-700))]
    out += _as_admin(aaud.scenario_delegated_admin_partner_abuse(config, rogue=rogue,
                                                                 start=time.time() - 660), admin, ip)
    # partner-controlled admin grants itself a directory role, then signs in from the partner tenant
    partner_upn = f"partner-admin_{rogue['domain'].split('.')[0]}#EXT#@" + ac.UPN_DOMAIN
    out.append(_o365(o365._audit("Add member to role.", admin, ip, target_name=partner_upn,
                                 modified=[{"Name": "Role.DisplayName", "NewValue": "Global Administrator", "OldValue": ""}],
                                 offset_s=-60)))
    g = dict(admin); g["upn"] = partner_upn; g["username"] = "partner_admin"
    out.append(_aad(aad._signin(g, _loc(ip), interactive=True, user_type="guest",
                                cross_tenant="b2bCollaboration", app="Azure Portal", offset_s=-20)))
    return out


def seq_multitenant_org_join(config):
    """Tenant folded into an attacker-run multi-tenant org with inbound identity sync -> members
    provisioned from the attacker tenant (cloud 'rogue forest' persistence)."""
    admin = _campaign_admin(config); ip = _tor(config)
    rogue = ac.rare_tenant()
    out = [_aad(aad._signin(admin, _loc(ip), interactive=True, risk_level="high",
                            risk_state="atRisk", offset_s=-1200))]
    out += _as_admin(aaud.scenario_multitenant_org_join(config, rogue=rogue, start=time.time() - 1140),
                     admin, ip)
    out.append(_o365(o365._audit("Add user.", admin, ip,
                                 target_name=f"mto_member_{rogue['domain'].split('.')[0]}#EXT#@" + ac.UPN_DOMAIN,
                                 modified=[{"Name": "UserType", "NewValue": "Member", "OldValue": ""},
                                           {"Name": "Source", "NewValue": rogue["domain"] + " (MTO sync)", "OldValue": ""}],
                                 offset_s=-60)))
    return out


def seq_cross_tenant_sync_outbound(config):
    """Outbound cross-tenant sync: admin takeover -> outbound B2B + user sync to the rogue tenant ->
    our users are provisioned OUT (user/data exfiltration via the identity fabric)."""
    admin = _campaign_admin(config); ip = _tor(config)
    rogue = ac.rare_tenant()
    out = [_aad(aad._signin(admin, _loc(ip), interactive=True, risk_level="high",
                            risk_state="atRisk", offset_s=-1200))]
    out += _as_admin(aaud.scenario_cross_tenant_sync_outbound(config, rogue=rogue, start=time.time() - 1140),
                     admin, ip)
    # a couple of our users get provisioned outbound (modeled as directory reads of the sync job)
    for i in range(2):
        v = ac.pick_user(config)
        out.append(_o365(o365._audit("Add user.", admin, ip, target_name=v["upn"],
                                     modified=[{"Name": "Source", "NewValue": rogue["domain"] + " (outbound sync)", "OldValue": ""}],
                                     offset_s=-60 + i * 10)))
    return out


# ── correlated cross-feed campaigns ────────────────────────────────────────────────────
# Each threads ONE victim identity through several feeds so XSIAM stitches the events into a single
# incident. Rare entities (apps/domains/IPs) come from the reserved pools, so each campaign uses
# never-seen indicators. Compromised identities are ACTIVE accounts (pick_user) except where a stale
# account is the point (stale-reactivation uses the departed cohort).

def seq_bec_campaign(config):
    """Business Email Compromise: TOR account takeover -> MFA method added (persistence) -> hiding
    inbox rule + external auto-forward -> wire-fraud mail to an external party -> heavy mailbox read.
    Spans sign-ins, O365 directory audit, and Exchange."""
    u = ac.pick_user(config); ip = _tor(config)
    ext = ac.rare_ext_email()
    s = aad._signin(u, _loc(ip), interactive=True, risk_level="high", risk_state="atRisk", offset_s=-900)
    s["riskEventTypes_v2"] = ["anonymizedIPAddress", "unfamiliarFeatures"]
    return [
        _aad(s),
        _o365(o365._audit("User registered security info.", u, ip,
                          modified=[{"Name": "SecurityInfo.Method", "NewValue": "Phone (SMS)", "OldValue": ""}])),
        _mfa_registered(u, ip, "OneWaySMS"),
        # Every mailbox step runs from the takeover IP, so the case groups on it (it split 4 ways).
        _exch(_from_ip(exch.admin_cmdlet("New-InboxRule", u, exch._param(
            Name=".", SubjectOrBodyContainsWords="invoice;wire;payment;bank;routing",
            ForwardTo=ext, DeleteMessage="True", StopProcessingRules="True"),
            target_user=u, external=True, offset_s=-600), ip)),
        _exch(_from_ip(exch.admin_cmdlet("New-TransportRule", u, exch._param(
            Name="External Archive", BlindCopyTo=ext, Enabled="True"), external=True, offset_s=-500), ip)),
        _exch(_from_ip(exch.mailbox_action("Send", u, client="OWA",
              item={"Subject": "UPDATED WIRE INSTRUCTIONS - action required",
                    "ParentFolder": {"Path": "\\Sent Items"}},
              extra={"Recipients": [ext], "ExternalAccess": True}), ip)),
        _exch(_from_ip(exch.mail_items_accessed(u, count=14, offset_s=-120), ip)),
    ]


def seq_oauth_app_abuse(config):
    """Illicit-consent OAuth abuse, end to end: a user consents a never-seen app high-privilege Graph
    scopes -> a credential is added to the app -> the app's service principal signs in from a hosting
    ASN -> it enumerates mailboxes and exfiltrates sensitive mail. Spans O365 audit, Graph directory
    audit, sign-ins, and Exchange."""
    u = _campaign_admin(config); ip = ac.egress(u)["ip"]
    app = ac.rare_app_name()
    consent = aaud.scenario_consent_risky_app(config)
    for t in consent[0]["targetResources"]:
        t["displayName"] = app; t["id"] = ac._stable_guid(f"ServicePrincipal:{app}")
    out = [
        *_graph(consent, u, ip),
        _o365(o365._audit("Consent to application.", u, ip, target_name=app,
                          modified=[{"Name": "ConsentContext.IsAdminConsent", "NewValue": "True", "OldValue": ""},
                                    {"Name": "ConsentAction.Permissions",
                                     "NewValue": "Mail.Read Mail.ReadWrite Files.ReadWrite.All offline_access",
                                     "OldValue": ""}])),
        _aaud(aaud.audit("Add service principal credentials", "ApplicationManagement", "Core Directory",
                         "Add", aaud.by_user(u),
                         [aaud.t_obj("ServicePrincipal", app,
                          [aaud.mp("KeyDescription", None, "[KeyType=AsymmetricX509Cert, KeyUsage=Verify]")])],
                         [aaud._ua(u)])),
    ]
    sp = aad._sp_signin(ac.rare_asn_loc())
    sp["appDisplayName"] = app; sp["appId"] = ac.app_id(app)
    sp["riskState"] = "atRisk"; sp["riskLevelDuringSignIn"] = "high"
    out.append(_aad(sp))
    # app reads many mailboxes, then exfiltrates sensitive mail externally
    for i in range(8):
        v = ac.pick_user(config)
        out.append(_exch(exch.mail_items_accessed(v, count=1, offset_s=-(200 - i * 10))))
    ext = ac.rare_ext_email()
    out.append(_exch(exch.mailbox_action("Send", u, client="REST",
               item={"Subject": "Export - confidential", "ParentFolder": {"Path": "\\Sent Items"}},
               extra={"Recipients": [ext], "ExternalAccess": True})))
    return out


def seq_hybrid_onprem_cloud(config, context=None):
    """Hybrid on-prem -> cloud kill chain for ONE identity: the user logs on at their workstation
    (on-prem AD Kerberos), an attacker harvests creds there and moves laterally, then the SAME
    identity's token surfaces in the cloud from a hosting ASN (AiTM/token theft), registers MFA
    persistence, and exfiltrates mail. Spans the WEC Windows feed AND the cloud feeds, joined by the
    shared identity (EXAMPLECORP\\user on-prem == user@domain in cloud) -- the correlation ITDR needs
    the CIE identity map populated to fully asset-join, but the events line up by identity + time.

    Returns WIN_SRC tuples (routed via WEC) interleaved with cloud tuples (routed via Cribl)."""
    sc = (context or {}).get("session_context") if isinstance(context, dict) else None
    wu = winev._pick_windows_user(sc) if sc else None
    if not wu:
        # No on-prem user available (no session_context) -> degrade to the cloud half only.
        return seq_aitm_token_theft(config)

    # cloud identity for the SAME person (username -> UPN)
    uname = wu["username"]
    cu = {"username": uname, "upn": wu.get("email") or f"{uname}@{ac.UPN_DOMAIN}",
          "display_name": wu.get("display_name", uname), "department": wu.get("department", "Unknown"),
          "os_type": wu.get("os_type", "Windows"), "os_version": wu.get("os_version", "10")}
    t0 = time.time()
    lid1 = winev._new_logon_id()
    out = []

    # 1) ON-PREM: legitimate morning workstation logon (TGT -> DC logon -> endpoint logon). The
    #    Kerberos artifact here is a TGT request (4768) -- ticket METADATA (enc type, options, SIDs),
    #    not the ticket bytes, exactly as a DC logs it.
    out.append(_win(winev._build_4768(wu, config, ts=t0 - 1800)))
    out.append(_win(winev._dc_logon_event(wu, config, ip_override=wu.get("ip"), logon_id=lid1, ts=t0 - 1799)))
    out.append(_win(winev._build_4624(wu, config, logon_type=2, auth_pkg=winev._NEG_PACKAGE,
                                      target_logon_id=lid1, ts=t0 - 1798)))
    # 2) ON-PREM: Kerberoast -- attacker requests a WEAKLY-ENCRYPTED (RC4, 0x17) service ticket for a
    #    USER service-account SPN. Use the module's roastable SPN inventory so ServiceName resolves to
    #    a user account (svc_*), NOT a computer account ($) -- XSIAM's Kerberoasting rule discards
    #    ServiceName values ending in "$", so a machine-account target would never fire.
    roast_spn = random.choice(winev._KERBEROAST_SPNS)
    svc_host = roast_spn.split("/")[1].split(":")[0]
    out.append(_win(winev._build_4769(wu, config, service_spn=roast_spn, encryption="0x17", ts=t0 - 900)))
    # attacker then uses cracked creds to reach the service host (lateral, Kerberos logon type 3)
    lid2 = winev._new_logon_id()
    out.append(_win(winev._build_4624(wu, config, logon_type=3, auth_pkg=winev._KRB_PACKAGE,
                                      target_logon_id=lid2, workstation_override=svc_host.split(".")[0].upper(),
                                      ts=t0 - 880)))

    # 3) CLOUD: a DIFFERENT token system. The attacker replays a stolen Primary Refresh Token (PRT)
    #    from a hosting ASN -> a NON-interactive sign-in whose incomingTokenType is primaryRefreshToken
    #    (how Entra records a token replay), high risk + anonymized IP. This is OAuth/PRT, not the
    #    on-prem Kerberos ticket; the two planes link by IDENTITY, not by one token crossing over.
    s = aad._signin(cu, ac.rare_asn_loc(), interactive=False, risk_level="high", risk_state="atRisk",
                    offset_s=-600)
    s["riskEventTypes_v2"] = ["anonymizedIPAddress", "unfamiliarFeatures"]
    out.append(_aad(s))
    # 4) CLOUD: attacker registers an MFA method on the account (persistence)
    out.append(_o365(o365._audit("User registered security info.", cu, s["ipAddress"],
                                 modified=[{"Name": "SecurityInfo.Method", "NewValue": "Phone (SMS)", "OldValue": ""}])))
    out.append(_mfa_registered(cu, s["ipAddress"], "OneWaySMS"))
    # 5) CLOUD: mail exfiltration to a never-seen external address
    ext = ac.rare_ext_email()
    out.append(_exch(exch.mailbox_action("Send", cu, client="REST",
               item={"Subject": "Financials - export", "ParentFolder": {"Path": "\\Sent Items"}},
               extra={"Recipients": [ext], "ExternalAccess": True})))
    out.append(_exch(exch.mail_items_accessed(cu, count=10, offset_s=-120)))
    return out




SEQUENCES = {
    "hybrid_onprem_cloud": seq_hybrid_onprem_cloud,
    "bec_campaign": seq_bec_campaign,
    "oauth_app_abuse": seq_oauth_app_abuse,
    "rogue_tenant_cross_tenant_sync": seq_rogue_tenant_cross_tenant_sync,
    "delegated_admin_partner_takeover": seq_delegated_admin_partner_takeover,
    "multitenant_org_join": seq_multitenant_org_join,
    "cross_tenant_sync_outbound": seq_cross_tenant_sync_outbound,
    "aitm_token_theft": seq_aitm_token_theft,
    "spray_compromise_persist": seq_spray_compromise_persist,
    "golden_saml_federation": seq_golden_saml_federation,
    "privesc_global_admin": seq_privesc_global_admin,
    "mfa_tamper_takeover": seq_mfa_tamper_takeover,
    "impossible_travel_risky": seq_impossible_travel_risky,
    "backdoor_user": seq_backdoor_user,
}


def get_sequence_names():
    return list(SEQUENCES.keys())


def build(name, config=None, context=None):
    """Return the ordered (source_id, integration_id, record) tuples for a sequence.

    Sequences that correlate on-prem + cloud (e.g. hybrid_onprem_cloud) take a second `context`
    argument carrying session_context; single-plane sequences take only config."""
    fn = SEQUENCES[name]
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


def _send_windows(win_events, source_host="logsim.examplecorp.local", sender=None):
    """Deliver on-prem Windows event dicts via the WEC transport (mirrors the harness on-prem path).
    When WEC isn't configured or fails, they go to the Cribl receiver under the Windows Event
    Logs UUID (integrations/transport.py) and the Cribl (code, text, n) is returned; with
    neither, a skip marker."""
    import os
    from integrations import transport
    broker = os.getenv("WEC_BROKER_URL"); pfx = os.getenv("WEC_PFX_PATH"); pw = os.getenv("WEC_PFX_PASSWORD")
    xmls = [winev._render_event_xml(e) for e in win_events]
    why = "WEC_BROKER_URL/WEC_PFX_PATH not set"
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
            results.append((name, sender.send(recs, src, integ)))
    if win_events:
        results.append((name, _send_windows(win_events, sender=sender)))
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
