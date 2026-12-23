"""Live cross-feed campaign coordinator.

The multi-stage identity campaigns in `azuread_threat_sequences` (seven chains: BEC, AiTM to
OAuth persistence, spray, admin takeover, federation/tenant trust, impossible travel, hybrid) span several datasets and two
transports (Cribl for cloud, WEC for on-prem Windows), so they can't ride a single module's
return->dispatch path. This module makes them fire during a LIVE run instead of only via the
validation harness: on each tick its ThreatGate decides (Poisson, wall-clock) whether to launch a
campaign, and if so it builds and SELF-SENDS the whole chain through the proven dual-transport
`seqs.fire()` path, then returns None (nothing for the normal dispatcher).

Design / safety:
- OPT-IN: loaded like any module (has NAME) but only runs when selected. Not in any default set.
- Benign-only safe: returns None in Benign Traffic Only mode -> zero effect on a baseline run.
- Rarer than single-scenario episodes (rate_scale below): a campaign is one high-signal incident,
  not per-feed noise, so it shouldn't match the per-module scenario rate.
- Campaigns self-send via integrations.cribl_direct (+ WEC), the same transport the harness uses;
  WEC steps no-op cleanly when WEC_BROKER_URL/WEC_PFX_PATH aren't set.
"""
import random
import sys

from modules import azure_common as ac
from modules import azuread_threat_sequences as seqs
from modules import threat_events

NAME = "Identity Threat Campaigns"
DESCRIPTION = ("Fires multi-stage cross-feed identity campaigns (BEC, AiTM/OAuth, spray, admin "
               "takeover, federation trust, impossible travel, hybrid on-prem/cloud) during a live run, self-sending via cribl_direct + WEC.")
CONFIG_KEY = "azuread_campaigns_config"
NATIVE_TRANSPORT = "cribl"   # self-sends; each record carries its own feed's route

# A campaign is a whole incident, rarer than a single-feed scenario episode. 0.5 => campaigns fire at
# half the per-module episode rate for the selected threat level.
_CAMPAIGN_RATE_SCALE = 0.5
_GATE = ac.ThreatGate(rate_scale=_CAMPAIGN_RATE_SCALE)

# The dashboard lists each campaign under Threats & Scenarios -> Run Attack Scenario
# (run_campaign below) instead of showing this coordinator as a module card; the CLI
# still loads it as a module.
DASHBOARD_MODULE = False

# Self-sends whole campaigns and returns None, so the tenant-wide threat scheduler can't
# deal it threats through generate_log; it keeps its own ThreatGate.
THREAT_ROTATION = False

# Dashboard titles, in the order the campaigns are listed there.
CAMPAIGN_TITLES = {
    "hybrid_onprem_cloud":      "Hybrid On-Prem → Cloud (Kerberoast → DCSync → TOR sign-in → MFA added → mail rules)",
    "bec_campaign":             "Business Email Compromise (TOR takeover → MFA added → hiding/forwarding rules → wire-fraud mail)",
    "aitm_token_theft":         "AiTM Token Theft → OAuth Persistence (TOR takeover → MFA added → rogue app consent → API over TOR → mail rule)",
    "spray_compromise_persist": "Password Spray → Foothold (spray → TOR sign-in → MFA added → guest invite → mail rule)",
    "privesc_global_admin":     "Admin Takeover + Backdoor (TOR admin sign-in → PIM/CA weakened → backdoor Global Admin → MFA disabled on a user)",
    "golden_saml_federation":   "Federation Backdoor + Rogue Tenant Trust (unverified domain → federation → tenant trust → privileged guest)",
    "impossible_travel_risky":  "Impossible Travel → Mailbox Takeover (home → Singapore sign-in → MFA added → mail forwarding)",
}


def run_campaign(name, config=None, context=None):
    """Send one campaign now (dashboard Run Attack Scenario). Raises if any cloud batch
    was rejected, so the run shows as failed instead of silently 'done'. Windows steps
    go via Cribl when WEC isn't configured, and are skipped, not failed, with neither."""
    results = seqs.fire(name, config, context=context)
    failed = []
    for _name, res in results:
        code, text = res[0], res[1]
        if code == "__wec__":
            print(f"[{NAME}] {name}: Windows steps {text}")
        elif not (isinstance(code, int) and 200 <= code < 300):
            failed.append(f"HTTP {code}: {str(text)[:120]}")
        else:
            print(f"[{NAME}] {name}: sent {res[2]} record(s)")
    if failed:
        raise RuntimeError(f"campaign '{name}' rejected: " + "; ".join(failed))
    return results


def get_threat_names():
    """Campaign names, so the 'specific threat' menu can launch one on demand."""
    return list(seqs.SEQUENCES.keys())


def _fire(name, config, context):
    try:
        seqs.fire(name, config, context=context)   # self-sends cloud (Cribl) + on-prem (WEC)
        # Nothing goes through the dispatcher, so announce the launch to the storyboard.
        threat_events.emit(sys.modules[__name__], name)
        return (seqs.build, name)
    except Exception as e:   # never let a campaign error kill the module loop
        print(f"[{NAME}] campaign '{name}' error: {str(e)[:160]}")
        return None


def generate_log(config=None, threat_level="Realistic", benign_only=False,
                 scenario=None, scenario_event=None, context=None):
    # On-demand (menu / harness-style): launch a named campaign.
    if scenario_event:
        name = scenario_event if scenario_event in seqs.SEQUENCES else scenario_event.lower()
        name = seqs.MERGED_INTO.get(name, name)   # names of campaigns merged on 2026-12-23
        if name in seqs.SEQUENCES:
            _fire(name, config, context)
        return None
    # No campaigns during baseline / benign-only runs.
    if benign_only or threat_level == "Benign Traffic Only":
        return None
    # Poisson gate: occasionally launch a random campaign for this threat level.
    if _GATE.fire(threat_level, config):
        _fire(random.choice(list(seqs.SEQUENCES)), config, context)
    # This module self-sends; nothing goes through the normal dispatcher.
    return None
