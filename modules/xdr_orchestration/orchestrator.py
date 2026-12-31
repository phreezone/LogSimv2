# modules/xdr_orchestration/orchestrator.py
#
# The coordinator: runs a STORY end to end. Per step it fires the real technique
# on the box (executor) AND emits the step's synthetic network logs pinned to the
# box's discovered identity, right around the same wall-clock — so XSIAM stitches
# endpoint + network into one incident.
#
# Fail-closed: nothing fires unless connection.preflight() passes (a live box that
# can't receive commands, a down agent, etc. aborts the run with the reason).
#
# Registered as a scenario in log_simulator.get_scenarios() via run_reference_story
# so it flows through the existing driver, run-tracking, and transports unchanged.

import random
import string
import sys
import time
from typing import Optional

from .connection import WorkstationConnection, ConnectionError
from .executor import build_executor
from .stories import (
    Story, get_reference_story, get_intrusion_story, get_quick_story,
    get_lateral_story, get_persistence_story, get_fullchain_story,
    get_story, override_domain, _annotate, story_domains, freshen_domains,
    DEFAULT_NETWORK_VENDORS, is_chain_step, chain_actions,
)
from . import ledger as _ledger
from . import policy as _policy
from .handoff import normalize_params, resolve_handoff_params
from .timing import resolve_timing
from .scorecard import build_scorecard


def _select_steps(steps, only_steps, skip_steps):
    """Return [(orig_index_1based, step)] after applying the only/skip filters.

    only_steps/skip_steps are 1-based step numbers (as the UI and the summary show
    them). `only_steps` wins when both are given. Out-of-range numbers are ignored.
    An empty/None filter keeps every step."""
    pairs = list(enumerate(steps, 1))
    if only_steps:
        keep = {int(i) for i in only_steps}
        return [(i, s) for (i, s) in pairs if i in keep]
    if skip_steps:
        drop = {int(i) for i in skip_steps}
        return [(i, s) for (i, s) in pairs if i not in drop]
    return pairs


# Modules that carry IDENTITY alignment rather than a pickable network vendor. Their
# per-step events (e.g. a 4720/4732 account-creation pair pinned to the box) emit
# alongside the technique regardless of the run's network-vendor selection, the same
# way the DHCP/logon anchors do. _emit still no-ops cleanly if the module isn't loaded.
_IDENTITY_MODULES = {"Windows Event Log"}


def _emit(all_modules, module_key, event, context, config, verbose=True):
    """Emit one synthetic network log via the named module, mirroring the proven
    scenario pattern (module.generate_log(...) -> process_and_send). process_and_send
    is imported lazily to avoid a circular import at get_scenarios() load time."""
    module = all_modules.get(module_key)
    if module is None:
        if verbose:
            print(f"    - skip {module_key}/{event}: module not loaded")
        return 0
    try:
        from log_simulator import process_and_send  # lazy: avoids circular import
        result = module.generate_log(config, scenario_event=event, context=context)
        if not result:
            return 0
        content, name = result if isinstance(result, tuple) else (result, event)
        if content:
            process_and_send(content, module, config, name)
            if verbose:
                print(f"    - emitted {module_key}/{event} (src_ip={context.get('src_ip')})")
            return 1
    except Exception as e:
        print(f"    - ERROR emitting {module_key}/{event}: {e}")
    return 0


# Pre-run cleanup reaches open box-cases modified in the last 72 hours (~300 open
# cases on this tenant, so ~4 pages). A stale box-case that still matters is one
# still absorbing alerts, so it is always recently modified.
CLEANUP_LOOKBACK_MIN = 72 * 60


def _resolve_prior_incidents(identity, verbose=True):
    """Best-effort: resolve prior OPEN XSIAM incidents for the box identity so the
    upcoming run's fresh case is the only grouping target for its network alerts.

    XSIAM folds a correlation (network) alert into any open incident sharing its
    user/host entity. With several stale box-cases open, a run's network alerts can
    group into an OLDER case while its endpoint alerts form a NEW one — splitting the
    story. Resolving the priors makes the stitch deterministic (this automates the
    manual case-closing that was the difference between a stitched and a split run).

    NEVER fatal: any failure (no XSIAM creds, API error) logs and returns 0 so the
    run proceeds. Only ever targets incidents matching the box user/host; uses the
    reversible `resolved_security_testing` status. Returns the count resolved.
    """
    user = identity.get("username")
    host = identity.get("hostname")
    try:
        from integrations.xsiam_client import XsiamClient, XsiamError
    except Exception as e:
        if verbose:
            print(f"[XDR] cleanup skipped — XSIAM client unavailable: {e}")
        return 0
    try:
        client = XsiamClient()
    except Exception as e:
        if verbose:
            print(f"[XDR] cleanup skipped — no XSIAM API credentials: {e}")
        return 0
    try:
        # Match on user OR host: query each and union by incident_id so a case keyed
        # on only one of the two entities is still caught. Search by MODIFICATION
        # time: an old box-case that is still open keeps absorbing each run's alerts,
        # so it was modified recently even if it was opened days ago (a creation-time
        # window missed case 70436, opened 11-07, and the run split across it).
        # One sweep of recently-modified open cases, matched on user OR host locally
        # (two filtered sweeps cost twice the paging for the same cases).
        u, h = (user or "").lower(), (host or "").lower()
        found = {}
        for inc in client.get_open_incidents(minutes_back=CLEANUP_LOOKBACK_MIN,
                                             time_field="modification_time"):
            users = [str(x).lower() for x in (inc.get("users") or [])]
            hosts = [str(x).lower() for x in (inc.get("hosts") or [])]
            if (u and any(x == u or x.endswith("\\" + u) for x in users)) or \
               (h and any(h in x for x in hosts)):
                found[inc.get("incident_id")] = inc
    except XsiamError as e:
        if verbose:
            print(f"[XDR] cleanup skipped — could not list incidents: {e}")
        return 0
    if not found:
        if verbose:
            print(f"[XDR] cleanup — no prior open incidents for user={user} host={host}")
        return 0
    resolved = 0
    for inc_id, inc in found.items():
        try:
            client.resolve_incident(
                inc_id,
                comment=f"LogSim XDR pre-run cleanup: resolving prior open box-case so "
                        f"this run's network alerts stitch into a single fresh incident.")
            resolved += 1
            if verbose:
                print(f"[XDR] cleanup — resolved prior incident {inc_id} "
                      f"(alerts={inc.get('alert_count')}, users={inc.get('users')})")
        except XsiamError as e:
            print(f"[XDR] cleanup — FAILED to resolve incident {inc_id}: {e}")
    return resolved


def run_story(all_modules, config, story: Optional[Story] = None, *,
              connection: Optional[WorkstationConnection] = None,
              dry_run: Optional[bool] = None, verbose: bool = True,
              cleanup_prior_incidents: bool = False,
              only_steps=None, skip_steps=None, pace: Optional[float] = None,
              domain_override: Optional[str] = None,
              fresh_domains: bool = True,
              cradle_url: Optional[str] = None,
              network_vendors=None,
              anchor_dhcp: Optional[bool] = None,
              anchor_logon: Optional[bool] = None,
              timing_profile: Optional[str] = None, jitter: Optional[float] = None,
              timing_seed: Optional[int] = None,
              prevention_probe: bool = False, on_prevention: str = "warn",
              policy_controller=None,
              scorecard: bool = False, scorecard_wait: float = 0,
              scorecard_minutes: Optional[int] = None, scorecard_client=None,
              ledger: bool = True, ledger_path: Optional[str] = None,
              story_id: Optional[str] = None) -> dict:
    """Run one story. Returns a summary dict {ok, identity, steps, emitted, results,
    scorecard, timing, prevention}.

    Fail-closed on preflight. `dry_run` forces the DryRun executor (no technique
    fires); by default a stub-transport connection implies dry-run.

    `cleanup_prior_incidents` (default OFF): resolve prior OPEN XSIAM incidents for
    the box identity before firing so this run's alerts coalesce into one fresh
    incident. Best-effort — never aborts the run. Opt-in (closes tenant incidents).

    Per-run options (all optional, backward-compatible):
      only_steps / skip_steps : 1-based step numbers to run exclusively / to drop.
      pace / timing_profile / jitter : campaign timing (Tier-2 #5). `timing_profile`
                                is one of timing.PACE_PROFILES; `pace` multiplies the
                                scale; `jitter` (0..1) randomizes each delay.
      cradle_url              : for the xdr_cradle story, fetch THIS http(s) url instead
                                of the benign local file:// script -- a true-egress test.
                                Only then does the cradle step emit its synthetic
                                perimeter egress half (web proxy + firewall), pinned to
                                this url's host. Validated like a payload url.
      domain_override         : replace the story's C2/exfil domain for this run.
      fresh_domains           : (default ON; ignored with domain_override) tag every
                                story domain with a run-unique suffix so the C2
                                rules' 1-hour IP+domain suppression can't silence a
                                repeat run. The {old: new} map is in
                                summary["run_domains"].
      network_vendors         : module NAMEs whose synthetic network events are sent.
                                Default: Palo Alto Networks NGFW only
                                (stories.DEFAULT_NETWORK_VENDORS). Others (Infoblox,
                                Zscaler, Cisco Firepower, Check Point, Fortinet) are
                                opt-in; their events are skipped and listed in
                                summary["vendors_skipped"]. The Infoblox DHCP identity
                                anchor follows the Infoblox selection.
      anchor_dhcp/anchor_logon: override the story's identity-anchor emission.
      prevention_probe        : (Tier-2 #6) fire a benign canary first; if the agent
                                is PREVENTING, `on_prevention` decides: "abort"
                                (fail-closed) or "warn" (continue). A PolicyController
                                may be injected to attempt a real flip first.
      scorecard               : (Tier-1 #1) after the run, pull XSIAM alerts/incidents
                                and score them against each step's expected_alerts.
                                `scorecard_wait` gives detectors time to fire first.
      ledger                  : (Tier-1 #3) append a compact run record to the ledger
                                (default ON, best-effort, non-fatal).
    """
    story = story or get_reference_story()
    _annotate(story)
    # One short random tag per run: suffixes fresh domains and names builtin
    # payload artifacts (e.g. wildfire-test-pe-file-<tag>.exe) so runs never collide.
    run_tag = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(4))
    vendors = list(network_vendors) if network_vendors is not None else list(DEFAULT_NETWORK_VENDORS)
    run_domains = {}
    if domain_override:
        run_domains = {d: domain_override for d in story_domains(story)}
        override_domain(story, domain_override)
    elif fresh_domains:
        run_domains = freshen_domains(story, run_tag)
    if anchor_dhcp is not None:
        story.anchor_dhcp = anchor_dhcp
    if anchor_logon is not None:
        story.anchor_logon = anchor_logon
    timing = resolve_timing(pace=pace, profile=timing_profile, jitter=jitter,
                            seed=timing_seed)
    selected = _select_steps(story.steps, only_steps, skip_steps)
    summary = {"story": story.name, "story_id": story_id, "ok": False, "identity": None,
               "agent": None,          # which box this run targeted (set once connection resolves)
               "results": [], "emitted": 0, "aborted": None,
               "selected_steps": [i for (i, _s) in selected],
               "domain_override": domain_override or None,
               # {story domain: domain actually used}. A Re-score rebuilds the story
               # from its definition (original domains), so the scorecard reads the
               # run's real domains from here.
               "run_domains": run_domains,
               # Network vendors sent this run; the scorecard only expects their alerts.
               "network_vendors": vendors, "vendors_skipped": {},
               # {step index (1-based): ["module/event", ...]} actually emitted this
               # run. The scorecard scores only these, so a conditional event gated off
               # (only_if_output) never reads as a network miss.
               "network_emitted": {},
               "timing": timing.to_dict(), "prevention": None, "scorecard": None,
               # Epoch seconds; the scorecard sizes its alert window from this so a
               # long run (or a late Re-score) still covers the run's first alerts.
               "started_at": time.time()}
    _run_options = {"dry_run": dry_run, "only_steps": only_steps,
                    "skip_steps": skip_steps, "domain_override": domain_override or None,
                    "fresh_domains": bool(fresh_domains and not domain_override),
                    "run_domains": run_domains, "network_vendors": vendors,
                    "timing": timing.to_dict(), "prevention_probe": prevention_probe,
                    "scorecard": scorecard, "cleanup_prior_incidents": cleanup_prior_incidents}

    def _finalize(summ):
        """Record the run to the ledger (best-effort) and return the summary."""
        if ledger:
            try:
                _ledger.record_run(
                    _ledger.summarize_run(summ, story_id=story_id, options=_run_options),
                    path=ledger_path, verbose=verbose)
            except Exception as e:
                if verbose:
                    print(f"[XDR] ledger skipped (non-fatal): {e}")
        return summ

    # The preflight banner uses ✓/✗ glyphs; a cp1252-encoded stream (piped output,
    # some Windows consoles) would raise UnicodeEncodeError. Make output UTF-8 safe.
    for _stream in (getattr(sys, "stdout", None), getattr(sys, "stderr", None)):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    # 0) Story validation — offline, before touching the box. An unknown module or
    #    event would emit nothing and score as a phantom miss, so refuse to fire.
    from .validate import validate_story, errors as _errors, format_problems
    problems = validate_story(story)
    summary["validation"] = problems
    if problems:
        print(f"[XDR] story check:\n{format_problems(problems)}")
    if _errors(problems):
        summary["aborted"] = (f"story '{story.id}' failed validation "
                              f"({len(_errors(problems))} error(s)) — orchestrator refuses to fire")
        print(f"[XDR] ABORT — {summary['aborted']}")
        return _finalize(summary)

    # 0b) Validate an optional cradle egress url up front — a bad url should refuse
    #     before touching the box, not fail mid-run.
    if cradle_url:
        from .payloads import validate_params as _vp
        _err = _vp("download_cradle", {"tag": "x", "url": cradle_url})
        if _err:
            summary["aborted"] = f"cradle_url invalid: {_err}"
            print(f"[XDR] ABORT — {summary['aborted']}")
            return _finalize(summary)

    # 1) Connection.
    if connection is None:
        try:
            connection = WorkstationConnection.from_config(config)
        except ConnectionError as e:
            summary["aborted"] = f"connection config error: {e}"
            print(f"[XDR] ABORT — {summary['aborted']}")
            return _finalize(summary)

    # Record which agent (box) this run targets, so a fan-out of the same story
    # across several boxes can be told apart in the console and the ledger.
    summary["agent"] = {
        "id": getattr(connection, "agent_id", "agent1"),
        "label": getattr(connection, "label", None),
        "index": getattr(connection, "index", 1),
        "host": getattr(connection, "host", None),
    }

    # 2) Preflight — fail-closed.
    print(f"\n=== XDR Orchestration: {story.name} ===")
    report = connection.preflight(force=True)
    print(report.render())
    if not report.ok:
        summary["aborted"] = "preflight failed — orchestrator refuses to fire"
        print(f"[XDR] ABORT — {summary['aborted']}")
        return _finalize(summary)

    # 3) Identity seed (from the preflight report, else discover).
    identity = report.identity or connection.discover_identity()
    summary["identity"] = identity
    host_ip  = identity.get("ip")
    egress_ip = identity.get("egress_ip") or host_ip
    host_name = identity.get("hostname")
    user      = identity.get("username")
    host_mac  = identity.get("mac") or "00:50:56:%02x:%02x:%02x" % (
        hash(host_name or "") & 0xff, (hash(host_name or "") >> 8) & 0xff,
        (hash(host_name or "") >> 16) & 0xff)

    # 4) Executor.
    executor = build_executor(connection, dry_run=dry_run)
    print(f"[XDR] executor={executor.name}  identity: user={user} host={host_name} "
          f"ip={host_ip} egress={egress_ip}")

    # 4.4) Optional prevention-mode gate (opt-in) — fire ONE benign canary; if the
    #      Cortex agent is PREVENTING it will terminate the host, and a whole story
    #      fired into that wall is a wasted run. Try an injected PolicyController flip
    #      first (if any), then abort or warn per `on_prevention`.
    if prevention_probe:
        pres = _policy.probe_prevention(executor, verbose=verbose)
        summary["prevention"] = pres.to_dict()
        if pres.prevention_active:
            flipped = False
            ctrl = policy_controller
            if ctrl is not None and getattr(ctrl, "available", False):
                try:
                    flipped = bool(ctrl.flip_to_alert(identity))
                    print(f"[XDR] prevention — policy flip {'succeeded' if flipped else 'failed'}")
                except Exception as e:
                    print(f"[XDR] prevention — policy flip error: {e}")
            if not flipped and (on_prevention or "warn").lower() == "abort":
                summary["aborted"] = "prevention active — " + pres.detail
                print(f"[XDR] ABORT — {summary['aborted']}")
                return _finalize(summary)
            if not flipped:
                print("[XDR] prevention — continuing despite PREVENT mode (on_prevention="
                      "'warn'); expect terminated techniques.")

    # 4.5) Optional pre-run incident cleanup (opt-in) — resolve prior open box-cases
    #      so this run's network + endpoint alerts stitch into ONE fresh incident.
    if cleanup_prior_incidents:
        summary["cleanup_resolved"] = _resolve_prior_incidents(identity, verbose=verbose)

    # 5) Identity anchors — bind the synthetic network IP to the real host/user so
    #    IP-keyed network alerts resolve to the same identity the endpoint case uses.
    if story.anchor_dhcp and "Infoblox NIOS" not in vendors:
        summary["vendors_skipped"]["Infoblox NIOS/DHCP_ACK"] = 1
    elif story.anchor_dhcp:
        # IP <-> host (DHCP lease). An Infoblox log, so it follows the Infoblox opt-in.
        summary["emitted"] += _emit(
            all_modules, "Infoblox NIOS", "DHCP_ACK",
            {"src_ip": host_ip, "client_mac": host_mac, "hostname": host_name},
            config, verbose)
        time.sleep(timing.delay(1.0))
    if story.anchor_logon:
        # IP <-> user (4624 type-3 network logon): "user logged on from host_ip".
        summary["emitted"] += _emit(
            all_modules, "Windows Event Log", "NETWORK_LOGON",
            {"user": user, "hostname": host_name, "src_ip": host_ip},
            config, verbose)
        time.sleep(timing.delay(1.0))

    # 6) Steps (filtered by only/skip; delays scaled + jittered by `timing`).
    def _emit_network_events(events, outs, step_idx, action_key=None):
        """Emit synthetic network events for one unit (a step or a chain action)
        using that unit's builtin outputs for gating/artifact alignment."""
        outs = outs or {}
        artifact = {k: v for k, v in {"filename": outs.get("file_name"),
                                      "sha256": outs.get("sha256"),
                                      "url": outs.get("url"),
                                      "domain": outs.get("host"),
                                      "target_user": outs.get("user")}.items() if v}
        for ne in events or []:
            gate = getattr(ne, "only_if_output", None)
            if gate and not outs.get(gate):
                continue
            if ne.module not in vendors and ne.module not in _IDENTITY_MODULES:
                k = f"{ne.module}/{ne.event}"
                summary["vendors_skipped"][k] = summary["vendors_skipped"].get(k, 0) + 1
                continue
            _ip = egress_ip if ne.external else host_ip
            base = {"src_ip": _ip, "ip": _ip, "internal_ip": host_ip,
                    "hostname": host_name, "user": user}
            ctx = {**base, **artifact, **ne.context}
            summary["emitted"] += _emit(all_modules, ne.module, ne.event, ctx, config, verbose)
            tag = f"{ne.module}/{ne.event}"
            summary["network_emitted"].setdefault(step_idx, []).append(tag)
            if action_key is not None:
                summary["network_emitted"].setdefault(action_key, []).append(tag)

    total = len(story.steps)
    for i, step in selected:
        print(f"\n[XDR] STEP {i}/{total}: {step.narrative}")
        if step.pre_delay:
            time.sleep(timing.delay(step.pre_delay))

        if is_chain_step(step):
            actions = chain_actions(step)

            def _chain_params(step_no, action_no, action, payload):
                params = dict(action.params or {})
                if not params.get("tag"):
                    # Per-action isolation: repeated payloads in one chain must not
                    # share artifact paths. Derived tag stays within
                    # ^[a-z0-9]{1,16}$ (run_tag is 4 chars; suffix s<step>a<action>).
                    suffix = f"s{step_no}a{action_no}"
                    params["tag"] = run_tag[:max(1, 16 - len(suffix))] + suffix
                # Reversible tamper payloads (firewall/channel/auditpol) hold their
                # change until chain cleanup; explicit sustain=False opts out.
                params["__logsim_chain"] = True
                if cradle_url and payload == "download_cradle":
                    params["url"] = cradle_url
                return normalize_params(params)

            specs = []
            for j, action in enumerate(actions, 1):
                tech = action.technique or {}
                payload = tech.get("payload")
                specs.append({
                    "payload": payload, "technique_id": tech.get("id"),
                    "params": _chain_params(i, j, action, payload),
                    "background": bool(getattr(action, "background", False)),
                })
            print(f"    - same-root chain: {len(actions)} builtin action(s) in ONE "
                  "PowerShell root")
            action_results = executor.run_builtin_chain(specs, action="execute")
            outputs_by_index = {}
            for j, (action, ar) in enumerate(zip(actions, action_results), 1):
                outputs_by_index[j] = getattr(ar, "outputs", None) or {}
                tech = action.technique or {}
                tag = specs[j - 1]["params"].get("tag")
                summary["results"].append(ar.to_dict())
                print(f"    - chain [{j}/{len(actions)}] payload {tech.get('payload')} "
                      f"({tech.get('id')}, tag={tag}): {'OK' if ar.ok else 'FAIL'} - "
                      f"{ar.detail}")
                akey = f"{i}.{j}"
                summary["network_emitted"].setdefault(akey, [])
                _emit_network_events(action.network, getattr(ar, "outputs", None), i,
                                     action_key=akey)

            cleanup_actions = [
                (j, action) for j, action in enumerate(actions, 1)
                if step.cleanup or getattr(action, "cleanup", False)]
            if cleanup_actions:
                cleanup_specs = []
                for j, action in cleanup_actions:
                    tech = action.technique or {}
                    payload = tech.get("payload")
                    # Resolve hand-off refs from this run's parsed execute outputs so
                    # cleanup addresses the exact artifact/path the action produced.
                    cparams = resolve_handoff_params(
                        _chain_params(i, j, action, payload), outputs_by_index)
                    cparams.pop("background", None)
                    cleanup_specs.append({
                        "payload": payload, "technique_id": tech.get("id"),
                        "params": cparams})
                cleanup_results = executor.run_builtin_chain(cleanup_specs,
                                                             action="cleanup")
                for (j, action), cr in zip(cleanup_actions, cleanup_results):
                    tech = action.technique or {}
                    summary["results"].append(cr.to_dict())
                    print(f"    - cleanup chain [{j}/{len(actions)}] "
                          f"{tech.get('payload')}: {'OK' if cr.ok else 'FAIL'} - "
                          f"{cr.detail}")
        else:
            # 6a) Fire the real technique: an Atomic test, or a builtin payload
            #     (payloads.py, e.g. the WildFire test PE) run over the same channel.
            tech = step.technique
            input_args = tech.get("input_args") or step.params.get("input_args")
            builtin = tech.get("executor") == "builtin"
            builtin_params = {"tag": run_tag}
            # Per-run cradle egress test: feed the http(s) url to the cradle payload so it
            # fetches remotely (outputs["remote"] True) and its gated perimeter half fires.
            if cradle_url and tech.get("payload") == "download_cradle":
                builtin_params["url"] = cradle_url
            # Some tests need a target file/tool staged first (e.g. file deletion).
            if step.prereqs and not builtin:
                pr = executor.get_prereqs(tech["id"], tech.get("test_numbers"))
                print(f"    - prereqs {tech['id']}: {'OK' if pr.ok else 'FAIL'} — {pr.detail}")
                summary["results"].append(pr.to_dict())
            if builtin:
                r = executor.run_builtin(tech.get("payload"), tech["id"], builtin_params)
                print(f"    - payload {tech.get('payload')} ({tech['id']}): "
                      f"{'OK' if r.ok else 'FAIL'} — {r.detail}")
            else:
                r = executor.execute(tech["id"], tech.get("test_numbers"), input_args=input_args)
                print(f"    - technique {tech['id']} test {tech.get('test_numbers')}: "
                      f"{'OK' if r.ok else 'FAIL'} — {r.detail}")
            summary["results"].append(r.to_dict())

            # 6b) Emit the aligned synthetic network events, pinned to identity
            #     (src_ip + hostname + the real user; egress IP for external modules).
            _emit_network_events(step.network, getattr(r, "outputs", None), i)

            # 6c) Cleanup the technique's artifacts (persistence etc.) so nothing is left
            #     behind — the creation telemetry already fired during execute().
            if step.cleanup and builtin:
                cr = executor.run_builtin(tech.get("payload"), tech["id"], builtin_params,
                                          action="cleanup")
                print(f"    - cleanup {tech.get('payload')}: {'OK' if cr.ok else 'FAIL'} — {cr.detail}")
                summary["results"].append(cr.to_dict())
            elif step.cleanup:
                cr = executor.cleanup(tech["id"], tech.get("test_numbers"), input_args=input_args)
                print(f"    - cleanup {tech['id']}: {'OK' if cr.ok else 'FAIL'} — {cr.detail}")
                summary["results"].append(cr.to_dict())

        if step.post_delay:
            time.sleep(timing.delay(step.post_delay))

    _execs = [res for res in summary["results"] if res["action"] == "execute"]
    summary["ok"] = all(res["ok"] for res in _execs) if _execs else True
    print(f"\n[XDR] done — technique_ok={summary['ok']} "
          f"techniques={len(_execs)} synthetic_events_emitted={summary['emitted']}")

    # 7) Optional closed-loop scorecard (opt-in) — pull the run's alerts/incidents
    #    from XSIAM and score them against each step's expected_alerts. Best-effort;
    #    never changes summary["ok"] (a detection miss is data, not a run failure).
    if scorecard:
        try:
            summary["scorecard"] = build_scorecard(
                story, summary, identity, client=scorecard_client,
                minutes_back=scorecard_minutes, wait_seconds=scorecard_wait,
                verbose=verbose)
        except Exception as e:
            summary["scorecard"] = {"available": False, "reason": f"scorecard error: {e}"}
            if verbose:
                print(f"[XDR] scorecard skipped (non-fatal): {e}")

    return _finalize(summary)


# ── Scenario entry (registered in get_scenarios) ──────────────────────────────

def run_reference_story(all_modules, config):
    """Scenario-registry entry point: run the full reference story against the
    configured target. Signature matches every other scenario func(all_modules,
    config). Dry-run is auto-selected when transport='stub'."""
    return run_story(all_modules, config, get_reference_story(), story_id="xdr_reference")


def run_quick_story(all_modules, config):
    """Scenario-registry entry point: run the short 'quick' story (small run)."""
    return run_story(all_modules, config, get_story("xdr_quick"), story_id="xdr_quick")


def run_intrusion_story(all_modules, config):
    """Scenario-registry entry point: run the credential-theft 'smash-and-grab'
    story — a different tactic spread (credential access / evasion / staging /
    exfil) so XDR sees more than discovery noise."""
    return run_story(all_modules, config, get_intrusion_story(), story_id="xdr_intrusion")


def run_lateral_story(all_modules, config):
    """Scenario-registry entry point: credential-access → lateral-movement story
    (LSASS dump + creds-in-files + synthetic SMB/RDP pivot)."""
    return run_story(all_modules, config, get_lateral_story(), story_id="xdr_lateral")


def run_persistence_story(all_modules, config):
    """Scenario-registry entry point: persistence + defense-evasion story (Run key +
    scheduled task + indicator removal + callback beacon)."""
    return run_story(all_modules, config, get_persistence_story(), story_id="xdr_persistence")


def run_fullchain_story(all_modules, config):
    """Scenario-registry entry point: the extended end-to-end kill-chain (recon → C2
    → ingress → cred theft → evasion → staging → exfil → persistence x2)."""
    return run_story(all_modules, config, get_fullchain_story(), story_id="xdr_fullchain")


def run_story_id(all_modules, config, story_id, *, dry_run=None,
                 cleanup_prior_incidents=False, only_steps=None, skip_steps=None,
                 pace=None, domain_override=None, anchor_dhcp=None, anchor_logon=None,
                 timing_profile=None, jitter=None, prevention_probe=False,
                 on_prevention="warn", scorecard=False, scorecard_wait=0,
                 scorecard_minutes=None, ledger=True, fresh_domains=True,
                 network_vendors=None, connection=None, cradle_url=None):
    """Run a story by id (used by the console /api/attack/run route). Falls back to
    the reference story when the id is unknown. Threads the per-run options through
    to run_story (see its docstring).

    `connection` targets a specific agent/box (from WorkstationConnection.connection_for);
    when None, run_story builds agent 1 from config. Fan-out across several boxes is
    one run_story_id call per selected agent, each with that agent's connection."""
    story = get_story(story_id) or get_reference_story()
    return run_story(all_modules, config, story, dry_run=dry_run,
                     connection=connection, cradle_url=cradle_url,
                     cleanup_prior_incidents=cleanup_prior_incidents,
                     only_steps=only_steps, skip_steps=skip_steps, pace=pace,
                     domain_override=domain_override, fresh_domains=fresh_domains,
                     network_vendors=network_vendors,
                     anchor_dhcp=anchor_dhcp,
                     anchor_logon=anchor_logon, timing_profile=timing_profile,
                     jitter=jitter, prevention_probe=prevention_probe,
                     on_prevention=on_prevention, scorecard=scorecard,
                     scorecard_wait=scorecard_wait, scorecard_minutes=scorecard_minutes,
                     ledger=ledger, story_id=story_id)
