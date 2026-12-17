"""Tenant-wide threat scheduler: one threat budget for all modules, dealt in rotation.

Why this exists. Each module used to time its own threats: interval modules fired one every
threat_generation_levels[level] seconds on a fixed clock, and the Microsoft feeds ran their own
Poisson gate (azure_common.ThreatGate). Each then picked a threat by weighted random draw, so a
threat could repeat before others ever fired. Two problems followed as the module count grew:

- too many at once: every module adds its own rate (29 modules x 12 slots/day on Realistic),
  and modules started together stayed phase-locked on the same 2-hour clock;
- some never: random draw-with-replacement needs ~n*ln(n) slots to cover n threats, so a big
  catalog took weeks to months to come round (azure_activity: ~3 years on Realistic).

What it does instead.

- Budget. threat_scheduler.threats_per_day[level] is the TENANT total. Each running module gets
  a share in proportion to its weighted rotation size, so adding a module spreads the budget
  instead of adding volume. A module set to a higher level than the rest gets that level's
  budget times its share. Timing is Poisson over wall-clock time (no fixed clock to phase-lock).
- Rotation. The unit is the detection TARGET a threat feeds (the XSIAM analytic or LogSim
  correlation rule from threat_catalog); threats with no target rotate on their own name at
  background_weight. Never-fired targets go first; after that the target with the largest
  weight x time-since-last-fired, then its least-recently-fired event. No target repeats within
  min_repeat_hours (most alert dedup windows are 1-2 days, so a sooner repeat adds nothing).
- Daily events. A module's _DAILY_EVENTS (clock-keyed: one VPN country per UTC day, the
  recurring-beacon detectors) are emitted once per UTC day, outside the budget, at least
  daily_spacing_minutes apart so a module's daily set doesn't land as one burst.
- Persistence. Last-fired times live in state/threat_scheduler.json, so a restart carries on
  the pass instead of starting over.

How a threat is produced. The scheduler never touches module internals: generate() calls the
module's own on-demand path (scenario_event=<threat>, threat_level="Insane", the same call the
dashboard's Fire button makes), and every other call is benign_only=True so the module's legacy
gate stays shut. A threat that returns nothing is dropped from the rotation for the run.

Out of scope (legacy behaviour kept): Insane (a stress mode), Benign Traffic Only, a module with
THREAT_ROTATION = False (Identity Threat Campaigns, which self-sends), Bad User runs, scenarios
and on-demand fires. threat_scheduler.enabled = false restores the legacy gates everywhere.
"""

import json
import math
import os
import random
import sys
import threading
import time

from modules import threat_catalog

DEFAULTS = {
    "enabled": True,
    "threats_per_day": {"Realistic": 48, "Elevated": 144, "High": 480, "Extreme": 1440},
    "min_repeat_hours": 24,
    "warmup_minutes": 10,
    "background_weight": 0.3,
    "module_weights": {},
    "active_window_seconds": 300,
    "daily_spacing_minutes": 30,
}
_MAX_DT = 600.0     # cap elapsed time per call so a long idle gap can't dump a burst

STATE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "state", "threat_scheduler.json")

_LOCK = threading.RLock()
_MODULES = {}       # key -> _Entry
_STATE = None       # {"targets": {}, "events": {}, "daily": {}}
_persist = True     # tests switch this off


def settings(config):
    """DEFAULTS overlaid with config["threat_scheduler"]."""
    own = (config or {}).get("threat_scheduler") or {}
    out = dict(DEFAULTS)
    out.update({k: v for k, v in own.items() if not k.startswith("_")})
    return out


def module_key(module):
    return threat_catalog._module_key(module)


def applies(module, threat_level, config):
    """True when this module's threats are timed and chosen here at this level."""
    s = settings(config)
    if not s.get("enabled"):
        return False
    if getattr(module, "THREAT_ROTATION", True) is False:
        return False
    if float((s.get("threats_per_day") or {}).get(threat_level) or 0) <= 0:
        return False        # Insane, Benign Traffic Only, or a level with no budget
    return bool(threat_catalog._threat_names(module))


# ── state ────────────────────────────────────────────────────────────────────────────

def _state():
    global _STATE
    if _STATE is None:
        _STATE = {"targets": {}, "events": {}, "daily": {}}
        if _persist:
            try:
                with open(STATE_PATH, encoding="utf-8") as f:
                    loaded = json.load(f)
                for k in _STATE:
                    _STATE[k].update(loaded.get(k) or {})
            except (OSError, ValueError):
                pass
    return _STATE


def _save():
    if not _persist:
        return
    try:
        os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
        tmp = f"{STATE_PATH}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_STATE, f, indent=0, sort_keys=True)
        os.replace(tmp, STATE_PATH)
    except OSError:
        pass                # best effort: the in-run rotation still holds


def reset(persist=None):
    """Forget everything in memory (tests; a fresh pass). persist=False keeps it off disk."""
    global _STATE, _persist
    with _LOCK:
        _MODULES.clear()
        _STATE = None
        if persist is not None:
            _persist = persist


# ── rotation per module ──────────────────────────────────────────────────────────────

class _Entry:
    def __init__(self, key, module, config, now):
        s = settings(config)
        self.key = key
        self.first_seen = now
        self.last_call = now
        self.last_tick = None
        self.last_daily = 0.0
        self.level = None
        self.unfireable = set()
        names = threat_catalog._threat_names(module)
        daily = set(getattr(module, "_DAILY_EVENTS", ()) or ())
        self.daily = [n for n in names if n in daily]
        targets = {}
        for t in threat_catalog.on_demand_threats(module, correlation=True):
            targets[t["event"].lower()] = t["alert"]
        self.events = {}        # target -> [event, ...]
        self.weight = {}        # target -> weight
        bg = float(s.get("background_weight", 0.3))
        for n in names:
            if n in daily:
                continue
            tgt = targets.get(n.lower())
            if tgt is None:
                tgt, w = f"[background] {n}", bg
            else:
                w = 1.0
            self.events.setdefault(tgt, []).append(n)
            self.weight[tgt] = max(self.weight.get(tgt, 0.0), w)
        mw = float((s.get("module_weights") or {}).get(key, 1.0))
        self.size = sum(self.weight.values()) * mw

    def live_targets(self):
        return [t for t, evs in self.events.items()
                if any(e not in self.unfireable for e in evs)]


def _entry(module, config, now):
    key = module_key(module)
    e = _MODULES.get(key)
    if e is None:
        e = _MODULES[key] = _Entry(key, module, config, now)
    return e


def _share(e, config, now):
    window = float(settings(config).get("active_window_seconds", 300))
    total = sum(m.size for m in _MODULES.values() if now - m.last_call <= window)
    return (e.size / total) if total > 0 else 0.0


def _pick(e, config, now):
    """The event for this module's most overdue target, or None if all are too recent."""
    st = _state()
    floor = now - float(settings(config).get("min_repeat_hours", 24)) * 3600
    fresh, due = [], []
    for t in e.live_targets():
        last = st["targets"].get(f"{e.key}|{t}", 0)
        if last == 0:
            fresh.append(t)
        elif last <= floor:
            due.append((e.weight[t] * (now - last), t))
    if fresh:
        target = random.choices(fresh, weights=[e.weight[t] for t in fresh], k=1)[0]
    elif due:
        target = max(due)[1]
    else:
        return None
    evs = [ev for ev in e.events[target] if ev not in e.unfireable]
    random.shuffle(evs)
    event = min(evs, key=lambda ev: st["events"].get(f"{e.key}|{ev}", 0))
    st["targets"][f"{e.key}|{target}"] = now
    st["events"][f"{e.key}|{event}"] = now
    _save()
    return event


def claim(module, threat_level, config, now=None):
    """The threat this module should emit on this call, or None for a benign call."""
    now = time.time() if now is None else now
    s = settings(config)
    with _LOCK:
        e = _entry(module, config, now)
        e.last_call = now
        e.level = threat_level
        last, e.last_tick = e.last_tick, now
        if now - e.first_seen < float(s.get("warmup_minutes", 10)) * 60:
            return None
        st = _state()
        today = str(int(now // 86400))
        spacing = float(s.get("daily_spacing_minutes", 30)) * 60
        for ev in e.daily if now - e.last_daily >= spacing else ():
            k = f"{e.key}|{ev}"
            if ev not in e.unfireable and st["daily"].get(k) != today:
                st["daily"][k] = today
                st["events"][k] = now
                e.last_daily = now
                _save()
                return ev
        if last is None:
            return None
        dt = min(max(0.0, now - last), _MAX_DT)
        per_day = float((s.get("threats_per_day") or {}).get(threat_level) or 0) * _share(e, config, now)
        if dt <= 0 or per_day <= 0:
            return None
        if random.random() >= 1.0 - math.exp(-(per_day / 86400.0) * dt):
            return None
        return _pick(e, config, now)


def _mark_unfireable(module, event, why):
    with _LOCK:
        e = _MODULES.get(module_key(module))
        if e is not None and event not in e.unfireable:
            e.unfireable.add(event)
            if sys.stderr:
                print(f"[threat_scheduler] {e.key}: '{event}' dropped from the rotation ({why})",
                      file=sys.stderr)


def _has_content(result):
    content = result[0] if isinstance(result, tuple) and len(result) == 2 else result
    if isinstance(content, list):
        return any(content)
    return bool(content)


def generate(module, config, threat_level, context, benign_only=False, now=None):
    """One generate_log call, with this scheduler deciding whether it is a threat.

    Drop-in for the long-running workers' `module.generate_log(config=..., threat_level=...,
    benign_only=..., context=...)`; falls through to exactly that call when the scheduler does
    not apply. A scheduled threat comes back as (content, threat_name)."""
    if benign_only or not applies(module, threat_level, config):
        return module.generate_log(config=config, threat_level=threat_level,
                                   benign_only=benign_only, context=context)
    event = claim(module, threat_level, config, now=now)
    if event:
        try:
            result = module.generate_log(config=config, threat_level="Insane", benign_only=False,
                                         context=context, scenario_event=event)
            why = "returned nothing"
        except Exception as exc:
            result, why = None, f"{type(exc).__name__}: {exc}"
        if result is not None and _has_content(result):
            if isinstance(result, tuple) and len(result) == 2:
                return result[0], (result[1] or event)
            return result, event
        _mark_unfireable(module, event, why)
    return module.generate_log(config=config, threat_level=threat_level,
                               benign_only=True, context=context)


# ── status ───────────────────────────────────────────────────────────────────────────

def status(config, now=None):
    """Per running module: rotation size, coverage of the current pass and its expected rate."""
    now = time.time() if now is None else now
    s = settings(config)
    out = {"enabled": bool(s.get("enabled")), "threats_per_day": s.get("threats_per_day"),
           "min_repeat_hours": s.get("min_repeat_hours"), "modules": {}}
    with _LOCK:
        st = _state()
        window = float(s.get("active_window_seconds", 300))
        floor_days = float(s.get("min_repeat_hours", 24)) / 24
        for key, e in sorted(_MODULES.items()):
            targets = e.live_targets()
            fired = [st["targets"].get(f"{key}|{t}", 0) for t in targets]
            seen = [f for f in fired if f]
            per_day = (float((s.get("threats_per_day") or {}).get(e.level) or 0)
                       * _share(e, config, now))
            out["modules"][key] = {
                "active": now - e.last_call <= window,
                "level": e.level,
                "targets": len(targets),
                "targets_fired": len(seen),
                "targets_never_fired": len(targets) - len(seen),
                "oldest_fired_hours": round((now - min(seen)) / 3600, 1) if seen else None,
                "threats_per_day": round(per_day, 2),
                # Steady state: a weight-1 target recurs every sum(weights)/rate days; a
                # background one every that / background_weight.
                "days_between_repeats": round(max(sum(e.weight[t] for t in targets) / per_day,
                                                  floor_days), 1) if per_day > 0 else None,
                "warming_up": now - e.first_seen < float(s.get("warmup_minutes", 10)) * 60,
                "daily_events": list(e.daily),
                "unfireable": sorted(e.unfireable),
            }
    return out
