"""Plans and the repeating schedule: the logic the dashboard routes use, kept apart from Flask.

A plan is a saved set of sources, each with a threat level and rate, and how long they
run. Launching one either LAYERS it on top of what is running (sources outside the plan
are left alone, and when the plan ends its sources go back to what they were) or
REPLACES it (everything outside the plan stops first).

Plans live in state/plans.json and scheduled jobs in state/schedule.json, both written
atomically, so both survive a restart. A job may repeat on chosen weekdays at a local
time ("weekdays 08:00").
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta

MODES = ("layer", "replace")
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
WEEKDAYS = [0, 1, 2, 3, 4]
MAX_NAME = 80
MAX_RUN_FOR = 30 * 86400


class JsonStore:
    """A JSON value on disk, written atomically. A damaged file is kept aside, not lost."""

    def __init__(self, path: str, default):
        self.path = path
        self.default = default
        self.lock = threading.RLock()

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return json.loads(json.dumps(self.default))
        except (OSError, ValueError) as exc:
            print(f"[dashboard] {os.path.basename(self.path)} unreadable ({exc}); starting empty")
            try:
                os.replace(self.path, self.path + ".bad")
            except OSError:
                pass
            return json.loads(json.dumps(self.default))

    def save(self, value) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=1)
        os.replace(tmp, self.path)


# ── Plans ───────────────────────────────────────────────────────────────────────

def _num(v, name: str, lo: float, hi: float) -> tuple[float | None, str | None]:
    if v is None or v == "":
        return None, None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None, f"{name} must be a number"
    if not lo <= f <= hi:
        return None, f"{name} must be between {lo:g} and {hi:g}"
    return f, None


def normalize_plan(body: dict, module_names: list[str], levels: list[str],
                   min_interval: float, existing: dict | None = None) -> tuple[dict | None, str | None]:
    """Check a plan from a request; returns (plan, None) or (None, error)."""
    if not isinstance(body, dict):
        return None, "body must be a JSON object"
    name = str(body.get("name") or "").strip()
    if not name:
        return None, "name is required"
    if len(name) > MAX_NAME:
        return None, f"name must be at most {MAX_NAME} characters"

    level = body.get("threat_level") or None
    if level is not None and level not in levels:
        return None, f"Unknown threat level '{level}'"
    iv, err = _num(body.get("event_interval"), "event_interval", min_interval, 3600)
    if err:
        return None, err
    run_for, err = _num(body.get("run_for"), "run_for", 60, MAX_RUN_FOR)
    if err:
        return None, err

    all_sources = bool(body.get("all_sources"))
    sources = []
    raw = body.get("sources") or []
    if not isinstance(raw, list):
        return None, "sources must be a list"
    seen = set()
    for item in raw:
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            return None, "each source must be a name or {name, threat_level?, event_interval?}"
        if item["name"] not in module_names:
            return None, f"Unknown source '{item['name']}'"
        if item["name"] in seen:
            continue
        seen.add(item["name"])
        s_level = item.get("threat_level") or None
        if s_level is not None and s_level not in levels:
            return None, f"Unknown threat level '{s_level}' for {item['name']}"
        s_iv, err = _num(item.get("event_interval"), f"event_interval for {item['name']}", min_interval, 3600)
        if err:
            return None, err
        sources.append({"name": item["name"], "threat_level": s_level, "event_interval": s_iv})
    if not all_sources and not sources:
        return None, "pick at least one source, or all_sources"

    mode = body.get("mode") or "layer"
    if mode not in MODES:
        return None, f"mode must be one of {list(MODES)}"
    now = time.time()
    plan = {
        "id": (existing or {}).get("id") or str(uuid.uuid4()),
        "name": name,
        "description": str(body.get("description") or "").strip()[:400],
        "all_sources": all_sources,
        "sources": [] if all_sources else sources,
        "threat_level": level,
        "event_interval": iv,
        "run_for": run_for,
        "mode": mode,
        "confirm": bool(body.get("confirm")),
        "created": (existing or {}).get("created") or now,
        "updated": now,
    }
    return plan, None


def plan_targets(plan: dict, module_names: list[str]) -> list[dict]:
    """What the plan asks of each of its sources: {name, threat_level|None, event_interval|None}.
    None means 'keep the source's own setting'. Sources removed since the plan was saved are skipped."""
    if plan.get("all_sources"):
        items = [{"name": n} for n in module_names]
    else:
        items = [s for s in plan.get("sources", []) if s["name"] in module_names]
    return [{"name": s["name"],
             "threat_level": s.get("threat_level") or plan.get("threat_level"),
             "event_interval": s.get("event_interval") or plan.get("event_interval")}
            for s in items]


def describe_plan(plan: dict, total_sources: int) -> str:
    """'9 sources · Realistic · own rates · 2h' style summary."""
    n = total_sources if plan.get("all_sources") else len(plan.get("sources", []))
    who = f"All {n} sources" if plan.get("all_sources") else f"{n} source{'s' if n != 1 else ''}"
    levels = {s.get("threat_level") for s in plan.get("sources", [])} - {None}
    level = plan.get("threat_level") or ("mixed levels" if len(levels) > 1 else
                                         (levels.pop() if levels else "own levels"))
    iv = plan.get("event_interval")
    rate = "own rates" if not iv else (f"{1 / iv:,.0f}/s each" if 1 / iv >= 10 else f"{1 / iv:g}/s each")
    run = "until stopped" if not plan.get("run_for") else f"stops after {format_duration(plan['run_for'])}"
    return " · ".join([who, level, rate, run])


def format_duration(s: float) -> str:
    s = int(round(s))
    if s % 86400 == 0:
        return f"{s // 86400}d"
    if s >= 3600:
        h, m = divmod(s // 60, 60)
        return f"{h}h" + (f" {m}m" if m else "")
    return f"{max(1, s // 60)}m"


# ── Launch preview ──────────────────────────────────────────────────────────────

def level_rank(levels: list[str], level: str) -> int:
    try:
        return levels.index(level)
    except ValueError:
        return -1


def launch_diff(plan: dict, snapshots: list[dict], mode: str, levels: list[str],
                keep: set[str] | None = None) -> list[dict]:
    """Per source, what launching *plan* in *mode* would do.

    snapshots: every source's current settings ({name, running, threat_level, event_interval}).
    Each row: {name, action: start|change|leave|stop, before, after, conflict}.
    A conflict is a running source the plan would turn DOWN to a lower threat level, which
    usually means someone raised it on purpose; names in *keep* are left as they are.
    """
    keep = keep or set()
    targets = {t["name"]: t for t in plan_targets(plan, [s["name"] for s in snapshots])}
    rows = []
    for snap in snapshots:
        name = snap["name"]
        before = {"running": snap["running"], "threat_level": snap["threat_level"],
                  "event_interval": snap["event_interval"]}
        t = targets.get(name)
        if t is None:
            if mode == "replace" and snap["running"]:
                rows.append({"name": name, "action": "stop", "before": before,
                             "after": dict(before, running=False), "conflict": False})
            else:
                rows.append({"name": name, "action": "leave", "before": before, "after": before,
                             "conflict": False})
            continue
        after = {"running": True,
                 "threat_level": t["threat_level"] or snap["threat_level"],
                 "event_interval": t["event_interval"] or snap["event_interval"]}
        conflict = bool(snap["running"] and after["threat_level"] != snap["threat_level"]
                        and level_rank(levels, after["threat_level"]) < level_rank(levels, snap["threat_level"]))
        if name in keep and snap["running"]:
            rows.append({"name": name, "action": "leave", "before": before, "after": before,
                         "conflict": conflict, "kept": True})
            continue
        if not snap["running"]:
            action = "start"
        elif after == before:
            action = "leave"
        else:
            action = "change"
        rows.append({"name": name, "action": action, "before": before, "after": after,
                     "conflict": conflict})
    return rows


# ── Repeating schedule ──────────────────────────────────────────────────────────

def normalize_repeat(raw) -> tuple[dict | None, str | None]:
    """{"days": [0..6] (Mon=0), "time": "HH:MM"} or a preset string: daily | weekdays."""
    if raw in (None, "", False):
        return None, None
    if isinstance(raw, str):
        raw = {"days": WEEKDAYS if raw == "weekdays" else list(range(7)) if raw == "daily" else None}
        if raw["days"] is None:
            return None, "repeat must be daily, weekdays or {days, time}"
    if not isinstance(raw, dict):
        return None, "repeat must be {days, time}"
    days = raw.get("days")
    if not isinstance(days, list) or not days or not all(isinstance(d, int) and 0 <= d <= 6 for d in days):
        return None, "repeat.days must be a non-empty list of 0 (Mon) to 6 (Sun)"
    t = raw.get("time")
    if t is not None:
        try:
            hh, mm = (int(x) for x in str(t).split(":"))
            if not (0 <= hh <= 23 and 0 <= mm <= 59):
                raise ValueError
        except ValueError:
            return None, "repeat.time must be HH:MM (24-hour)"
        t = f"{hh:02d}:{mm:02d}"
    return {"days": sorted(set(days)), "time": t}, None


def next_occurrence(repeat: dict, after: float) -> float:
    """The first local time strictly after *after* that matches the repeat."""
    hh, mm = (int(x) for x in repeat["time"].split(":"))
    base = datetime.fromtimestamp(after)
    for add in range(0, 8):
        day = (base + timedelta(days=add)).replace(hour=hh, minute=mm, second=0, microsecond=0)
        if day.weekday() in repeat["days"] and day.timestamp() > after:
            return day.timestamp()
    raise ValueError("repeat has no days")  # unreachable: days is non-empty


def occurrences(repeat: dict, first: float, start: float, end: float, limit: int = 200) -> list[float]:
    """Every run time of a repeating job between start and end, from its next run (*first*)."""
    out = []
    t = first
    while t < end and len(out) < limit:
        if t >= start:
            out.append(t)
        t = next_occurrence(repeat, t)
    return out


def describe_repeat(repeat: dict | None) -> str:
    if not repeat:
        return "Once"
    days = repeat["days"]
    if days == list(range(7)):
        when = "Daily"
    elif days == WEEKDAYS:
        when = "Weekdays"
    elif days == [5, 6]:
        when = "Weekends"
    else:
        when = ", ".join(DAY_NAMES[d] for d in days)
    return f"{when} {repeat['time']}"


def roll_forward(job: dict, now: float) -> None:
    """After a restart: a repeating job whose time passed moves on to its next run;
    a one-off job that was missed is marked missed, never run late (a start hours
    late could surprise whoever is using the tenant)."""
    if job.get("status") != "pending" or job["run_at"] > now:
        return
    if job.get("repeat"):
        job["run_at"] = next_occurrence(job["repeat"], now)
        job["skip_next"] = False
    else:
        job["status"] = "missed"
        job["result"] = "LogSim was not running at the scheduled time"
