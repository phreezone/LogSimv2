"""Console links for the dashboard's "last threat".

A threat's XSIAM alert shows up some time after its logs are sent, so the link is resolved
in the background: resolve() reads recent alerts and matches them, by detection name and
time, to the threats still waiting. The match is not tied to one event's user or address:
it is the first alert of the right name raised after the threat fired.
"""
import glob
import json
import os
import re
import threading
import time

from modules.xdr_orchestration import scorecard

SKEW_S = 120                  # alert clock may run slightly behind ours
MAX_AGE_S = 24 * 3600         # stop waiting for an alert after this
_RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "XSIAM imports")

_links: dict = {}             # (source, threat, fired_at) -> alert URL
_waiting: dict = {}           # (source, threat, fired_at) -> detection name patterns
_watches: dict = {}           # slot -> {"wanted": [(pattern, since)], "asked": when last wanted}
_latest: dict = {}            # slot -> {"url", "name", "t"}: the newest matching alert
_listed: dict = {}            # slot -> the alerts watch_person() returns, newest first
_lock = threading.Lock()
last_error = ""               # why the last lookup failed, for the pages that show results
_people: dict = {}            # slot -> {"since", "who": {value: "user"|"host"|"address"}, "asked"}
WATCH_IDLE_S = 300            # stop refreshing a slot nobody has asked about for this long
_rule_names: dict | None = None


def configured() -> bool:
    return all(os.getenv(v) for v in ("XSIAM_API_BASE", "XSIAM_API_KEY_ID", "XSIAM_API_KEY"))


def _alert_names() -> dict:
    """{rule name: alert_name template} from the correlation rule exports."""
    global _rule_names
    if _rule_names is None:
        names = {}
        # Sorted, so every machine picks the same file. tenant_export_* files are snapshots
        # with old titles, which would stop the current alert names from matching.
        for path in sorted(glob.glob(os.path.join(_RULES_DIR, "*.json"))):
            if os.path.basename(path).startswith("tenant_export_"):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            for rule in data if isinstance(data, list) else [data]:
                if isinstance(rule, dict) and rule.get("name") and rule.get("alert_name"):
                    names[rule["name"]] = rule["alert_name"]
        _rule_names = names
    return _rule_names


def pattern(detection: str) -> "re.Pattern":
    """A regex for the alert names *detection* raises: a correlation rule's alert_name with
    its $fields open, else the analytic's own name, which XSIAM may extend with more words
    ("Suspicious <name>", "<name> with suspicious characteristics")."""
    template = _alert_names().get(detection)
    if template is None:
        return re.compile(rf".*(?<!\w){re.escape(detection)}(?!\w).*", re.IGNORECASE | re.DOTALL)
    parts = re.split(r"\$[A-Za-z_][\w.]*", template)
    return re.compile(".*".join(re.escape(p) for p in parts), re.IGNORECASE | re.DOTALL)


def link(source: str, threat: str, fired_at: float, detections) -> str:
    """The alert URL for this firing, or "" while there is none. Registers it for resolve()."""
    key = (source, threat, fired_at)
    with _lock:
        url = _links.get(key)
        if url:
            return url
        if detections and time.time() - fired_at < MAX_AGE_S:
            # Only a source's latest threat is shown, so only that one is looked up.
            for old in [k for k in _waiting if k[0] == source and k != key]:
                del _waiting[old]
            _waiting[key] = [pattern(d) for d in detections]
    return ""


def watch(slot: str, since: dict, technique: tuple | None = None) -> dict | None:
    """The newest alert matching any detection in *since* ({detection: earliest time it could
    have fired}), or None while there is none. resolve() keeps it current while asked for.
    With *technique* (ATT&CK id, earliest time) and no alert of an expected name, the newest
    alert XSIAM tagged with that technique is used; "by" says which way it matched."""
    with _lock:
        if since or technique:
            _watches[slot] = {"wanted": [(pattern(d), t) for d, t in since.items()],
                              "asked": time.time(), "technique": technique}
        else:
            _watches.pop(slot, None)
            _latest.pop(slot, None)
        return _latest.get(slot)


def watch_person(slot: str, since: float, users, hosts, ips) -> list | None:
    """Alerts since *since* that name one of these accounts, machines or addresses, newest
    first; None until first looked up."""
    who = {str(v).lower(): kind for kind, values in (("address", ips), ("host", hosts), ("user", users))
           for v in values if v}
    with _lock:
        old = _people.get(slot)
        if old and (old["since"], old["who"]) != (since, who):
            _listed.pop(slot, None)                  # a new run: drop the last one's alerts
        _people[slot] = {"since": since, "who": who, "asked": time.time()}
        return _listed.get(slot)


MAX_EVENTS_PER_ALERT = 50


def _events(alert) -> list:
    """The events XSIAM attached to the alert (the logs behind it), without their empty fields."""
    out = []
    for event in (alert.get("events") or [])[:MAX_EVENTS_PER_ALERT]:
        fields = {k: v for k, v in (event or {}).items() if v not in (None, "", [], {})}
        if fields:
            out.append({k: (v if isinstance(v, (int, float, bool)) else str(v)[:4000])
                        for k, v in fields.items()})
    return out


def _named(alert, who: dict) -> list:
    """Which kinds of *who* the alert carries, in its own fields or its events'."""
    return sorted({kind for kind, _ in _shared(alert, who)})


def _shared(alert, who: dict) -> set:
    """The (kind, value) pairs of *who* that the alert carries."""
    values = []
    for field in scorecard._TOP_FIELDS:
        values += scorecard._flat(alert.get(field))
    for event in alert.get("events") or []:
        for value in (event or {}).values():
            if isinstance(value, (str, list, tuple)):
                values += scorecard._flat(value)
    found = set()
    for value in values:
        v = value.lower()
        forms = {v, v.rsplit("\\", 1)[-1]}           # DOMAIN\user
        if who.get(v.split(".")[0]) == "host":       # host.domain.tld
            forms.add(v.split(".")[0])
        found |= {(who[f], f) for f in forms if f in who}
    return found


def _alert_time(alert) -> float:
    ms = alert.get("detection_timestamp") or alert.get("local_insert_ts") or 0
    return float(ms) / 1000


def resolve(client=None) -> int:
    """Look up every waiting threat and watched slot with one alert read. Returns how many
    waiting threats got a link."""
    now = time.time()
    with _lock:
        for key in [k for k in _waiting if now - k[2] >= MAX_AGE_S]:
            del _waiting[key]
        for slot in [k for k, w in _watches.items() if now - w["asked"] >= WATCH_IDLE_S]:
            del _watches[slot]
        for slot in [k for k, w in _people.items() if now - w["asked"] >= WATCH_IDLE_S]:
            del _people[slot]
        people = {slot: (w["since"], w["who"]) for slot, w in _people.items()}
        waiting = dict(_waiting)
        watches = {slot: w["wanted"] for slot, w in _watches.items()}
        techniques = {slot: w["technique"] for slot, w in _watches.items() if w.get("technique")}
    oldest = min([k[2] for k in waiting] + [t for wanted in watches.values() for _, t in wanted]
                 + [t for _, t in techniques.values()] + [t for t, _ in people.values()],
                 default=None)
    if oldest is None:
        return 0
    if client is None:
        from integrations.xsiam_client import XsiamClient
        client = XsiamClient()
    minutes = int(min(now - oldest, MAX_AGE_S) / 60) + 5
    alerts = client.get_alerts(minutes_back=minutes, limit=scorecard.alert_fetch_limit(minutes),
                               sources=list(scorecard._DEFAULT_SOURCES))
    root = scorecard.console_base(getattr(client, "base", None))
    if not root:
        return 0
    alerts = sorted((a for a in alerts if scorecard._alert_id(a)), key=_alert_time)

    def url(alert):
        return root + scorecard.ISSUE_VIEW_PATH.format(id=scorecard._alert_id(alert))

    def matches(alert, pat, since):
        return _alert_time(alert) >= since - SKEW_S and pat.fullmatch(alert.get("name") or "")

    found = 0
    for key, patterns in waiting.items():          # first alert after the threat fired
        hit = next((a for a in alerts if any(matches(a, p, key[2]) for p in patterns)), None)
        if hit:
            with _lock:
                _links[key] = url(hit)
                _waiting.pop(key, None)
            found += 1
    for slot, wanted in watches.items():
        hit = next((a for a in reversed(alerts)     # newest first
                    if any(matches(a, p, t) for p, t in wanted)), None)
        if hit:
            with _lock:
                _latest[slot] = {"url": url(hit), "name": hit.get("name") or "",
                                 "t": _alert_time(hit), "by": "name"}
        if not hit and slot in techniques:
            tid, since = techniques[slot]
            hit = next((a for a in reversed(alerts)
                        if _alert_time(a) >= since - SKEW_S and scorecard.technique_hit(tid, a)), None)
            if hit:
                with _lock:
                    _latest[slot] = {"url": url(hit), "name": hit.get("name") or "",
                                     "t": _alert_time(hit), "by": "technique"}
    for slot, (since, who) in people.items():
        hits = []
        for alert in reversed(alerts):
            if _alert_time(alert) < since - SKEW_S:
                continue
            matched = _named(alert, who)
            if matched:
                hits.append({"url": url(alert), "name": alert.get("name") or "", "t": _alert_time(alert),
                             "severity": alert.get("severity") or "",
                             "source": alert.get("source") or alert.get("alert_source") or "",
                             "matched": matched, "logs": _events(alert),
                             "log_count": len(alert.get("events") or [])})
        with _lock:
            _listed[slot] = hits
    return found
