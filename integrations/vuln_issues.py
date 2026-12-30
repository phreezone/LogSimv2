"""Close XSIAM's issue for a finding that a later scan no longer reports, as a patched device should.

    POST /public_api/v1/issue/{id}   status Resolved, reason "Resolved - Fixed"

The Vulnerability Ingest API has no way to say "fixed", and leaving a CVE out of the next scan does
not close anything until the finding expires after 30 days. So the scanner lists its fixes here and
they are applied once XSIAM has accepted a live scan (vuln_api calls start()). Nothing runs in
preview mode.

Only the scanner's own issues can match: exact name ("<CVE> vulnerability at <device>"), raised by
a vulnerability policy, from a third-party scanner. A CVE that comes back on a device has its issue
set to New again.

An issue stays open for at least MIN_OPEN_DAYS after XSIAM raised it, also when the fix came sooner;
it is then closed after the next accepted scan. What waits is kept in state/ and dropped after
KEEP_DAYS.
"""
import json
import os
import threading
import time

import requests

try:
    from integrations import vuln_api as api
except ImportError:  # run from inside integrations/
    import vuln_api as api

_FILE = os.path.join(api._STATE, "vuln_issues.json")
MIN_OPEN_DAYS = 14
KEEP_DAYS = 30              # longer than MIN_OPEN_DAYS, or held issues would never be closed
_PAUSE = 0.5                # between updates: the API takes one issue at a time
_lock = threading.Lock()
_worker = None
FIXED = {"status": "Resolved", "status_resolution_reason": "Resolved - Fixed",
         "status_resolution_comment": "Fixed: not found by the latest vulnerability scan"}


def _read():
    try:
        with open(_FILE, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        d = {}
    return {"todo": d.get("todo", {}), "closed": d.get("closed", {})}


def _write(d):
    os.makedirs(api._STATE, exist_ok=True)
    tmp = _FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1)
    os.replace(tmp, _FILE)


def issue_name(cve, device):
    return f"{cve} vulnerability at {device}"


def plan(fixed, found, now=None):
    """Remember what to change. fixed: [(cve, device)] gone from the latest scan; found: those it
    reports that the scan before did not. Returns (to close, to reopen) still waiting."""
    now = time.time() if now is None else now
    with _lock:
        d = _read()
        for cve, device in found:
            name = issue_name(cve, device)
            if d["todo"].get(name, {}).get("to") == "fixed":    # back before its issue was closed
                del d["todo"][name]
            if name in d["closed"]:
                d["todo"][name] = {"to": "new", "at": now}
        for cve, device in fixed:
            d["todo"][issue_name(cve, device)] = {"to": "fixed", "at": now}
        _write(d)
        want = [t["to"] for t in d["todo"].values()]
    return want.count("fixed"), want.count("new")


def _lookup(names):
    """{issue name: [(id, status, when it was raised)]} for the scanner's own issues."""
    try:
        from integrations.xsiam_client import XsiamClient
    except ImportError:
        from xsiam_client import XsiamClient
    client, out = XsiamClient(), {}
    for i in range(0, len(names), 100):
        some = names[i:i + 100]
        quoted = ", ".join(json.dumps(n) for n in some)
        rows = client.xql_query(
            'dataset = issues | filter xdm.issue.detection.method = "VULNERABILITY_POLICY" '
            f"and xdm.issue.name in ({quoted}) | fields _time, xdm.issue.id, xdm.issue.name, "
            "xdm.issue.status.progress, xdm.finding_sources", minutes_back=500 * 1440, limit=1000)
        for r in rows:
            sources = str(r.get("xdm.finding_sources"))
            # An issue another tool reports too is not ours to close.
            if r["xdm.issue.name"] in some and "THIRD_PARTY_SCANNER" in sources and "CORTEX_" not in sources:
                out.setdefault(r["xdm.issue.name"], []).append(
                    (r["xdm.issue.id"], str(r.get("xdm.issue.status.progress")).upper(),
                     int(r["_time"]) / 1000))
    return out


def _update(issue_id, data):
    base, _, _ = api.settings()
    r = requests.post(f"{base}/public_api/v1/issue/{int(issue_id)}", headers=api._headers(),
                      json={"request_data": {"update_data": data}}, timeout=30)
    if r.status_code in (401, 403):
        raise PermissionError(f"HTTP {r.status_code}: the API key's role may not change issues")
    r.raise_for_status()


def apply(log=print, now=None):
    """One pass over what is waiting. Returns how many are left that could be done by now."""
    now = time.time() if now is None else now
    with _lock:
        d = _read()
        d["todo"] = {n: t for n, t in d["todo"].items() if now - t["at"] < KEEP_DAYS * 86400}
        _write(d)
        todo = {n: t for n, t in d["todo"].items() if t.get("not_before", 0) <= now}
    if not todo:
        return 0
    done, failed = {"fixed": 0, "new": 0}, 0
    try:
        issues = _lookup(sorted(todo))
        for name, t in todo.items():
            ids = issues.get(name)
            if not ids:
                continue                    # not raised yet, or none for this severity
            closing = t["to"] == "fixed"
            # From the youngest one still open: a CVE can have more than one issue on a device.
            due = max((raised for _, status, raised in ids if not status.startswith("RESOLVED")),
                      default=0) + MIN_OPEN_DAYS * 86400
            if closing and due > now:
                with _lock:
                    d = _read()
                    if d["todo"].get(name) == t:
                        d["todo"][name]["not_before"] = int(due)
                        _write(d)
                continue
            try:
                for issue_id, status, _ in ids:
                    if closing != status.startswith("RESOLVED"):
                        _update(issue_id, FIXED if closing else {"status": "New"})
                        time.sleep(_PAUSE)
            except requests.RequestException:
                failed += 1                 # setting the same status twice does no harm
                continue
            done[t["to"]] += 1
            with _lock:
                d = _read()
                if d["todo"].get(name) == t:        # unless a newer scan changed its mind
                    del d["todo"][name]
                if closing:
                    d["closed"][name] = int(now)
                else:
                    d["closed"].pop(name, None)
                _write(d)
    except Exception as exc:
        base = api.settings()[0]
        log(f"[vuln-issues] stopped: {str(exc)[:200].replace(base or '~', '<tenant>')}")
    with _lock:
        held = [t.get("not_before", 0) > now for t in _read()["todo"].values()]
    left = held.count(False)
    log(f"[vuln-issues] {done['fixed']} issues set to Resolved - Fixed, {done['new']} reopened; "
        f"{left} waiting, {held.count(True)} held until open for {MIN_OPEN_DAYS} days" + (f", {failed} failed" if failed else ""))
    return left


def start(log=print, waits=(300, 1800, 7200)):
    """Work through the list in the background. A no-op when it is empty or already running."""
    global _worker

    def run():
        for w in waits:
            time.sleep(w)
            if not apply(log):
                return

    with _lock:
        if (_worker and _worker.is_alive()) or not _read()["todo"]:
            return False
        _worker = threading.Thread(target=run, daemon=True, name="vuln-issues")
        _worker.start()
    return True
