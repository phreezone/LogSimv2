"""Send scan results to XSIAM's Vulnerability Ingest API ("Bring Your Own Scanner").

    POST /public_api/vulnerability-management/v1/external-scans/assets
    GET  /public_api/vulnerability-management/v1/external-scans/assets/jobs/{job_id}

This is the only pipe that creates vulnerability findings; an HTTP collector or the Cribl
receiver would only store rows, so there is no fallback to them. Uses the same XSIAM_API_BASE /
XSIAM_API_KEY_ID / XSIAM_API_KEY as the read-back client; the key's role needs Manage
Vulnerabilities, and the tenant needs the Exposure Management add-on.

Findings cannot be deleted through a documented API, so:
  * nothing is sent unless vulnerability_scanner_config.mode is "live". In "preview" (the
    default) each request is written to state/vuln_scans/ instead;
  * a request is never repeated after a timeout: XSIAM may have taken it;
  * submissions are counted over a rolling hour, across restarts (XSIAM allows 10; the default
    limit here is 8). A scan that needs more waits in a queue and goes out as the hour allows.
"""
import json
import os
import threading
import time

import requests

try:
    from integrations import scanner_control
    from integrations.env_placeholders import normalize_env_case
except ImportError:  # run from inside integrations/
    import scanner_control
    from env_placeholders import normalize_env_case

PATH = "/public_api/vulnerability-management/v1/external-scans/assets"
_STATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "state")
_LEDGER = os.path.join(_STATE, "vuln_submissions.json")
PREVIEW_DIR = os.path.join(_STATE, "vuln_scans")
TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_lock = threading.Lock()
_waiting = []               # (body, conf, log, size, watch), oldest first
_sender = None


def settings():
    normalize_env_case()
    return (os.getenv("XSIAM_API_BASE", "").rstrip("/"), os.getenv("XSIAM_API_KEY_ID", "").strip(),
            os.getenv("XSIAM_API_KEY", "").strip())


def is_live(conf):
    return str((scanner_control.applied(conf) or {}).get("mode", "preview")).lower() == "live"


def _headers():
    _, key_id, key = settings()
    return {"x-xdr-auth-id": key_id, "Authorization": key, "Content-Type": "application/json",
            "Accept": "application/json"}


def _ledger():
    try:
        with open(_LEDGER, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def _write_ledger(rows):
    os.makedirs(_STATE, exist_ok=True)
    tmp = _LEDGER + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rows[-200:], fh, indent=1)
    os.replace(tmp, _LEDGER)


def _claim(limit):
    """Record a submission before it is made. False when the hour's allowance is used."""
    with _lock:
        rows, now = _ledger(), time.time()
        if sum(1 for r in rows if now - r["at"] < 3600) >= limit:
            return None
        rows.append({"at": now, "status": "sending"})
        _write_ledger(rows)
        return now


def _note(at, **fields):
    with _lock:
        rows = _ledger()
        for r in rows:
            if r["at"] == at:
                r.update(fields)
        _write_ledger(rows)


def _preview(body, label):
    os.makedirs(PREVIEW_DIR, exist_ok=True)
    path = os.path.join(PREVIEW_DIR, f"{time.strftime('%Y%m%d-%H%M%S')}-{label or 'scan'}"
                                     f"-{time.time_ns() % 10**6:06d}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=1)
    return path


def submit(payload, conf, log=print, label=None, watch=True):
    """Send one import request. Returns {"status": preview|queued|sent|rejected|unknown, ...}."""
    body = json.loads(payload) if isinstance(payload, (str, bytes)) else payload
    assets = len(body["assets"])
    findings = sum(len(a["vulnerabilities"]) for a in body["assets"])
    size = f"{assets} assets, {findings} findings"
    if not is_live(conf):
        path = _preview(body, label)
        log(f"[vuln-api] preview only, nothing sent: {size} -> {path}")
        return {"status": "preview", "path": path}
    base, key_id, key = settings()
    if not (base and key_id and key):
        log("[vuln-api] XSIAM_API_BASE / XSIAM_API_KEY_ID / XSIAM_API_KEY not set; not sent")
        return {"status": "rejected", "detail": "credentials not set"}
    with _lock:
        ahead = len(_waiting)
    at = None if ahead else _claim(_limit(conf))
    if at is None:
        return _enqueue(body, conf, log, size, watch)
    return _post(body, log, size, watch, at)


def _limit(conf):
    return min(10, int(conf.get("max_submissions_per_hour", 8)))


def _enqueue(body, conf, log, size, watch):
    global _sender
    with _lock:
        _waiting.append((body, conf, log, size, watch))
        n = len(_waiting)
        if _sender is None:
            _sender = threading.Thread(target=_drain, daemon=True, name="vuln-api-queue")
            _sender.start()
    log(f"[vuln-api] this hour's {_limit(conf)} submissions are used; waiting to send ({size}), "
        f"{n} in the queue. Keep LogSim running: the queue is not saved")
    return {"status": "queued"}


def _drain(every=60):
    """Send what is waiting, in order, as the hourly allowance frees up."""
    global _sender
    while True:
        with _lock:
            if not _waiting:
                _sender = None
                return
            body, conf, log, size, watch = _waiting[0]
            if not is_live(conf):       # switched off while it waited
                log(f"[vuln-api] sending is switched off; {len(_waiting)} waiting scans dropped")
                _waiting.clear()
                continue
        at = _claim(_limit(conf))
        if at is None:
            time.sleep(every)
            continue
        with _lock:
            _waiting.pop(0)
        _post(body, log, size, watch, at)


def _post(body, log, size, watch, at):
    base, _, _ = settings()
    assets = len(body["assets"])
    findings = sum(len(a["vulnerabilities"]) for a in body["assets"])
    try:
        r = requests.post(base + PATH, headers=_headers(), json=body, timeout=180)
    except requests.RequestException as exc:
        _note(at, status="unknown", detail=type(exc).__name__)
        log(f"[vuln-api] no answer ({type(exc).__name__}); XSIAM may have taken it, so it is not "
            f"repeated ({size})")
        return {"status": "unknown", "detail": type(exc).__name__}
    if r.status_code != 201:
        _note(at, status="rejected", detail=f"HTTP {r.status_code}")
        log(f"[vuln-api] rejected, HTTP {r.status_code}: {r.text[:400]}")
        return {"status": "rejected", "detail": f"HTTP {r.status_code}: {r.text[:400]}"}
    job = r.json().get("job_id")
    _note(at, status="sent", job_id=job, assets=assets, findings=findings)
    log(f"[vuln-api] accepted: {size}, job {job}")
    try:
        try:
            from integrations import vuln_issues
        except ImportError:
            import vuln_issues
        vuln_issues.start(log)              # close the issues of what this scan found fixed
    except Exception as exc:
        log(f"[vuln-issues] not started: {type(exc).__name__}")
    if watch:
        threading.Thread(target=_watch, args=(job, at, log), daemon=True,
                         name="vuln-api-job").start()
    return {"status": "sent", "job_id": job}


def job_status(job_id):
    base, _, _ = settings()
    r = requests.get(f"{base}{PATH}/jobs/{job_id}", headers=_headers(), timeout=30)
    r.raise_for_status()
    return r.json()


def _watch(job, at, log, every=60, limit_s=3 * 3600):
    """Report how the import ended. One took about nine minutes; XSIAM allows 24 hours."""
    end = time.time() + limit_s
    while time.time() < end:
        time.sleep(every)
        try:
            d = job_status(job)
        except (requests.RequestException, ValueError):
            continue
        if d.get("job_status") in TERMINAL:
            _note(at, status=d["job_status"], ingested_assets=d.get("ingested_asset_count"),
                  ingested_findings=d.get("ingested_finding_count"))
            log(f"[vuln-api] job {job}: {d['job_status']}, {d.get('ingested_asset_count')} assets, "
                f"{d.get('ingested_finding_count')} findings"
                + (f"; {d['error_log']}" if d.get("error_log") else ""))
            return
