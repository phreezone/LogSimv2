"""Which vulnerability scanners LogSim plays, whether they work, and what XSIAM needs to connect.

Used by the Vulnerability Scanner module and the dashboard. Three scanners, each switched by itself:

    rapid7, tenable   "on" or "off". XSIAM's own integration collects from LogSim through an engine
    import            Greenbone OpenVAS: "off", "preview" (files in state/ only) or "live" (uploaded)

A choice only takes effect while the module runs. Choices, and whether the module was running, are
kept in state/vuln_scanners.json, so they survive a restart (in Docker, state/ is a volume). Until
one is made, the settings in config.json count. "live_from" (seconds since 1970) in that file holds
back uploads that are set to "live" until then; choosing a mode for them clears it.

checks() is for the Health screen, whose API needs no key: it must never contain a secret. Sign-in
details come from setup() only.
"""
import json
import os
import socket
import threading
import time

_STATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "state")
NAMES = {"rapid7": "Rapid7 InsightVM", "tenable": "Tenable", "import": "Greenbone OpenVAS"}
MODES = {"rapid7": ("off", "on"), "tenable": ("off", "on"), "import": ("off", "preview", "live")}
COLLECTED = ("rapid7", "tenable")
_LATE = 26 * 3600                   # XSIAM collects at least once a day unless set otherwise
_lock = threading.RLock()
_cache = {}                         # {file name: (modified, content)}
_key_check = (0, None)              # (when, (status, detail))


def _read(name):
    path = os.path.join(_STATE, name)
    try:
        at = os.stat(path).st_mtime_ns
        if _cache.get(name, (None,))[0] != at:
            with _lock, open(path, encoding="utf-8") as fh:
                _cache[name] = (at, json.load(fh))
        return _cache[name][1]
    except (OSError, ValueError):
        return {}


def _write(name, data):
    os.makedirs(_STATE, exist_ok=True)
    path = os.path.join(_STATE, name)
    with _lock:
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.replace(path + ".tmp", path)
        _cache.pop(name, None)


# ── Choices ──────────────────────────────────────────────────────────────────
def _from_config(conf):
    on = {t: "on" if (conf.get(f"{t}_server") or {}).get("enabled") else "off" for t in COLLECTED}
    upload = "off" if not (conf.get("schedule") or {}).get("enabled") else \
        "live" if str(conf.get("mode", "preview")).lower() == "live" else "preview"
    return {**on, "import": upload, "running": "on" in on.values()}


def _starts(saved):
    """When uploads set to "live" are to begin, if that is still ahead; otherwise 0."""
    at = saved.get("live_from") or 0
    return at if saved.get("import") == "live" and time.time() < at else 0


def choices(conf):
    """{"rapid7", "tenable", "import": mode, "running": whether the module should run}"""
    saved = dict(_read("vuln_scanners.json"))
    if _starts(saved):
        saved["import"] = "off"
    saved.pop("live_from", None)
    return {**_from_config(conf or {}), **saved}


def choose(conf, **changes):
    for tool, mode in changes.items():
        if tool != "running" and mode not in MODES.get(tool, ()):
            raise ValueError(f"{tool} can be: {', '.join(MODES.get(tool, ())) or 'nothing, it is unknown'}")
    with _lock:
        saved = dict(_read("vuln_scanners.json"))
        if "import" in changes:
            saved.pop("live_from", None)
        _write("vuln_scanners.json", {**saved, **changes})
    return choices(conf)


def any_on(conf):
    c = choices(conf)
    return any(c[t] != "off" for t in NAMES)


def applied(conf):
    """vulnerability_scanner_config with the saved choices put over it. What was never chosen stays."""
    saved, out = dict(_read("vuln_scanners.json")), dict(conf or {})
    if _starts(saved):
        saved["import"] = "off"
    for t in COLLECTED:
        if t in saved:
            out[f"{t}_server"] = {**(out.get(f"{t}_server") or {}), "enabled": saved[t] == "on"}
    if "import" in saved:
        out["schedule"] = {**(out.get("schedule") or {}), "enabled": saved["import"] != "off"}
        out["mode"] = "live" if saved["import"] == "live" else "preview"
    return out


def _servers():
    from integrations import rapid7_server, tenable_server
    return {"rapid7": rapid7_server, "tenable": tenable_server}


def sync(config, running, log=print):
    """Start and stop the servers XSIAM collects from, as chosen."""
    with _lock:
        c = choices(_conf(config))
        for tool, server in _servers().items():
            if running and c[tool] == "on":
                server.start(config, log)
            else:
                server.stop(log)


def _conf(config):
    return (config or {}).get("vulnerability_scanner_config") or {}


# ── What the collecting side did ─────────────────────────────────────────────
def note(tool, what, **about):
    """Remember the last time of: asked (signed in), refused, devices, findings, failed."""
    with _lock:
        seen = dict(_read("vuln_scanner_activity.json"))
        last = (seen.get(tool) or {}).get(what) or {}
        if what in ("asked", "refused") and time.time() - last.get("at", 0) < 60:
            return                      # a collection is many requests
        seen[tool] = {**(seen.get(tool) or {}), what: {"at": int(time.time()), **about}}
        _write("vuln_scanner_activity.json", seen)


def _when(at):
    t = time.localtime(at)
    return time.strftime("%H:%M" if time.strftime("%j%Y", t) == time.strftime("%j%Y") else "%b %d %H:%M", t)


def _api_key_works():
    """(status, detail) of the key the upload uses, asked at most once an hour. Looks up a job that does not exist."""
    global _key_check
    import requests
    from integrations import vuln_api
    if not all(vuln_api.settings()):
        return "error", "XSIAM_API_BASE, XSIAM_API_KEY_ID and XSIAM_API_KEY are not all set in .env"
    if _key_check[1] and time.time() - _key_check[0] < 3600:
        return _key_check[1]
    try:
        vuln_api.job_status("00000000-0000-0000-0000-000000000000")
        out = "ok", "accepted by XSIAM"
    except requests.HTTPError as exc:
        code = exc.response.status_code
        out = ("error", f"XSIAM refused it (HTTP {code}): its role needs Manage Vulnerabilities") if code in (401, 402, 403) \
            else ("warn", f"XSIAM answered HTTP {code}; not known whether the key works") if code >= 500 or code == 429 \
            else ("ok", "accepted by XSIAM")
    except requests.RequestException as exc:
        out = "warn", f"XSIAM could not be reached ({type(exc).__name__})"
    _key_check = (time.time() if out[0] != "warn" else time.time() - 3300, out)
    return out


def _collected_checks(tool, running):
    server, seen = _servers()[tool], _read("vuln_scanner_activity.json").get(tool) or {}
    port = server.PORT if not server._server else server._server.server_address[1]
    if not server._server:
        yield "Listening", "error", f"{server.problem or 'not started'}. Free it, then switch this scanner off and on again"
        return
    yield "Listening", "ok", f"port {port}"
    asked, refused = (seen.get(k, {}).get("at", 0) for k in ("asked", "refused"))
    now = time.time()
    if refused > asked:
        yield "XSIAM signs in", "warn" if asked else "error", f"a sign-in was refused at {_when(refused)}: it did not use the details below"
    elif asked:
        yield "XSIAM signs in", "ok", f"last at {_when(asked)}"
    else:
        yield "XSIAM signs in", "warn", "not yet: enter the details below in XSIAM"
    failed, last = seen.get("failed") or {}, max((seen.get(k, {}).get("at", 0) for k in ("devices", "findings")), default=0)
    if failed.get("at", 0) > last:
        yield "Last collection", "error", f"could not be prepared at {_when(failed['at'])}: {failed.get('error', '')}"
    elif last:
        parts = [f"{seen[k]['rows']:,} {k} at {_when(seen[k]['at'])}" for k in ("devices", "findings") if k in seen]
        yield "Last collection", "warn" if now - last > _LATE else "ok", ", ".join(parts) + ("; nothing since" if now - last > _LATE else "")
    elif asked:
        yield "Last collection", "skip", "none yet; the first starts when XSIAM's fetch interval is over"


def _upload_checks(mode):
    status, detail = _api_key_works()
    if mode == "preview":               # not needed yet, but good to know
        yield "XSIAM API key", "warn" if status == "error" else status, detail
        yield "Sending", "skip", "preview only: scans are written to state/vuln_scans, nothing is sent"
        return
    yield "XSIAM API key", status, detail
    from integrations import vuln_api
    sent = (vuln_api._ledger() or [None])[-1]
    if not sent:
        yield "Last upload", "skip", "none yet; a few devices are scanned and sent every few hours"
        return
    size = f"{sent['assets']:,} devices, {sent['findings']:,} findings at " if sent.get("assets") else ""
    status = str(sent.get("status"))
    word = {"sending": "on its way", "sent": "accepted", "COMPLETED": "imported", "COMPLETED_WITH_ERRORS": "imported with errors",
            "unknown": "no answer from XSIAM"}.get(status, "refused")
    yield "Last upload", "ok" if word in ("on its way", "accepted", "imported") else "warn" if word != "refused" else "error", \
        f"{size}{_when(sent['at'])}: {word}" + (f" ({sent['detail']})" if sent.get("detail") and word == "refused" else "")


def checks(config, running):
    """Rows for the Health screen. Never a secret in here."""
    c, out = choices(_conf(config)), []
    for tool, name in NAMES.items():
        if c[tool] == "off":
            at = _starts(_read("vuln_scanners.json")) if tool == "import" else 0
            rows = [("Status", "skip", f"uploads start by themselves on {time.strftime('%b %d at %H:%M', time.localtime(at))}" if at
                     else "off; switch it on under Vulnerability scanning")]
        elif not running:
            rows = [("Status", "skip", "on, but scanning is paused")]
        else:
            rows = _collected_checks(tool, running) if tool in COLLECTED else _upload_checks(c[tool])
        out += [{"group": name, "check": check, "status": status, "detail": detail, "scanner": tool} for check, status, detail in rows]
    return out


# ── Setting it up in XSIAM ───────────────────────────────────────────────────
def _address(conf, asked_as):
    """The name or address an engine can reach this computer by, or "" if that cannot be told."""
    if conf.get("address"):
        return str(conf["address"])
    if asked_as and asked_as not in ("localhost", "127.0.0.1", "::1"):
        return f"[{asked_as}]" if ":" in asked_as else asked_as
    if os.path.exists("/.dockerenv"):   # a container only knows its own address
        return ""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))         # sends nothing; picks the network card that would be used
            return s.getsockname()[0]
        except OSError:
            return ""


def setup(config, tool, asked_as="", reveal=False):
    """What to enter in XSIAM. Secrets are left out (value None) unless reveal is set."""
    conf = _conf(config)
    if tool == "import":
        return {"id": tool, "name": NAMES[tool], "integration": None, "fields": [], "settings": [],
                "steps": ["No integration is needed: LogSim uploads the scans with the XSIAM API key from .env.",
                          "The key's role needs Manage Vulnerabilities, and the tenant needs the Exposure Management add-on.",
                          "XSIAM shows the source as Third Party Scanner. Uploaded findings cannot be deleted."]}
    server, mine = _servers()[tool], conf.get(f"{tool}_server") or {}
    host, port = _address(conf, asked_as), int(mine.get("port", server.PORT))
    first, second = server.login()
    integration, labels, fetch = {
        "rapid7": ("Rapid7 InsightVM", ("Username", "Password"), "Fetch Assets"),
        "tenable": ("Tenable Vulnerability Management (formerly Tenable.io)", ("Access key", "Secret key"), "Fetch assets and vulnerabilities"),
    }[tool]
    secret = (False, True) if tool == "rapid7" else (True, True)
    fields = [{"label": "Server URL", "value": f"http://{host or '<address of this computer>'}:{port}", "secret": False, "known": bool(host)}]
    fields += [{"label": lab, "value": val if reveal or not sec else None, "secret": sec, "known": True}
               for lab, val, sec in zip(labels, (first, second), secret)]
    settings = [{"label": "Run on", "value": "your XSIAM engine"}, {"label": fetch, "value": "on"}]
    settings += [{"label": "2FA Token", "value": "leave empty"}] if tool == "rapid7" else [{"label": "Fetch events", "value": "off"}]
    settings.append({"label": "Fetch interval", "value": "1 hour"})
    return {"id": tool, "name": NAMES[tool], "integration": integration, "fields": fields, "settings": settings,
            "steps": [f"Allow the engine to reach port {port} on this computer. The traffic is plain HTTP, so keep it on an internal network.",
                      f"In XSIAM, add an instance of {integration} with the values above.",
                      "Press Test in XSIAM. The sign-in then shows up in the checks above."]}


def overview(config, running):
    """For the Vulnerability scanning screen: what can be chosen, what is, and how it does."""
    c, rows = choices(_conf(config)), checks(config, running)
    return {"running": bool(running), "scanners": [
        {"id": t, "name": n, "mode": c[t], "modes": list(MODES[t]),
         "how": "XSIAM collects it through an engine" if t in COLLECTED else "LogSim uploads it",
         "checks": [r for r in rows if r["scanner"] == t]} for t, n in NAMES.items()]}
