"""Transport routing: each module's native pipe when it is set up, else XSIAM's Cribl receiver.

Every module has a native pipe -- the way the real product reaches XSIAM:

  syslog  Broker VM Syslog Collector  (SYSLOG_HOST + the module's syslog_port)
  http    XSIAM HTTP Log Collector    (http_collectors[collector_id] URL + key env vars)
  s3      AWS S3 bucket               (S3_BUCKET_NAME + AWS credentials)
  pubsub  GCP Pub/Sub                 (GCP_PROJECT_ID + GCP_PUBSUB_TOPIC + credentials)
  wec     Broker VM WEC               (WEC_BROKER_URL + WEC_PFX_PATH)
  cribl   XSIAM's integrated Cribl receiver (CRIBL_COLLECTOR_URL + CRIBL_TOKEN)

The module's config section names it (``transport``; "auto" or no value means the
module's NATIVE_TRANSPORT, else syslog). When that pipe is not configured, or fails on a
send with an error that retrying will not fix (connection refused, unknown host, 401/403/
404, bad credentials, missing bucket or topic), the send goes to the Cribl receiver under
the module's catalog Source-Identifier instead. A pipe that failed is retried after
``transport_retry_s`` (default 300 s); until then its sends go to Cribl.

Fallback is on by default. ``"cribl_fallback": false`` turns it off globally (top level of
config.json) or for one module (its config section). It also needs CRIBL_COLLECTOR_URL and
CRIBL_TOKEN; without them a module stays on its native pipe and logs that pipe's errors as
before.

Cribl routes. A module with a dedicated catalog UUID sets SOURCE_IDENTIFIER to it (see
integrations.cribl_direct.CATALOG). A module with none sets SOURCE_IDENTIFIER to
cribl_direct.GENERIC_UUID and XSIAM_VENDOR/XSIAM_PRODUCT; a CEF line's own header vendor
and product take precedence, so each CEF product lands where the Syslog Collector would
put it, unless the module sets CEF_HEADER_NAMES_DATASET = False (Infoblox). A module may define cribl_record(payload) to reshape one payload for Cribl (the
Windows module renders its event as the XML a Cribl WEF source carries).
"""
import gzip
import json
import os
import re
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from integrations import cribl_direct
from integrations.env_placeholders import env_get, is_fallback

NATIVE_TRANSPORTS = ("syslog", "http", "s3", "pubsub", "wec")
CRIBL = "cribl"
_ALIASES = {"tcp": "syslog", "auto": None, "": None}
DEFAULT_RETRY_S = 300.0
DEFAULT_PROBE_S = 60.0
PROBE_TIMEOUT_S = 2.0

_log: Callable[[str], None] = print


def set_logger(fn: Callable[[str], None]) -> None:
    """Route this module's messages through the caller's printer (log_simulator._tprint)."""
    global _log
    _log = fn


def _placeholder(v) -> str:
    v = (v or "").strip() if isinstance(v, str) else (v or "")
    # A stand-in account/project id (env_placeholders) is not a configured cloud.
    return "" if not v or str(v).startswith("PLACEHOLDER") or is_fallback(v) else str(v)


# ── Which pipe a module wants ────────────────────────────────────────────────

def module_conf(module, config) -> Dict[str, Any]:
    key = getattr(module, "CONFIG_KEY", None)
    return ((config or {}).get(key) or {}) if key else {}


def preferred(module, config) -> str:
    """The module's own pipe: its config ``transport``, else NATIVE_TRANSPORT, else syslog."""
    t = str(module_conf(module, config).get("transport") or "").strip().lower()
    t = _ALIASES.get(t, t)
    if not t:
        t = getattr(module, "NATIVE_TRANSPORT", None) or "syslog"
    return t if t in NATIVE_TRANSPORTS or t == CRIBL else "syslog"


def target(transport: str, module, config) -> str:
    """What a failure is scoped to: one Broker port, one HTTP collector, else the pipe."""
    conf = module_conf(module, config)
    if transport == "syslog":
        return str(conf.get("syslog_port", (config or {}).get("SYSLOG_PORT", "514")))
    if transport == "http":
        return str(conf.get("collector_id") or "")
    return ""


# ── Is the native pipe set up? ───────────────────────────────────────────────

def http_settings(module, config) -> Tuple[str, str, str, str]:
    """(collector_id, url, auth_type, api_key) as send_http_batch reads them."""
    cid = module_conf(module, config).get("collector_id") or ""
    cc = ((config or {}).get("http_collectors") or {}).get(cid) or {}
    uvar, kvar, avar = cc.get("url_env_var"), cc.get("api_key_env_var"), cc.get("auth_type_env_var")
    url = (os.getenv(uvar) if uvar else None) or os.getenv("HTTP_COLLECTOR_URL") or ""
    auth = ((os.getenv(avar) if avar else None) or "xsiam").lower().strip()
    key = (os.getenv(kvar) if kvar else None) or ""
    return cid, url, auth, key


def s3_settings(module, config) -> Tuple[str, bool]:
    """(bucket, has_credentials) as send_s3_message reads them."""
    conf = module_conf(module, config)
    bucket = _placeholder(os.getenv("S3_BUCKET_NAME") or conf.get("s3_bucket_name"))
    creds = bool((os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"))
                 or os.getenv("AWS_PROFILE"))
    return bucket, creds


def pubsub_settings(module, config) -> Tuple[str, str, bool]:
    """(project_id, topic_id, has_credentials) as send_pubsub_message reads them."""
    conf = module_conf(module, config)
    project = _placeholder(env_get("GCP_PROJECT_ID") or conf.get("gcp_project_id"))
    topic = _placeholder(os.getenv("GCP_PUBSUB_TOPIC") or conf.get("pubsub_topic"))
    creds = bool(os.getenv("GCP_SERVICE_ACCOUNT_KEY_JSON")
                 or os.getenv("GOOGLE_APPLICATION_CREDENTIALS"))
    return project, topic, creds


def wec_settings(config) -> Tuple[str, str]:
    """(broker_url, pfx_path) as _get_wec_client reads them."""
    wc = (config or {}).get("windows_events_config") or {}
    return (_placeholder(os.getenv("WEC_BROKER_URL") or wc.get("wec_broker_url")),
            _placeholder(os.getenv("WEC_PFX_PATH") or wc.get("wec_pfx_path")))


def native_ready(transport: str, module, config) -> Tuple[bool, str]:
    """(True, "") when *transport* has every setting it needs, else (False, what is missing)."""
    if transport == "syslog":
        return (True, "") if os.getenv("SYSLOG_HOST") else (False, "SYSLOG_HOST not set")
    if transport == "http":
        cid, url, auth, key = http_settings(module, config)
        if not cid:
            return False, "no collector_id"
        cc = ((config or {}).get("http_collectors") or {}).get(cid) or {}
        if not url:
            names = " / ".join(filter(None, (cc.get("url_env_var"), "HTTP_COLLECTOR_URL")))
            return False, f"{names} not set"
        if auth != "none" and not key:
            return False, f"{cc.get('api_key_env_var') or 'collector key'} not set"
        return True, ""
    if transport == "s3":
        bucket, creds = s3_settings(module, config)
        if not bucket:
            return False, "S3_BUCKET_NAME not set"
        return (True, "") if creds else (False, "AWS credentials not set")
    if transport == "pubsub":
        project, topic, creds = pubsub_settings(module, config)
        if not (project and topic):
            return False, "GCP_PROJECT_ID / GCP_PUBSUB_TOPIC not set"
        if not creds:
            return False, "GCP credentials not set"
        try:
            from google.cloud import pubsub_v1  # noqa: F401
        except ImportError:
            return False, "google-cloud-pubsub not installed"
        return True, ""
    if transport == "wec":
        broker, pfx = wec_settings(config)
        if not (broker and pfx):
            return False, "WEC_BROKER_URL / WEC_PFX_PATH not set"
        return (True, "") if os.path.isfile(pfx) else (False, "WEC_PFX_PATH file not found")
    if transport == CRIBL:
        return (True, "") if cribl_configured() else (False, "CRIBL_COLLECTOR_URL / CRIBL_TOKEN not set")
    return False, f"unknown transport '{transport}'"


def cribl_configured() -> bool:
    return bool(os.getenv("CRIBL_COLLECTOR_URL") and os.getenv("CRIBL_TOKEN"))


def has_cribl_route(module) -> bool:
    src = getattr(module, "SOURCE_IDENTIFIER", None)
    if not src:
        return False
    if src == cribl_direct.GENERIC_UUID:
        return bool(getattr(module, "XSIAM_VENDOR", None) and getattr(module, "XSIAM_PRODUCT", None))
    return True


def fallback_enabled(module, config) -> bool:
    conf = module_conf(module, config)
    if "cribl_fallback" in conf:
        return bool(conf["cribl_fallback"])
    return bool((config or {}).get("cribl_fallback", True))


def can_fall_back(module, config) -> bool:
    return fallback_enabled(module, config) and cribl_configured() and has_cribl_route(module)


# ── Pipes that failed this run ───────────────────────────────────────────────
_down: Dict[Tuple[str, str], Tuple[float, str]] = {}   # (transport, target) -> (until, reason)
_down_lock = threading.Lock()
_announced: Dict[Tuple[str, str], str] = {}           # module name, transport -> last reason


def retry_seconds(config) -> float:
    try:
        return float((config or {}).get("transport_retry_s", DEFAULT_RETRY_S))
    except (TypeError, ValueError):
        return DEFAULT_RETRY_S


def mark_down(transport: str, module, config, reason: str) -> None:
    """Send *module*'s *transport* sends (scoped by target()) to Cribl for transport_retry_s."""
    key = (transport, target(transport, module, config))
    until = time.time() + retry_seconds(config)
    with _down_lock:
        already = key in _down and _down[key][0] > time.time()
        _down[key] = (until, reason)
    if not already:
        where = f" {key[1]}" if key[1] else ""
        _log(f"WARNING: {transport}{where} failed for {getattr(module, 'NAME', '?')} ({reason}); "
             f"sending via the Cribl receiver, retrying {transport} in {retry_seconds(config):.0f}s")


def down_reason(transport: str, module, config) -> Optional[str]:
    key = (transport, target(transport, module, config))
    with _down_lock:
        entry = _down.get(key)
        if entry and entry[0] <= time.time():
            del _down[key]
            entry = None
    return entry[1] if entry else None


def reset() -> None:
    """Forget failed pipes and probe results (tests, or a config reload)."""
    with _down_lock:
        _down.clear()
        _announced.clear()
    with _probe_lock:
        _probe.clear()


# ── Broker syslog listener probe ─────────────────────────────────────────────
# Before a syslog send, a TCP connect to SYSLOG_HOST:<port> (cached for
# syslog_probe_interval_s) says whether the Broker's Syslog Collector is listening there.
# A closed port sends that port's modules to Cribl until a later probe connects. The
# dashboard health check runs the same probe, so its result is what routing acts on.
_probe: Dict[Tuple[str, int], Tuple[float, bool, str]] = {}   # (host, port) -> (at, up, detail)
_probe_lock = threading.Lock()


def syslog_probe_enabled(config) -> bool:
    return bool((config or {}).get("syslog_health_probe", True))


def probe_seconds(config) -> float:
    try:
        return float((config or {}).get("syslog_probe_interval_s", DEFAULT_PROBE_S))
    except (TypeError, ValueError):
        return DEFAULT_PROBE_S


def probe_syslog(host: str, port, max_age: Optional[float] = DEFAULT_PROBE_S) -> Tuple[bool, str]:
    """(True, "connected") when SYSLOG_HOST:port accepts a TCP connection, else (False, why).
    A result younger than *max_age* seconds is reused; max_age=0 always probes."""
    key = (host, int(port))
    with _probe_lock:
        hit = _probe.get(key)
    if hit and max_age and time.time() - hit[0] < max_age:
        return hit[1], hit[2]
    try:
        with socket.create_connection(key, timeout=PROBE_TIMEOUT_S):
            up, detail = True, "connected"
    except OSError as exc:
        up, detail = False, f"TCP {host}:{port} not reachable ({exc})"
    with _probe_lock:
        _probe[key] = (time.time(), up, detail)
    return up, detail


def syslog_probe(module, config) -> Optional[str]:
    """Why *module*'s syslog port is not usable per the probe, or None (up, or probe off)."""
    host = os.getenv("SYSLOG_HOST")
    if not host or not syslog_probe_enabled(config):
        return None
    up, detail = probe_syslog(host, target("syslog", module, config), probe_seconds(config))
    return None if up else detail


# ── The decision ─────────────────────────────────────────────────────────────

def resolve(module, config) -> str:
    """The transport this send uses: the module's pipe when it is set up and not failing,
    else "cribl" when fallback is possible, else the module's pipe (whose sender then
    reports why it cannot deliver)."""
    pref = preferred(module, config)
    if pref == CRIBL:
        return CRIBL
    why = _unusable(pref, module, config)
    if why is None:
        _recovered(module, pref)
        return pref
    if not can_fall_back(module, config):
        return pref
    _announce(module, pref, why)
    return CRIBL


def _unusable(pref, module, config) -> Optional[str]:
    """Why the module's pipe cannot take this send, or None."""
    ok, why = native_ready(pref, module, config)
    if not ok:
        return why
    why = down_reason(pref, module, config)
    if why is None and pref == "syslog":
        why = syslog_probe(module, config)
    return why


def _announce(module, pref, why):
    name = getattr(module, "NAME", "?")
    key = (name, pref)
    with _down_lock:
        if _announced.get(key) == why:
            return
        _announced[key] = why
    _log(f"{name}: {pref} unavailable ({why}) -> Cribl receiver ({cribl_label(module)})")


def _recovered(module, pref):
    name = getattr(module, "NAME", "?")
    with _down_lock:
        if _announced.pop((name, pref), None) is None:
            return
    _log(f"{name}: {pref} is back -> sending natively again")


# ── Send gate ────────────────────────────────────────────────────────────────
# A source whose configuration is missing may not be started and sends nothing, on any
# pipe. The Cribl fallback does not stand in for a native pipe's missing settings.
# Okta and Proofpoint need all of these; per-collector URL overrides do not count.
_GATED_MODULES = ("okta_config", "proofpoint_config")
_GATE_VARS = ("HTTP_COLLECTOR_URL", "OKTA_KEY", "PROOFPOINT_KEY")


def blocked_reason(module, config) -> str:
    """Why *module* may not start or send, or "" when it may."""
    if getattr(module, "CONFIG_KEY", None) in _GATED_MODULES:
        missing = [v for v in _GATE_VARS if not (os.getenv(v) or "").strip()]
        if missing:
            return f"Set {', '.join(missing)} in .env"
    pref = preferred(module, config)
    ok, why = native_ready(pref, module, config)
    return "" if ok else why


def send_blocked(module, config) -> bool:
    """True when blocked_reason() applies; logs it once."""
    why = blocked_reason(module, config)
    if not why:
        return False
    name = getattr(module, "NAME", "?")
    with _down_lock:
        first = _announced.get((name, "gate")) != why
        _announced[(name, "gate")] = why
    if first:
        _log(f"{name}: not sending. {why}")
    return True


def health_check(modules, config) -> Dict[str, str]:
    """{source name: reason} for every module that is disabled; logs the result."""
    blocked = {}
    for m in modules:
        why = blocked_reason(m, config)
        if why:
            blocked[getattr(m, "NAME", "?")] = why
    _log(f"Startup health check: {len(modules) - len(blocked)} of {len(modules)} sources "
         f"ready, {len(blocked)} disabled.")
    for name, why in sorted(blocked.items()):
        _log(f"  disabled: {name} ({why})")
    return blocked


def describe(module, config) -> Dict[str, Any]:
    """Routing summary for health checks and the dashboard."""
    pref = preferred(module, config)
    why = _unusable(pref, module, config) if pref != CRIBL else None
    return {
        "module": getattr(module, "NAME", "?"),
        "preferred": pref,
        "native_ready": why is None,
        "reason": why or "",
        "effective": resolve(module, config),
        "fallback_enabled": fallback_enabled(module, config),
        "cribl_route": cribl_label(module) if has_cribl_route(module) else None,
    }


def cribl_routes(modules) -> Dict[Tuple[str, Optional[str], Optional[str]], List[str]]:
    """{(source_identifier, vendor, product): [module names]} for every module with a
    Cribl route, for checking each route against the receiver. CEF lines that name
    another product of the same vendor are not listed."""
    out: Dict[Tuple[str, Optional[str], Optional[str]], List[str]] = {}
    for m in modules:
        if not has_cribl_route(m):
            continue
        src = getattr(m, "SOURCE_IDENTIFIER")
        generic = src == cribl_direct.GENERIC_UUID
        key = (src, getattr(m, "XSIAM_VENDOR", None) if generic else None,
               getattr(m, "XSIAM_PRODUCT", None) if generic else None)
        out.setdefault(key, []).append(getattr(m, "NAME", "?"))
    return out


def cribl_label(module) -> str:
    src = getattr(module, "SOURCE_IDENTIFIER", None) or ""
    if src == cribl_direct.GENERIC_UUID:
        return (f"generic {getattr(module, 'XSIAM_VENDOR', '?')}/"
                f"{getattr(module, 'XSIAM_PRODUCT', '?')}")
    for name, (uuid, dataset) in cribl_direct.CATALOG.items():
        if uuid == src:
            return dataset or name
    return src[:8] or "no route"


# ── Payloads -> Cribl records ────────────────────────────────────────────────
# A Cribl group key: (source_identifier, integration_identifier, vendor, product).
GroupKey = Tuple[str, str, Optional[str], Optional[str]]

_CEF_RE = re.compile(r"CEF:\d+\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|")


def cef_vendor_product(line: str) -> Optional[Tuple[str, str]]:
    """(vendor, product) from a CEF header anywhere in a syslog line, else None."""
    m = _CEF_RE.search(line)
    if not m:
        return None
    return m.group(1).replace("\\|", "|"), m.group(2).replace("\\|", "|")


def cef_route(line: str, module) -> Optional[Tuple[str, str]]:
    """The (vendor, product) a CEF header routes *line* to, else None: no header, or a
    module that sets CEF_HEADER_NAMES_DATASET = False and so keeps its own."""
    if not getattr(module, "CEF_HEADER_NAMES_DATASET", True):
        return None
    return cef_vendor_product(line)


def _s3_records(blob: bytes) -> List[Any]:
    """The CloudTrail records inside one gzipped {"Records":[...]} blob."""
    try:
        obj = json.loads(gzip.decompress(blob).decode("utf-8"))
    except Exception:
        try:
            obj = json.loads(blob.decode("utf-8"))
        except Exception:
            return []
    if isinstance(obj, dict) and "Records" in obj:
        return list(obj["Records"])
    return list(obj) if isinstance(obj, list) else [obj]


def to_cribl_records(payloads, module) -> List[Any]:
    """Native payloads (syslog lines, HTTP JSON strings, S3 blobs, Pub/Sub JSON, Windows
    event JSON, dicts) as Cribl records: dicts for JSON sources, str for text lines."""
    if not isinstance(payloads, list):
        payloads = [payloads]
    hook = getattr(module, "cribl_record", None)
    out: List[Any] = []
    for p in payloads:
        if p is None or p == "" or p == b"":
            continue
        if isinstance(p, (bytes, bytearray)):
            out.extend(_s3_records(bytes(p)))
            continue
        if callable(hook):
            p = hook(p)
            if p is None:
                continue
        if isinstance(p, str):
            s = p.strip()
            if s[:1] in "{[":
                try:
                    obj = json.loads(s)
                    out.extend(obj if isinstance(obj, list) else [obj])
                    continue
                except json.JSONDecodeError:
                    pass
            out.append(p.rstrip("\n"))
        else:
            out.append(p)
    return out


def group_records(records, module) -> Dict[GroupKey, List[Any]]:
    """{(src, integ, vendor, product): records} for *module*'s Cribl route, keeping
    insertion order. Dict records may name their own route (cribl_direct.ROUTE_KEY)."""
    src = getattr(module, "SOURCE_IDENTIFIER", None) or ""
    integ = getattr(module, "INTEGRATION_IDENTIFIER", None) or \
        f"logsim:{getattr(module, 'CONFIG_KEY', 'synthetic') or 'synthetic'}"
    generic = src == cribl_direct.GENERIC_UUID
    vendor = getattr(module, "XSIAM_VENDOR", None) if generic else None
    product = getattr(module, "XSIAM_PRODUCT", None) if generic else None
    groups: Dict[GroupKey, List[Any]] = {}
    dicts = [r for r in records if isinstance(r, dict)]
    for (s, i), recs in cribl_direct.split_routes(dicts, src, integ).items():
        groups.setdefault((s, i, vendor, product), []).extend(recs)
    for r in records:
        if isinstance(r, dict):
            continue
        r = str(r)
        v, p = (cef_route(r, module) or (vendor, product)) if generic else (None, None)
        groups.setdefault((src, integ, v, p), []).append(r)
    return groups
