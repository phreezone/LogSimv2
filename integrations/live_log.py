"""The logs being sent, for the dashboard's Log Viewer. Held in memory only, never written
to disk: the newest MAX_LINES, oldest dropped first."""
import gzip
import json
import re
import threading
import time
from collections import deque

from integrations import cribl_direct
from integrations.transport import cef_route

MAX_LINES = 20_000
MAX_CHARS = 32_000            # one log line shown at most this long

_lines: deque = deque(maxlen=MAX_LINES)      # (number, time, source, text, malicious, dataset), oldest first
_next = 1
_lock = threading.Lock()


_DATASETS = {uuid: dataset for uuid, dataset in cribl_direct.CATALOG.values() if dataset}
_PAN_TYPE = re.compile(r"__firewall_type=firewall\.(\w+)")


def _raw_name(vendor, product) -> str:
    """XSIAM's <vendor>_<product>_raw."""
    if not (vendor and product):
        return ""
    return re.sub(r"[^a-z0-9]+", "_", f"{vendor} {product}".lower()).strip("_") + "_raw"


def dataset_for_source(source_identifier: str) -> str:
    return _DATASETS.get(source_identifier, "")


def dataset_of(log, module) -> str:
    """The XSIAM dataset one log is bound for, or "" when unknown: its own Cribl route, else
    its CEF header (see
    transport.cef_route; PAN: its firewall type), else the module's source."""
    if isinstance(log, dict):
        route = log.get(cribl_direct.ROUTE_KEY)
        if route and route[0] in _DATASETS:
            return _DATASETS[route[0]]
    elif isinstance(log, str):
        pan = _PAN_TYPE.search(log)
        if pan:
            return f"panw_ngfw_{pan.group(1)}_raw"
        cef = cef_route(log, module)
        if cef:
            return _raw_name(*cef)
    source = getattr(module, "SOURCE_IDENTIFIER", None)
    return (_DATASETS.get(source) or getattr(module, "DATASET", None)
            or _raw_name(getattr(module, "XSIAM_VENDOR", None), getattr(module, "XSIAM_PRODUCT", None)))


def _logs(payload):
    """The single logs in *payload* (a line, dict, list, or gzipped CloudTrail blob)."""
    if isinstance(payload, list):
        for item in payload:
            yield from _logs(item)
        return
    if isinstance(payload, (bytes, bytearray)):
        data = bytes(payload)
        try:
            if data[:2] == b"\x1f\x8b":
                data = gzip.decompress(data)
            doc = json.loads(data)
        except (OSError, EOFError, ValueError):
            yield data.decode("utf-8", "replace")
            return
        records = doc.get("Records") if isinstance(doc, dict) else None
        yield from _logs(records if isinstance(records, list) else doc)
        return
    if payload:
        yield payload


def _text(log) -> str:
    if isinstance(log, str):
        return log
    if isinstance(log, dict) and cribl_direct.ROUTE_KEY in log:
        log = {k: v for k, v in log.items() if k != cribl_direct.ROUTE_KEY}   # not sent
    return json.dumps(log, default=str)


def record(source: str, payload, malicious: bool = False, module=None, dataset: str = "") -> None:
    global _next
    now = time.time()
    try:
        rows = [(_text(log)[:MAX_CHARS], dataset or dataset_of(log, module)) for log in _logs(payload)]
    except Exception:            # viewing only: never break a send
        return
    with _lock:
        for text, target in rows:
            _lines.append((_next, now, source, text, malicious, target))
            _next += 1


def read(after: int = 0, limit: int = 2000) -> dict:
    """Lines numbered above *after*, oldest first. When more than *limit* are waiting the
    newest are returned and "skipped" counts the rest."""
    with _lock:
        last = _next - 1
        if after > last:         # the viewer's numbers are from before a restart
            after = 0
        waiting = []
        for line in reversed(_lines):
            if line[0] <= after:
                break
            waiting.append(line)
    shown = waiting[:limit]
    return {"last": last, "skipped": len(waiting) - len(shown),
            "lines": [{"n": n, "t": t, "source": s, "log": text, "malicious": bad, "dataset": target}
                      for n, t, s, text, bad, target in reversed(shown)]}


def clear() -> None:
    with _lock:
        _lines.clear()
