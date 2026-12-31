"""Fired-threat history for the dashboard storyboard.

Every threat a module fires is recorded with its time, module, threat key and ATT&CK
technique IDs. The storyboard reads it three ways: per technique (count and last seen, for the
tiles), per module over a window of 15 minutes to 24 hours (the event lanes), and the last raw
log line per threat (the sample event panel).

History covers the last 24 hours. It lives in memory and is appended to state/events.jsonl, so
a restart keeps it. The file is compacted every 10 minutes to the last 24 hours, and both the
memory and the file are capped at MAX_EVENTS, so a long Insane run cannot fill the disk: past
the cap the oldest events go first. Samples are kept in state/samples.json.

Recording is cheap and never touches the disk: record() appends to memory and a write buffer,
and flush() (called once a second by the dashboard's scheduler thread) writes the buffer out.
"""

from __future__ import annotations

import gzip
import json
import os
import threading
import time
from collections import Counter, deque

RETAIN_S = 24 * 3600
MAX_EVENTS = 200_000
SAMPLE_MAX_CHARS = 4000
COMPACT_EVERY_S = 600
UNMAPPED = "unmapped"


def _unpack(data: bytes):
    """A gzip payload (AWS sends CloudTrail as gzipped S3-style files) becomes the events
    inside it: the first CloudTrail record, or the whole JSON document. Anything else is text."""
    if data[:2] != b"\x1f\x8b":
        return data.decode("utf-8", "replace")
    try:
        data = gzip.decompress(data)
    except (OSError, EOFError):
        return "(compressed payload that could not be unpacked)"
    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except ValueError:
        return text
    records = doc.get("Records") if isinstance(doc, dict) else None
    if isinstance(records, list) and records:
        first = json.dumps(records[0], indent=2, default=str)
        more = len(records) - 1
        return first + (f"\n… and {more} more record{'s' if more != 1 else ''} in this file"
                        if more else "")
    return doc


def _garbled(text) -> bool:
    """A sample saved before gzip payloads were unpacked: gzip bytes read as UTF-8."""
    return isinstance(text, str) and text.startswith("\x1f\ufffd")


def _as_text(log) -> str:
    if isinstance(log, (bytes, bytearray)):
        log = _unpack(bytes(log))
    if not isinstance(log, str):
        try:
            log = json.dumps(log, indent=2, default=str)
        except Exception:
            log = str(log)
    return log if len(log) <= SAMPLE_MAX_CHARS else log[:SAMPLE_MAX_CHARS] + "\n… (cut)"


class EventHistory:
    def __init__(self, path: str, samples_path: str, retain_s: int = RETAIN_S,
                 max_events: int = MAX_EVENTS):
        self.path = path
        self.samples_path = samples_path
        self.retain_s = retain_s
        self.max_events = max_events
        self._lock = threading.Lock()
        # (t, module name, threat key, (technique ids...)), oldest first
        self._events: deque = deque(maxlen=max_events)
        self._pending: list[str] = []
        # "module\x1fthreat" -> {"t", "module", "threat", "techniques", "text"}
        self._samples: dict[str, dict] = {}
        self._samples_dirty = False
        self._last_compact = time.time()

    # ── recording ────────────────────────────────────────────────────────────────────────
    def record(self, module: str, threat: str, techniques, log=None, t: float | None = None):
        t = time.time() if t is None else t
        tech = tuple(techniques or ())
        with self._lock:
            self._events.append((t, module, threat, tech))
            self._pending.append(json.dumps({"t": round(t, 3), "m": module, "k": threat,
                                             "x": list(tech)}, separators=(",", ":")))
            if log is not None:
                self._samples[f"{module}\x1f{threat}"] = {
                    "t": t, "module": module, "threat": threat, "techniques": list(tech),
                    "text": _as_text(log)}
                self._samples_dirty = True

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._pending.clear()
            self._samples.clear()
            self._samples_dirty = True
        try:
            if os.path.exists(self.path):
                os.remove(self.path)
        except OSError:
            pass
        self.flush(force_samples=True)

    # ── persistence ──────────────────────────────────────────────────────────────────────
    def flush(self, force_samples: bool = False) -> None:
        with self._lock:
            lines, self._pending = self._pending, []
            samples = dict(self._samples) if (self._samples_dirty or force_samples) else None
            self._samples_dirty = False
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            if lines:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
            if samples is not None:
                tmp = self.samples_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(list(samples.values()), f)
                os.replace(tmp, self.samples_path)
        except OSError as exc:
            print(f"[event-history] write failed: {exc}")
        if time.time() - self._last_compact >= COMPACT_EVERY_S:
            self.compact()

    def compact(self) -> None:
        """Rewrite the file with only the retained events."""
        self._last_compact = time.time()
        cutoff = time.time() - self.retain_s
        with self._lock:
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()
            keep = [json.dumps({"t": round(e[0], 3), "m": e[1], "k": e[2], "x": list(e[3])},
                               separators=(",", ":")) for e in self._events]
            self._pending.clear()
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                if keep:
                    f.write("\n".join(keep) + "\n")
            os.replace(tmp, self.path)
        except OSError as exc:
            print(f"[event-history] compact failed: {exc}")

    def load(self, canonical=None) -> None:
        """Read the retained history. `canonical` maps a stored technique ID to its current
        one, so events kept across an ATT&CK upgrade land on the current tiles."""
        canon = canonical or (lambda t: t)
        cutoff = time.time() - self.retain_s
        events = []
        try:
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                        if e["t"] >= cutoff:
                            events.append((e["t"], e["m"], e["k"],
                                           tuple(dict.fromkeys(canon(x) for x in e.get("x") or ()))))
                    except (ValueError, KeyError, TypeError):
                        continue
        except OSError:
            pass
        samples = {}
        try:
            with open(self.samples_path, encoding="utf-8") as f:
                for s in json.load(f):
                    if _garbled(s.get("text")):
                        continue
                    s["techniques"] = list(dict.fromkeys(canon(x) for x in s.get("techniques") or ()))
                    samples[f"{s['module']}\x1f{s['threat']}"] = s
        except (OSError, ValueError, KeyError, TypeError):
            pass
        events.sort(key=lambda e: e[0])
        with self._lock:
            self._events.clear()
            self._events.extend(events[-self.max_events:])
            self._samples = samples

    # ── queries ──────────────────────────────────────────────────────────────────────────
    def _since(self, since: float) -> list[tuple]:
        with self._lock:
            evs = self._events
            if not evs or evs[-1][0] < since:
                return []
            # Events are appended in time order: walk back from the newest.
            out = []
            for e in reversed(evs):
                if e[0] < since:
                    break
                out.append(e)
        out.reverse()
        return out

    def technique_stats(self, window_s: float, now: float | None = None) -> dict[str, dict]:
        """{technique id or "unmapped": {"count", "count_window", "last_seen", "sources",
        "threats"}} over the retained history. count_window counts the last window_s seconds."""
        now = time.time() if now is None else now
        win_start = now - window_s
        stats: dict[str, dict] = {}
        for t, module, threat, tech in self._since(now - self.retain_s):
            for tid in (tech or (UNMAPPED,)):
                s = stats.get(tid)
                if s is None:
                    s = stats[tid] = {"count": 0, "count_window": 0, "last_seen": 0.0,
                                      "sources": Counter(), "threats": Counter()}
                s["count"] += 1
                if t >= win_start:
                    s["count_window"] += 1
                if t > s["last_seen"]:
                    s["last_seen"] = t
                s["sources"][module] += 1
                s["threats"][(module, threat)] += 1
        return stats

    def first_fired(self, technique: str, now: float | None = None) -> dict:
        """{(module, threat): earliest time} among retained events tagged with `technique`."""
        now = time.time() if now is None else now
        out: dict = {}
        for t, module, threat, tech in self._since(now - self.retain_s):
            if technique in (tech or (UNMAPPED,)):
                out.setdefault((module, threat), t)
        return out

    def lanes(self, window_s: float, buckets: int, limit: int, now: float | None = None) -> dict:
        """Events of the last window_s seconds for the lanes: per-module counts in `buckets`
        equal slices (oldest first), the newest `limit` events, and whether that list is cut."""
        now = time.time() if now is None else now
        start = now - window_s
        width = window_s / buckets
        evs = self._since(start)
        per_module: dict[str, list[int]] = {}
        totals = [0] * buckets
        for t, module, _threat, _tech in evs:
            i = min(buckets - 1, max(0, int((t - start) / width)))
            row = per_module.get(module)
            if row is None:
                row = per_module[module] = [0] * buckets
            row[i] += 1
            totals[i] += 1
        shown = evs[-limit:] if limit else []
        return {
            "window": window_s, "now": now, "start": start, "buckets": buckets,
            "bucket_seconds": width, "total": len(evs), "totals": totals,
            "lanes": [{"module": m, "counts": c, "total": sum(c)}
                      for m, c in sorted(per_module.items(), key=lambda kv: -sum(kv[1]))],
            "events": [{"t": t, "module": m, "threat": k, "techniques": list(x)}
                       for t, m, k, x in shown],
            "truncated": len(evs) > len(shown),
        }

    def sample_for(self, technique: str) -> dict | None:
        """The newest raw log line among threats tagged with `technique`."""
        with self._lock:
            best = None
            for s in self._samples.values():
                tech = s.get("techniques") or [UNMAPPED]
                if technique in tech and (best is None or s["t"] > best["t"]):
                    best = s
            return dict(best) if best else None

    def __len__(self) -> int:
        return len(self._events)
