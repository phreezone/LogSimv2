"""Fired-threat notifications, so every way a threat goes out reaches the dashboard storyboard.

The module loop and on-demand fire count their threats themselves (dashboard ModuleState.
record_log). Everything else announces a fired threat here:

  scenarios    log_simulator.process_and_send emits each send made inside scenario_run()
  campaigns    the Identity Threat Campaigns module self-sends, so it emits after each launch
  Bad User     the dashboard's Bad User loop records its own fires

The dashboard registers one listener (set_listener); with none registered (the CLI) emit is a
no-op. A listener must not raise into a sender; emit swallows its errors.
"""
from __future__ import annotations

import contextlib
import contextvars
import threading
import time

_listener = None
# Inside a scenario run: {(module name, threat): last emit time}. One scenario step often
# sends a burst line by line; it is one fired threat, so repeats within _COALESCE_S collapse.
_scenario: contextvars.ContextVar[dict | None] = contextvars.ContextVar("scenario_run",
                                                                       default=None)
_COALESCE_S = 1.0
_lock = threading.Lock()


def set_listener(fn) -> None:
    """fn(module, threat, sample) is called once per fired threat."""
    global _listener
    _listener = fn


def emit(module, threat: str | None, sample=None) -> None:
    if not threat or _listener is None:
        return
    try:
        _listener(module, threat, sample)
    except Exception as exc:   # bookkeeping only: never break a send
        print(f"[threat-events] listener failed: {type(exc).__name__}: {exc}")


@contextlib.contextmanager
def scenario_run():
    """Mark the sends made in this context (this thread) as a scenario's threats."""
    token = _scenario.set({})
    try:
        yield
    finally:
        _scenario.reset(token)


def scenario_send(module, threat: str | None, sample=None) -> None:
    """Called for every process_and_send: emits only inside scenario_run()."""
    seen = _scenario.get()
    if seen is None or not threat:
        return
    key = (getattr(module, "NAME", "?"), threat)
    now = time.monotonic()
    with _lock:
        if now - seen.get(key, -_COALESCE_S) < _COALESCE_S:
            seen[key] = now
            return
        seen[key] = now
    emit(module, threat, sample)
