"""One record of what the simulated scans found, shared by every scanner LogSim plays.

state/vuln.db (SQLite, part of Python) holds each device's LAST SCAN: when it was, and each CVE
with the day it was first found and the day it was found fixed. A device is scanned once and the
result kept here; the import API (Greenbone) and the Rapid7 and Tenable servers all report from it. So they agree
on what is open, and a patch shows up in both, whatever the CVE lists did in between.

It also keeps the device as it was at that scan, so a report never has to work it out again, and which
devices each simulated console has taken on (members).

scope is "live" or "preview": a previewed scan was never reported to XSIAM and must not count.
"""
import contextlib
import gzip
import json
import os
import sqlite3
import time

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "state", "vuln.db")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (scope TEXT, device TEXT, at REAL, by TEXT, PRIMARY KEY (scope, device));
CREATE TABLE IF NOT EXISTS findings (scope TEXT, device TEXT, cve TEXT, first_found TEXT, last_found TEXT,
    fixed_on TEXT, detail TEXT, PRIMARY KEY (scope, device, cve));
CREATE TABLE IF NOT EXISTS scanned (scope TEXT, device TEXT, at REAL, info TEXT, PRIMARY KEY (scope, device));
CREATE TABLE IF NOT EXISTS members (tool TEXT, device TEXT, kind TEXT, joined REAL, PRIMARY KEY (tool, device));
CREATE TABLE IF NOT EXISTS real_assets (device TEXT PRIMARY KEY, info TEXT, synced REAL);
"""


@contextlib.contextmanager
def _open():
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    db = sqlite3.connect(PATH, timeout=30, isolation_level=None)
    try:
        db.executescript(_SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        try:
            _take_over_files(db)
            yield db
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
    finally:
        db.close()


def _take_over_files(db):
    """Once per scope: the history kept in state/vuln_open_<scope>.json.gz before this file existed."""
    for scope in ("live", "preview"):
        old = os.path.join(os.path.dirname(PATH), f"vuln_open_{scope}.json.gz")
        if not os.path.exists(old) or db.execute("SELECT 1 FROM scans WHERE scope = ? LIMIT 1", (scope,)).fetchone():
            continue
        with gzip.open(old, "rt", encoding="utf-8") as fh:
            seen = json.load(fh)
        at = os.path.getmtime(old)
        day = _day(at)
        db.executemany("INSERT INTO scans VALUES (?, ?, ?, 'import')", [(scope, d, at) for d in seen])
        db.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                       [(scope, d, cve, first, day) for d, cves in seen.items() for cve, first in cves.items()])


def _day(at):
    return time.strftime("%Y-%m-%d", time.gmtime(at))


def last_scan(scope, device):
    """{"at", "by"} of a device's last scan, or None."""
    with _open() as db:
        r = db.execute("SELECT at, by FROM scans WHERE scope = ? AND device = ?", (scope, device)).fetchone()
    return {"at": r[0], "by": r[1]} if r else None


def last_scans(scope):
    """{device: {"at", "by", "info"}} of every device's last scan. info is the device as it was then, or
    None when the scan was stored without it."""
    with _open() as db:
        rows = db.execute("SELECT s.device, s.at, s.by, i.info FROM scans s LEFT JOIN scanned i "
                          "ON i.scope = s.scope AND i.device = s.device AND i.at = s.at WHERE s.scope = ?", (scope,)).fetchall()
    return {d: {"at": at, "by": by, "info": json.loads(i) if i else None} for d, at, by, i in rows}


def save_scanned(scope, devices):
    """devices: {device: (time of its last scan, what it was then)}"""
    with _open() as db:
        db.executemany("INSERT OR REPLACE INTO scanned VALUES (?, ?, ?, ?)",
                       [(scope, d, at, json.dumps(i, default=str)) for d, (at, i) in devices.items()])


def open_findings(scope, device):
    """{cve: {"first_found", "detail"}} as of the last scan. detail is None for what was scanned
    before this file existed."""
    with _open() as db:
        rows = db.execute("SELECT cve, first_found, detail FROM findings WHERE scope = ? AND device = ? "
                          "AND fixed_on IS NULL", (scope, device)).fetchall()
    return {c: {"first_found": f, "detail": json.loads(d) if d else None} for c, f, d in rows}


def devices(scope):
    with _open() as db:
        return {r[0] for r in db.execute("SELECT device FROM scans WHERE scope = ?", (scope,))}


def save_scans(scope, results, at, by):
    """Store scans made at `at`: {device: {cve: detail}}. Returns {device: {"first": bool, "found":
    [cve], "fixed": [(cve, day first found)]}}. A device already scanned later than that is left alone."""
    day, out = _day(at), {}
    with _open() as db:
        for device, now in results.items():
            last = db.execute("SELECT at FROM scans WHERE scope = ? AND device = ?", (scope, device)).fetchone()
            if last and last[0] > at:
                continue
            was = dict(db.execute("SELECT cve, first_found FROM findings WHERE scope = ? AND device = ? "
                                  "AND fixed_on IS NULL", (scope, device)))
            gone = sorted(set(was) - set(now))
            out[device] = {"first": last is None, "found": sorted(set(now) - set(was)), "fixed": [(c, was[c]) for c in gone]}
            db.executemany("UPDATE findings SET fixed_on = ? WHERE scope = ? AND device = ? AND cve = ?",
                           [(day, scope, device, c) for c in gone])
            db.executemany("INSERT OR REPLACE INTO findings VALUES (?, ?, ?, ?, ?, NULL, ?)",
                           [(scope, device, c, was.get(c, day), day, json.dumps(d)) for c, d in now.items()])
            db.execute("INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?)", (scope, device, at, by))
    return out


# ── Which devices a simulated console looks after ───────────────────────────
def members(tool):
    """{device: (kind, when it joined)}"""
    with _open() as db:
        return {d: (k, j) for d, k, j in db.execute("SELECT device, kind, joined FROM members WHERE tool = ?", (tool,))}


def add_members(tool, devices, at):
    """devices: {device: kind}. One that is a member already stays as it is."""
    with _open() as db:
        db.executemany("INSERT OR IGNORE INTO members VALUES (?, ?, ?, ?)", [(tool, d, k, at) for d, k in devices.items()])


# ── Real assets, copied from XSIAM (integrations/real_assets.py) ─────────────
def real_assets():
    """{XSIAM asset id: {..., "findings": [...], "synced": time}}"""
    with _open() as db:
        return {d: dict(json.loads(i), synced=s) for d, i, s in db.execute("SELECT device, info, synced FROM real_assets")}


def save_real_asset(device, info):
    with _open() as db:
        db.execute("INSERT OR REPLACE INTO real_assets VALUES (?, ?, ?)", (device, json.dumps(info), time.time()))
