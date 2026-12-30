"""Live CVE feed for the vulnerability scanner module (modules/vuln_scanner.py).

The scanner never ships a fixed list of findings. It asks this module which CVEs affect an
installed product version today, and the answer comes from two public feeds:

  NVD CVE API 2.0   the CVEs of every product here, all severities, with affected version ranges,
                    the fixed version, CVSS, and whether a public exploit is referenced
  CISA KEV          CVEs known to be used in real attacks, the date each was added, and whether
                    ransomware groups use it

start_daily_sync() is called when LogSim starts and keeps its own time: once a day, for as long
as the process runs and whether or not the scanner module is running, it asks NVD only for the
CVEs added or changed since the last sync, and applies those. If LogSim was off for a week, the
next sync covers that week. Nobody has to restart anything.

The result is kept in state/vuln_feed.json.gz. A failed download keeps the previous data and is
retried within the hour; a machine with no internet access uses the seed shipped in
modules/vuln_feed_seed.json.gz. So the feed can be stale but never empty; status() says how old.

A sync request carries only dates; a full load carries a product's CPE name. Nothing about the
estate, tenant or user is sent. NVD_API_KEY is optional: a daily sync is a handful of requests.

This product uses the NVD API but is not endorsed or certified by the NVD.

    python modules/vuln_feed.py             sync now if one is due
    python modules/vuln_feed.py --status    show the last sync and the size of each product's list
    python modules/vuln_feed.py --seed      read everything again and rewrite the offline seed
"""
import datetime as dt
import functools
import gzip
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(os.path.dirname(_HERE), "state", "vuln_feed.json.gz")
SEED = os.path.join(_HERE, "vuln_feed_seed.json.gz")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
YEAR_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_UA = {"User-Agent": "vuln-feed/1.0", "Accept": "application/json"}

TIMER_THREAD = "vuln-feed-daily"
_NVD_WINDOW_DAYS = 110      # NVD answers for at most 120 days of changes at a time
_TIME = "%Y-%m-%dT%H:%M:%S.000Z"

# Oldest publication date kept. Machines here were last patched in 2008 at the earliest, and
# nobody runs a browser or a Mac from before 2019.
_SINCE = "2008-01-01"
_SINCE_FOR = {k: "2019-01-01" for k in ("chrome", "firefox", "macos", "acrobat_reader", "office_365")}
# The kernel gets thousands of CVEs a year, most in drivers a server never loads. This share is
# kept, the same ones every time, plus every exploited or critical one.
_SHARE_FOR = {"linux_kernel": 0.10}

# key -> CPE prefix. `key` is what the scanner's device profiles name.
PRODUCTS = {
    # Operating systems
    "windows_10_22h2":        "o:microsoft:windows_10_22h2",
    "windows_7":              "o:microsoft:windows_7",
    "windows_xp":             "o:microsoft:windows_xp",
    "windows_server_2003":    "o:microsoft:windows_server_2003",
    "windows_server_2008_r2": "o:microsoft:windows_server_2008:r2",
    "windows_server_2012_r2": "o:microsoft:windows_server_2012:r2",
    "windows_server_2016":    "o:microsoft:windows_server_2016",
    "windows_server_2019":    "o:microsoft:windows_server_2019",
    "windows_server_2022":    "o:microsoft:windows_server_2022",
    "windows_server_2025":    "o:microsoft:windows_server_2025",
    "macos":                  "o:apple:macos",
    "linux_kernel":           "o:linux:linux_kernel",
    "esxi":                   "o:vmware:esxi",
    # Linux packages
    "openssh":                "a:openbsd:openssh",
    "openssl":                "a:openssl:openssl",
    "sudo":                   "a:sudo_project:sudo",
    "polkit":                 "a:polkit_project:polkit",
    "glibc":                  "a:gnu:glibc",
    # Web and application servers
    "apache_httpd":           "a:apache:http_server",
    "nginx":                  "a:f5:nginx",
    "php":                    "a:php:php",
    "tomcat":                 "a:apache:tomcat",
    "log4j":                  "a:apache:log4j",
    "struts":                 "a:apache:struts",
    "spring_framework":       "a:vmware:spring_framework",
    "weblogic":               "a:oracle:weblogic_server",
    "jenkins":                "a:jenkins:jenkins",
    "bitbucket":              "a:atlassian:bitbucket_data_center",
    "teamcity":               "a:jetbrains:teamcity",
    "grafana":                "a:grafana:grafana",
    "activemq":               "a:apache:activemq",
    # Databases
    "sql_server_2012":        "a:microsoft:sql_server:2012",
    "sql_server_2016":        "a:microsoft:sql_server_2016",
    "sql_server_2019":        "a:microsoft:sql_server_2019",
    "sql_server_2022":        "a:microsoft:sql_server_2022",
    "postgresql":             "a:postgresql:postgresql",
    "mysql":                  "a:oracle:mysql",
    "oracle_database":        "a:oracle:database_server",
    "mongodb":                "a:mongodb:mongodb",
    "redis":                  "a:redis:redis",
    "elasticsearch":          "a:elastic:elasticsearch",
    # Microsoft and infrastructure servers
    "exchange_2019":          "a:microsoft:exchange_server:2019",
    "sharepoint_2019":        "a:microsoft:sharepoint_server:2019",
    "vcenter":                "a:vmware:vcenter_server",
    "veeam":                  "a:veeam:veeam_backup_\\&_replication",
    # Desktop software
    "chrome":                 "a:google:chrome",
    "firefox":                "a:mozilla:firefox",
    "acrobat_reader":         "a:adobe:acrobat_reader_dc",
    "office_365":             "a:microsoft:365_apps",
    "seven_zip":              "a:7-zip:7-zip",
    "winrar":                 "a:rarlab:winrar",
    "zoom":                   "a:zoom:workplace_desktop",
    # IoT and office equipment
    "axis_os":                "o:axis:axis_os",
    "hikvision_camera":       "o:hikvision:ds-2cd2143g2-iu_firmware",
    "hp_laserjet":            "o:hp:futuresmart_5",
    "cisco_ip_phone":         "o:cisco:ip_phone_8841_firmware",
    "poly_studio":            "o:poly:studio_x50_firmware",
    "apc_nmc":                "o:schneider-electric:network_management_card_2_firmware",
    "niagara":                "a:tridium:niagara",
    "door_controller":        "o:carrier:lenels2_lnl-x2220_firmware",
}


def windows_11_release(on, lag_days=0):
    """The Windows 11 release a machine runs on date `on`, for a fleet that adopts each
    autumn's release `lag_days` after it ships ("windows_11_25h2"). Computed, not listed, so
    the fleet moves to releases that do not exist yet."""
    d = on - dt.timedelta(days=lag_days)
    year = d.year if (d.month, d.day) >= (10, 1) else d.year - 1
    return f"windows_11_{max(year, 2024) % 100}h2"


def macos_release(on, lag_days=0):
    """The macOS major version a Mac runs on date `on`, adopting each autumn's release
    `lag_days` after it ships: 14 (2023), 15 (2024), then the year after release (26, 27, ...)."""
    d = on - dt.timedelta(days=lag_days)
    year = d.year if (d.month, d.day) >= (9, 20) else d.year - 1
    return str(year - 1999 if year >= 2025 else max(year, 2023) - 2009)


def _cycles(start, on):
    """Two-week release cycles from `start` to `on`, leaving out the pause over the year's end."""
    days = (on - start).days
    for year in range(start.year, on.year + 1):
        a, b = dt.date(year, 12, 15), dt.date(year + 1, 1, 5)
        days -= max(0, (min(on, b) - max(start, a)).days)
    return max(0, days) // 14


def scheduled_release(key, on):
    """The version the vendor's release calendar gives for a date, or None. It fills in where the
    CVE data has nothing newer: Firefox entries skip releases, and a feed that is no longer
    updated knows none."""
    if key == "chrome" and on >= dt.date(2026, 9, 8):
        return f"{153 + _cycles(dt.date(2026, 9, 8), on)}.0.0.0"
    if key == "firefox" and on >= dt.date(2026, 9, 1):
        return f"{155 + _cycles(dt.date(2026, 9, 1), on)}.0"
    return None


def _macos_minor(on):
    """The usual point release of the year's macOS by month: .0 in September to .6 in July."""
    return {9: 0, 10: 0, 11: 1, 12: 2, 1: 3, 2: 3, 3: 4, 4: 4, 5: 5, 6: 5, 7: 6, 8: 6}[on.month]


def product(key):
    """CPE prefix for a product key, including computed Windows 11 releases."""
    if key in PRODUCTS:
        return PRODUCTS[key]
    if re.fullmatch(r"windows_11_\d\dh2", key):
        return f"o:microsoft:{key}"
    raise KeyError(key)


# ── Store ────────────────────────────────────────────────────────────────────
# {"synced_to": time all changes are applied up to, "kev": {id: [date added, ransomware]},
#  "cves": {id: {pub, cvss, poc, text}}, "products": {key: {id: ranges}}, "arrived": {day: [ids]}}
_lock = threading.RLock()
_data = None
_data_mtime = 0
_generation = 0             # bumped on every change, so cached answers are dropped
last_error = None


def _read(path):
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d.get("products"), dict) and isinstance(d.get("cves"), dict) else None
    except (OSError, EOFError, ValueError, AttributeError):
        return None


def _mtime():
    try:
        return os.path.getmtime(CACHE)
    except OSError:
        return 0


def _load():
    """The cache, or the seed if that is newer. Read again when another LogSim process (the
    dashboard, the command line) has synced since."""
    global _data, _data_mtime, _generation
    with _lock:
        m = _mtime()
        if _data is None or m != _data_mtime:
            found = [d for d in (_read(CACHE) if m else None, _data, _read(SEED) if _data is None else None) if d]
            _data = max(found, key=lambda d: d["synced_to"], default=None) or {
                "synced_to": 0, "kev": {}, "cves": {}, "products": {}, "arrived": {}}
            _data_mtime = m
            _generation += 1
        return _data


def _changed():
    global _generation
    with _lock:
        _generation += 1


def _save(path=None):
    global _data_mtime
    path = path or CACHE
    with _lock:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        # mtime=0 keeps the seed's bytes the same when its content is.
        with open(tmp, "wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as fh:
            fh.write(json.dumps(_data, separators=(",", ":"), sort_keys=True).encode())
        os.replace(tmp, path)
        if path == CACHE:
            _data_mtime = _mtime()


# ── Download ─────────────────────────────────────────────────────────────────
def _get(url, headers=None, timeout=25):
    req = urllib.request.Request(url, headers={**_UA, "Accept-Encoding": "gzip", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
        while body[:2] == b"\x1f\x8b":
            body = gzip.decompress(body)
    return json.loads(body)


_turn, _next_turn = threading.Lock(), 0.0


def _wait_turn(pause):
    """Space request starts, over all threads: NVD allows 5 in 30 s, or 50 with a key."""
    global _next_turn
    with _turn:
        wait = _next_turn - time.time()
        if wait > 0:
            time.sleep(min(wait, pause))
        _next_turn = time.time() + pause


def _nvd(query):
    """Each page of an NVD query as a list of CVE records."""
    key = os.getenv("NVD_API_KEY")
    pause, start = (0.7 if key else 6.2), 0
    while True:
        for attempt in range(3):
            _wait_turn(pause)
            try:
                d = _get(f"{NVD_URL}?{query}&resultsPerPage=2000&startIndex={start}",
                         {"apiKey": key} if key else None, timeout=60)
                break
            except urllib.error.HTTPError as e:
                # NVD answers 403, 429 or 503 when the caller is going too fast.
                if e.code not in (403, 429, 503) or attempt == 2:
                    raise
                time.sleep(15 * (attempt + 1))
            except (TimeoutError, urllib.error.URLError):    # a stalled connection; a read is safe to repeat
                if attempt == 2:
                    raise
        yield [v["cve"] for v in d.get("vulnerabilities", [])]
        start += d.get("resultsPerPage", 0)
        if not d.get("resultsPerPage") or start >= d.get("totalResults", 0):
            return


def _score(cve):
    m = cve.get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if m.get(k):
            best = next((x for x in m[k] if x.get("type") == "Primary"), m[k][0])
            return float(best["cvssData"].get("baseScore") or 0)
    return 0.0


def _ranges(cve, cpe):
    """[[from, from_is_exclusive, to, to_is_exclusive]] for this product. An entry naming one
    version has from == to; one that names no version at all is [None, 0, None, 0]."""
    want, out = cpe.split(":"), []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = re.split(r"(?<!\\):", m.get("criteria", ""))[2:]
                if not m.get("vulnerable") or parts[:3] != want[:3]:
                    continue
                if len(want) > 3 and parts[3] != want[3]:     # "*" is another edition
                    continue
                lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
                if not lo and not hi and len(want) == 3 and parts[3] not in ("*", "-"):
                    lo = hi = parts[3]
                r = [lo, int("versionStartExcluding" in m), hi, int("versionEndExcluding" in m)]
                if r not in out:
                    out.append(r)
    return out


def share_of(cve_id, purpose):
    """A stable number in [0, 1) for a CVE, so a partial selection is the same CVEs every time."""
    h = hashlib.sha256(f"{purpose}|{cve_id}".encode()).digest()
    return int.from_bytes(h[:8], "big") / 2 ** 64


def _shorten(text, most=1000):
    """The description, ending with a whole sentence where a very long one has to stop."""
    text = " ".join(text.split())
    if len(text) <= most:
        return text
    end = max(text.rfind(". ", 0, most), text.rfind("; ", 0, most))
    return text[:end + 1] if end > most // 3 else text[:most].rsplit(" ", 1)[0] + " ..."


def _compact(cve):
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"pub": cve["published"][:10], "cvss": _score(cve), "text": _shorten(text),
            "poc": int(any("Exploit" in (r.get("tags") or []) for r in cve.get("references") or []))}


def _by_name(keys):
    """{(part, vendor, product): {key: CPE prefix}}, to find the products a CVE names quickly."""
    out = {}
    for key in keys:
        cpe = product(key)
        out.setdefault(tuple(cpe.split(":")[:3]), {})[key] = cpe
    return out


def _named(cve, by_name):
    """The products among `by_name` that a CVE names, as {key: CPE prefix}."""
    names = {tuple(re.split(r"(?<!\\):", m.get("criteria", ""))[2:5])
             for conf in cve.get("configurations") or [] for n in conf.get("nodes") or []
             for m in n.get("cpeMatch") or []}
    return {k: v for n in names for k, v in by_name.get(n, {}).items()}


def _apply(cve, keys):
    """Store one NVD record for the products in `keys` ({key: CPE prefix}): add it, update it, or
    drop it where it no longer applies. Returns True if it is a CVE no product had before."""
    cid, prods = cve["id"], _data["products"]
    known, kept = cid in _data["cves"], False
    row = None if cve.get("vulnStatus") == "Rejected" else _compact(cve)
    for key, cpe in keys.items():
        ranges = _ranges(cve, cpe) if row and row["pub"] >= _SINCE_FOR.get(key, _SINCE) else []
        if ranges and share_of(cid, "keep") >= _SHARE_FOR.get(key, 1):
            if row["cvss"] < 9 and cid not in _data["kev"]:
                ranges = []
        if ranges:
            prods.setdefault(key, {})[cid] = ranges
            kept = True
        else:
            prods.get(key, {}).pop(cid, None)
    if kept:
        if known and _data["cves"][cid].get("pick"):
            row["pick"] = 1
        _data["cves"][cid] = row
    elif known and not any(cid in p for p in prods.values()):
        del _data["cves"][cid]
    return kept and not known


def load_product(key):
    """Read one product's whole list from NVD: for a product that did not exist when the seed was
    made (next autumn's Windows 11)."""
    cpe = product(key)
    pages = list(_nvd(f"virtualMatchString={urllib.parse.quote('cpe:2.3:' + cpe)}&noRejected"))
    with _lock:
        _load()["products"].setdefault(key, {})
        for page in pages:
            for c in page:
                _apply(c, {key: cpe})
        _changed()
        return len(_data["products"][key])


def load_everything(keys, log=print):
    """Read the whole lists of `keys` from NVD's yearly files, then the changes since: for the seed.
    Far quicker than asking the API for one product after another."""
    global _data
    now = int(time.time())
    # The files are rewritten overnight when something in them changes; two days cover that.
    _data = {"synced_to": now - 2 * 86400, "kev": {}, "cves": {}, "products": {k: {} for k in keys}, "arrived": {}}
    globals()["_data_mtime"] = _mtime()
    refresh_kev()
    by_name = _by_name(keys)
    for year in range(2002, time.gmtime(now).tm_year + 1):
        for attempt in range(6):
            _wait_turn(6.2)
            try:
                records = _get(YEAR_URL.format(year), {"Accept": "*/*"}, timeout=120)["vulnerabilities"]
                break
            except (OSError, EOFError, ValueError):     # 503 when NVD wants the caller to slow down
                if attempt == 5:
                    raise
                time.sleep(20 * (attempt + 1))
        for v in records:
            found = _named(v["cve"], by_name)
            if found:
                _apply(v["cve"], found)
        log(f"{year}: {len(records)} records read, {len(_data['cves'])} CVEs kept so far")
    sync_changes(now)
    # Nothing in a seed is news.
    _data["arrived"] = {}
    for row in _data["cves"].values():
        row.pop("pick", None)
    _changed()


def refresh_kev():
    d = _get(KEV_URL)
    kev = {v["cveID"]: [v["dateAdded"], int(v.get("knownRansomwareCampaignUse") == "Known")]
           for v in d["vulnerabilities"]}
    if not kev:
        raise ValueError("empty KEV catalogue")
    with _lock:
        old, _load()["kev"] = _load()["kev"], kev
        _changed()
    return len(set(kev) - set(old))


def _pick(fresh, most=10, minor=3):
    """Mark some of a sync's new CVEs so that every scan reports them where they apply: the most
    severe, and a few minor ones. The mark is permanent, so they leave a device only when fixed."""
    rows = sorted(fresh, key=lambda i: (-_data["cves"][i]["cvss"], i))
    low = [i for i in rows[most:] if 0 < _data["cves"][i]["cvss"] < 7]
    for i in rows[:most] + low[-minor:]:
        _data["cves"][i]["pick"] = 1


def sync_changes(now=None):
    """Apply every CVE NVD added or changed since the last sync. Returns (records read, new CVEs
    for our products). A window counts only once all its pages are in, so a failure halfway is
    simply read again."""
    now = int(now or time.time())
    read, fresh = 0, []
    while True:
        start = _load()["synced_to"]
        if start >= now:
            return read, fresh
        end = min(now, start + _NVD_WINDOW_DAYS * 86400)
        stamp = [time.strftime(_TIME, time.gmtime(t)) for t in (start - 3600, end)]   # an hour's overlap
        pages = list(_nvd(f"lastModStartDate={stamp[0]}&lastModEndDate={stamp[1]}"))
        with _lock:
            _load()
            by_name = _by_name(_data["products"])
            for page in pages:
                for c in page:
                    read += 1
                    keys = _named(c, by_name)
                    if c["id"] in _data["cves"]:    # it may have stopped applying to something
                        keys.update({k: product(k) for k, p in _data["products"].items() if c["id"] in p})
                    if keys and _apply(c, keys):
                        fresh.append(c["id"])
            _data["synced_to"] = end
            _pick(fresh)
            if fresh:
                day = time.strftime("%Y-%m-%d", time.gmtime(end))
                arrived = _data.setdefault("arrived", {})
                arrived[day] = sorted(set(arrived.get(day, [])) | set(fresh))
                for old in sorted(arrived)[:-60]:
                    del arrived[old]
            _changed()


# ── Daily timer ──────────────────────────────────────────────────────────────
def _claim_sync():
    """One sync at a time across LogSim processes. A claim older than an hour is a dead one."""
    path = CACHE + ".lock"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        if time.time() - os.path.getmtime(path) > 3600:
            os.remove(path)
    except OSError:
        pass
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        return path
    except FileExistsError:
        return None


def due(hours=24, now=None):
    return _load()["synced_to"] <= (now or time.time()) - hours * 3600


def sync(hours=24, keys=(), log=print):
    """Sync if one is due. Never raises. Returns True unless it failed; what was read is kept."""
    global last_error
    if not _load()["synced_to"]:        # no seed: read each product's list instead of every change ever
        _data["synced_to"] = int(time.time()) - 86400 * 2
    missing = [k for k in keys if k not in _load()["products"]]
    if not due(hours) and not missing:
        return True
    claim = _claim_sync()
    if not claim:
        return True                     # another LogSim process is doing it
    try:
        if due(hours):
            days = (time.time() - _load()["synced_to"]) / 86400
            new_kev = refresh_kev()
            read, fresh = sync_changes()
            _save()
            log(f"[vuln-feed] {read} CVE changes in the last {days:.1f} days: {len(fresh)} new for our "
                f"products, {new_kev} newly known to be exploited")
        for key in missing:
            log(f"[vuln-feed] {key}: new product, {load_product(key)} CVEs")
            _save()
        last_error = None
        return True
    except Exception as exc:
        last_error = f"{type(exc).__name__}: {exc}"
        log(f"[vuln-feed] sync failed, keeping the previous list, next try within the hour: {last_error}")
        return False
    finally:
        try:
            os.remove(claim)
        except OSError:
            pass


def start_daily_sync(hours=24, keys=None, log=print, first_wait=30):
    """Start the timer: one thread per process, for as long as it runs. It looks at the clock every
    five minutes rather than sleeping a day, so a laptop that was asleep catches up on waking.
    `keys` is a function giving the products needed today. hours <= 0 turns it off."""
    if hours <= 0 or any(t.name == TIMER_THREAD for t in threading.enumerate()):
        return None

    def _loop():
        wait = first_wait               # let LogSim finish starting
        while True:
            time.sleep(wait)
            try:
                wait = 300 if sync(hours, keys() if keys else (), log) else 3000
            except Exception as exc:    # the timer must outlive any one bad day
                log(f"[vuln-feed] {type(exc).__name__}: {exc}")
                wait = 3000

    t = threading.Thread(target=_loop, daemon=True, name=TIMER_THREAD)
    t.start()
    return t


# ── Version matching ─────────────────────────────────────────────────────────
@functools.lru_cache(maxsize=200000)
def version_key(v):
    """A version as something comparable: digits as numbers, letters after them as text, so
    9.0.9 < 9.0.121 and 1.0.2k < 1.0.2u."""
    return tuple((1, int(p), "") if p.isdigit() else (0 if p in ("rc", "beta", "alpha") else 2, 0, p)
                 for p in re.findall(r"\d+|[a-z]+", str(v).lower()))


def _pad(a, b):
    n = max(len(a), len(b))
    return a + ((1, 0, ""),) * (n - len(a)), b + ((1, 0, ""),) * (n - len(b))


@functools.lru_cache(maxsize=500000)
def compare(a, b):
    x, y = _pad(version_key(a), version_key(b))
    return (x > y) - (x < y)


def in_range(version, r):
    lo, lo_ex, hi, hi_ex = r
    if lo and (compare(version, lo) < 0 or (lo_ex and compare(version, lo) == 0)):
        return False
    if hi and (compare(version, hi) > 0 or (hi_ex and compare(version, hi) == 0)):
        return False
    return True


def cves(key):
    """The product's CVEs, newest first. kev is the date CISA listed it as exploited ("" if not)."""
    with _lock:
        _load()
        return _cves(key, _generation)


@functools.lru_cache(maxsize=256)
def _cves(key, generation):
    kev, rows = _data["kev"], []
    for cid, ranges in _data["products"].get(key, {}).items():
        added, ransom = kev.get(cid, ("", 0))
        rows.append(dict(_data["cves"][cid], id=cid, ranges=ranges, kev=added, ransomware=ransom))
    return sorted(rows, key=lambda r: (r["pub"], r["id"]), reverse=True)


def _in_branch(version, branch):
    return not branch or str(version) == branch or str(version).startswith(branch + ".")


def known_exploited(cve):
    """On CISA's list, also when no product in the feed has the CVE any more."""
    with _lock:
        return cve in _load()["kev"]


def about(cve):
    """{"text", "pub", "cvss", "poc", "kev", "ransomware"} of one CVE, or None when it is not known."""
    with _lock:
        r = _load()["cves"].get(cve)
        kev, ransom = _data["kev"].get(cve, ("", 0))
        return dict(r, kev=kev, ransomware=ransom) if r else None


def rows():
    """{CVE id: {"cvss": score, "kev": date known to be exploited or ""}} for every product."""
    with _lock:
        d = _load()
        return {i: {"cvss": r["cvss"], "kev": (d["kev"].get(i) or [""])[0]} for i, r in d["cves"].items()}


def version_at(key, on, branch=None, floor=None):
    """See _version_at; answers are remembered until the feed changes."""
    _load()
    return _version_at(key, on, branch, floor, _generation)


@functools.lru_cache(maxsize=50000)
def _version_at(key, on, branch, floor, generation):
    """The newest version a machine patched on date `on` could be running: the highest fixed
    version published by then, within `branch` ("9.0"). `floor` is what it had before any."""
    best, day = floor, on.isoformat()
    for r in cves(key):
        if r["pub"] > day:
            continue
        for lo, _, hi, hi_ex in r["ranges"]:
            hi = hi.rstrip(".") if hi and hi[0].isdigit() else None     # "r28" is NGINX Plus
            if hi and not hi_ex and lo != hi:       # "up to and including": the fix is the next one
                hi, hi_ex = re.sub(r"\d+$", lambda m: str(int(m[0]) + 1), hi), 1
            if hi and hi_ex and _in_branch(hi, branch) and (best is None or compare(hi, best) > 0):
                best = hi
    late = {"chrome": 2, "firefox": 1}.get(key)
    planned = scheduled_release(key, on) if late else None
    if planned and int(planned.split(".")[0]) - int((best or "0").split(".")[0]) >= late:
        return planned
    if key == "macos" and branch and branch == macos_release(on):
        have = int((best.split(".") + ["0"])[1]) if best else -1
        if _macos_minor(on) - have >= 2 or not best:
            return f"{branch}.{_macos_minor(on)}"
    return best


def affecting(key, version, today, since=None):
    """See _affecting; answers are remembered until the feed changes."""
    _load()
    return _affecting(key, version, today, since, _generation)


@functools.lru_cache(maxsize=50000)
def _affecting(key, version, today, since, generation):
    """[(cve, fixed_version)] that hit `version` of a product as of `today`. With `since`, only
    CVEs published after that date count: distribution packages keep their upstream version
    number while fixes are backported, so the patch date decides, not the version. A CVE whose
    entry names no version is likewise decided by date."""
    out, day, cut = [], today.isoformat(), since.isoformat() if since else ""
    for r in cves(key):
        if r["pub"] > day:
            continue
        hit = None
        for rng in r["ranges"]:
            unversioned = rng[0] is None and rng[2] is None
            if (unversioned or since) and r["pub"] <= cut:
                continue
            if unversioned or version is None or in_range(version, rng):
                hit = rng
                break
        if hit:
            out.append((r, hit[2] if hit[3] else None))
    return out


def arrived_since(day):
    """CVE ids the daily sync has added on or after `day` ("2026-12-24")."""
    return {i for d, ids in _load().get("arrived", {}).items() if d >= day for i in ids}


def news_since(day):
    """What the daily sync brought since `day`: new CVEs, and CVEs newly known to be exploited."""
    return arrived_since(day) | {i for i, (added, _) in _load()["kev"].items() if added >= day}


def status():
    d = _load()
    return {"synced_to": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["synced_to"])),
            "products": len(d["products"]), "cves": len(d["cves"]),
            "newest_cve": max((c["pub"] for c in d["cves"].values()), default=None),
            "known_exploited": len(d["kev"]), "arrived": {k: len(v) for k, v in d.get("arrived", {}).items()},
            "last_error": last_error}


def _main():
    global _data
    import argparse
    ap = argparse.ArgumentParser(description="Sync the scanner's CVE feed from NVD and CISA KEV.")
    ap.add_argument("--seed", action="store_true", help="read everything again and rewrite the seed")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()
    today = dt.date.today()
    keys = list(PRODUCTS) + sorted({windows_11_release(today, d) for d in (0, 60, 330, 600)})
    say = functools.partial(print, flush=True)
    if a.status:
        print(json.dumps(status(), indent=1))
        for k in keys:
            rows = cves(k)
            print(f"{k:26} {len(rows):5} CVEs, {sum(1 for r in rows if r['kev']):3} exploited, newest "
                  f"{rows[0]['pub'] if rows else '-'}")
    elif a.seed:
        load_everything(keys, say)
        _save(SEED)
    else:
        sync(24, keys, say)


if __name__ == "__main__":
    _main()
