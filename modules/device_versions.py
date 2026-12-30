"""Which OS and browser version each device runs today, for every log module.

One answer per device, worked out from the date, so nothing here needs a yearly edit:

  * versions come from the CVE feed's release history (vuln_feed.version_at), which the daily
    sync extends; the published release calendars take over if the feed stops being updated.
  * a device gets a version on the day it was last patched, the same day the vulnerability scanner
    uses (vuln_scanner._patch_date). The Chrome in a user's sign-ins is the Chrome the scan reports,
    and it only changes when the device is patched, not on every release.

device() describes one configured device. renew() brings a fixed user-agent string up to date, for
traffic that belongs to no known device. Agents of attack tools and deliberately old systems must
not be passed to renew().
"""

import datetime as dt
import functools
import re
import threading

try:
    from modules import vuln_feed as feed
except ImportError:
    import vuln_feed as feed

_WIN = "Windows NT 10.0; Win64; x64"        # Windows 11 says this too
# Chrome and Safari froze the macOS version they report; Firefox froze its own spelling of it.
_MAC = "Macintosh; Intel Mac OS X 10_15_7"
_MAC_FF = "Macintosh; Intel Mac OS X 10.15"
_LINUX = "X11; Linux x86_64"
# Since Safari 26 an iPhone reports the last iOS 18 whatever it runs.
_IOS_FROZEN = "18_7"

_lock = threading.Lock()
_conf = {}                      # the scanner's settings: patch tiers and restored systems
_config = None
_restored = (None, {})          # (day, {host: {product: date of the old copy}})


def configure(config):
    """Give the module the run's config, so patch dates follow the scanner's own settings."""
    global _config, _conf, _restored
    with _lock:
        _config, _conf, _restored = config, _scanner()._conf(config), (None, {})
    _device.cache_clear()


def _scanner():
    # Imported late: the scanner itself needs session_utils, which needs this module.
    try:
        from modules import vuln_scanner
    except ImportError:
        import vuln_scanner
    return vuln_scanner


def today():
    return dt.datetime.now(dt.timezone.utc).date()


# ── Versions on a date ───────────────────────────────────────────────────────
def chrome(on):
    """Full Chrome version of someone who updated on `on`: "159.0.8154.112"."""
    return feed.version_at("chrome", on) or "120.0.0.0"


def firefox(on):
    return feed.version_at("firefox", on) or "121.0"


def _minor(version):
    """"27.3.1" -> "27.3"."""
    p = str(version).split(".")
    return f"{p[0]}.{p[1] if len(p) > 1 else 0}"


def macos(on, major=None):
    """macOS version as Apple writes it, on the newest release or one kept `major`."""
    major = str(major or feed.macos_release(on))
    v = feed.version_at("macos", on, major) or major
    return v if "." in v else v + ".0"


def safari(on):
    """Safari shares its number with the newest macOS since 26; before that it was three ahead."""
    major, _, minor = _minor(macos(on)).partition(".")
    return f"{int(major) if int(major) >= 26 else int(major) + 3}.{minor}"


def ios(on, floor=None):
    """iOS is numbered like the Safari it ships with. Never below `floor`, the profile's version."""
    v = safari(on)
    return v if not floor or feed.compare(v, str(floor)) > 0 else str(floor)


def android(on, floor=None):
    """Android's major version: 14 (2023), 15 (2024), then a new one each June."""
    n = on.year - 2009 - (on.month < 7) if on.year >= 2025 else 15 if on >= dt.date(2024, 10, 1) else 14
    try:
        return str(max(n, int(str(floor).split(".")[0])))
    except (TypeError, ValueError):
        return str(n)


# ── User-agent strings ───────────────────────────────────────────────────────
def _major(v):
    return str(v).split(".")[0]


def agent(browser, platform, version, ios_version=None):
    """The user-agent a browser sends. Desktop and Android Chrome send only the major version."""
    webkit = "AppleWebKit/605.1.15 (KHTML, like Gecko)"
    chromium = f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{_major(version)}.0.0.0"
    if platform == "iOS":
        shown = ios_version.replace(".", "_") if feed.compare(ios_version, "26") < 0 else _IOS_FROZEN
        name = f"CriOS/{version}" if browser == "Chrome" else f"Version/{version}"
        return f"Mozilla/5.0 (iPhone; CPU iPhone OS {shown} like Mac OS X) {webkit} {name} Mobile/15E148 Safari/604.1"
    if platform == "Android":
        return f"Mozilla/5.0 (Linux; Android 10; K) {chromium} Mobile Safari/537.36"
    if browser == "Safari":
        return f"Mozilla/5.0 ({_MAC}) {webkit} Version/{version} Safari/605.1.15"
    if browser == "Firefox":
        where = {"macOS": _MAC_FF, "Windows": _WIN}.get(platform, _LINUX)
        v = f"{_major(version)}.0"
        return f"Mozilla/5.0 ({where}; rv:{v}) Gecko/20100101 Firefox/{v}"
    where = {"macOS": _MAC, "Windows": _WIN}.get(platform, _LINUX)
    edge = f" Edg/{_major(version)}.0.0.0" if browser == "Edge" else ""
    return f"Mozilla/5.0 ({where}) {chromium} Safari/537.36{edge}"


# ── One device ───────────────────────────────────────────────────────────────
def _family(os_type):
    o = str(os_type or "").lower()
    if "ios" in o or "iphone" in o or "ipad" in o:
        return "iOS"
    if "mac" in o or "darwin" in o:
        return "macOS"
    if "android" in o:
        return "Android"
    return "Ubuntu" if "linux" in o or "ubuntu" in o else "Windows"


def _restored_on(day):
    """{host: {product: date}} for machines the scan shows running an old copy again today."""
    global _restored
    with _lock:
        if _restored[0] != day:
            found = {}
            if _config:
                scanner = _scanner()
                devices = scanner.estate(_config, day)
                scanner._restore_some(devices, day, _conf)
                found = {d["host"]: d["restored"] for d in devices if d.get("restored")}
            _restored = (day, found)
        return _restored[1]


def device(host, os_type=None, os_version=None, on=None):
    """{"os_version", "browser", "version", "platform", "user_agent"} of one device on a day.
    os_type and os_version are the ones in its profile; only macOS and phones move on from there."""
    return dict(_device(str(host), _family(os_type), str(os_version or ""), on or today()))


@functools.lru_cache(maxsize=40000)
def _device(host, fam, profile_version, day):
    scanner = _scanner()
    tiers = _conf.get("patch_tiers")
    dev = {"host": host, "group": "workstation", "restored": _restored_on(day).get(host, {})}

    def patched(key, app=True):
        return scanner._patch_date(dev, {"key": key, "app": app}, day, tiers, _conf)

    def has(key):
        return any(a["key"] == key and scanner._unit("app", key, host) < share
                   for a, share in scanner.DESKTOP_APPS.get(fam, []))

    pick, out = scanner._unit("browser", host), {"platform": fam, "os_version": profile_version}
    if fam in ("iOS", "Android"):
        # Phones update themselves, weeks behind rather than months.
        updated = day - dt.timedelta(days=scanner.patch_age(host, day, tiers)[0] // 4)
        if fam == "iOS":
            out["os_version"] = ios(updated, profile_version)
            browser = "Chrome" if pick < 0.2 else "Safari"
        else:
            slow = updated - dt.timedelta(days=int(scanner._unit("android-lag", host) * 700))
            out["os_version"] = android(slow, profile_version)
            browser = "Chrome"
        version = chrome(updated) if browser == "Chrome" else out["os_version"]
    else:
        if fam == "macOS":
            lag = scanner._windows_11_lag(host)
            floor = int(_major(profile_version)) if _major(profile_version).isdigit() else 0
            os_day = patched("macos", app=False)
            out["os_version"] = macos(os_day, max(floor, int(feed.macos_release(day, lag))))
        browser = {"Windows": "Edge", "macOS": "Safari"}.get(fam, "Firefox")
        if has("firefox") and (pick < 0.45 or (fam == "Ubuntu" and pick < 0.6)):
            browser = "Firefox"
        elif has("chrome") and pick < {"Windows": 0.65, "macOS": 0.6}.get(fam, 1):
            browser = "Chrome"
        if browser == "Safari":
            version = safari(os_day)
        elif browser == "Firefox":
            version = firefox(patched("firefox"))
        else:
            version = chrome(patched("edge" if browser == "Edge" else "chrome"))
    out.update(browser=browser, version=version,
               user_agent=agent(browser, fam, version, out["os_version"]))
    return out


def renew(user_agent, on=None):
    """A fixed browser string with its version numbers moved to today's. Its place behind the
    newest release (0-60 days) follows from the string, so it stays the same between calls."""
    return _renew(user_agent, on or today())


@functools.lru_cache(maxsize=2000)
def _renew(ua, day):
    if "Mozilla/" not in ua:
        return ua
    when = day - dt.timedelta(days=int(_scanner()._unit("renew", ua) * 60))
    platform = ("iOS" if "iPhone" in ua else "Android" if "Android" in ua else "macOS" if "Macintosh" in ua
                else "Windows" if "Windows NT 10.0" in ua else "Linux" if "X11; Linux" in ua else None)
    browser = next((b for token, b in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("CriOS/", "Chrome"),
                                       ("Chrome/", "Chrome"), ("Version/", "Safari")) if token in ua), None)
    if not platform or not browser or re.search(r"compatible|bot|spider|crawl", ua, re.I):
        return ua
    version = {"Firefox": firefox, "Safari": safari}.get(browser, chrome)(when)
    return agent(browser, platform, version, ios(when))
