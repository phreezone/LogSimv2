"""Download the built dashboard UI from the GitHub release when it is missing.

Docker images build the UI themselves. Installs that run LogSim with plain Python don't
have Node, so on first start the dashboard fetches the built UI that each release
attaches (logsim-dashboard-ui-<tag>.zip) and unpacks it into dashboard/static/app/.
Until it lands, and whenever the download fails, "/" serves the classic dashboard.

Which release:
  - LOGSIM_UI_RELEASE=<tag> if set;
  - else the tag the checkout sits on exactly (git describe), so the UI matches the code;
  - else (a checkout between releases, or no git) the latest release.

Turn it off with LOGSIM_UI_AUTO_DOWNLOAD=0. LOGSIM_UI_REPO=<owner/name> points a fork at
its own releases.

Certificates: the download always verifies GitHub's certificate. It trusts the operating
system's certificates, then the certifi bundle (python.org builds on macOS ship without any),
then the OS store again through `truststore` if that is installed. Behind a proxy that
inspects HTTPS (Zscaler, Netskope, Palo Alto decryption), set LOGSIM_CA_BUNDLE (or the usual
SSL_CERT_FILE / REQUESTS_CA_BUNDLE) to a .pem file holding the proxy's root certificate.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import shutil
import ssl
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile

DEFAULT_REPO = "phreezone/LogSimv2"
ASSET_PREFIX = "logsim-dashboard-ui-"
ZIP_ROOT = "dashboard/static/app/"
RELEASE_MARKER = ".release"
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
TIMEOUT = 20
USER_AGENT = "LogSim-dashboard"

_OFF = ("0", "false", "no", "off")


def enabled() -> bool:
    if os.getenv("LOGSIM_UI_AUTO_DOWNLOAD", "").strip().lower() in _OFF:
        return False
    return os.getenv("LOGSIM_CLASSIC_UI", "").strip().lower() not in ("1", "true", "yes")


def _git_tag(project_root: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "describe", "--tags", "--exact-match", "HEAD"],
            cwd=project_root, capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    tag = out.stdout.strip()
    return tag if out.returncode == 0 and tag else None


CA_BUNDLE_VARS = ("LOGSIM_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")


def _extra_ca_files() -> list[str]:
    files = []
    for var in CA_BUNDLE_VARS:
        path = os.getenv(var, "").strip()
        if path and os.path.isfile(path) and path not in files:
            files.append(path)
    return files


def _with_extras(ctx: ssl.SSLContext) -> ssl.SSLContext:
    for path in _extra_ca_files():
        try:
            ctx.load_verify_locations(cafile=path)
        except (OSError, ssl.SSLError):
            pass  # a bad bundle must not hide the certificates that do load
    return ctx


def _ssl_contexts():
    """The trust stores to try, most specific first. Every one verifies certificates."""
    yield "the system certificates", lambda: _with_extras(ssl.create_default_context())
    try:
        import certifi
    except ImportError:
        pass
    else:
        yield "the certifi bundle", lambda: _with_extras(
            ssl.create_default_context(cafile=certifi.where()))
    try:
        import truststore
    except ImportError:
        pass
    else:
        yield "truststore", lambda: _with_extras(truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


def _is_cert_error(e: BaseException) -> bool:
    reason = getattr(e, "reason", e)
    return isinstance(reason, ssl.SSLCertVerificationError) or isinstance(
        e, ssl.SSLCertVerificationError)


_working_context: ssl.SSLContext | None = None


def _open(req: urllib.request.Request):
    """urlopen with the first trust store that verifies GitHub, remembered for later calls."""
    global _working_context
    if _working_context is not None:
        return urllib.request.urlopen(req, timeout=TIMEOUT, context=_working_context)
    last = None
    for _name, make in _ssl_contexts():
        try:
            ctx = make()
        except (OSError, ssl.SSLError) as e:
            last = e
            continue
        try:
            resp = urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx)
        except urllib.error.URLError as e:
            if not _is_cert_error(e):
                raise
            last = e
            continue
        _working_context = ctx
        return resp
    raise last if last else urllib.error.URLError("no trust store available")


def _get(url: str, accept: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with _open(req) as resp:
        data = resp.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"download is larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB")
    return data


def _release(repo: str, tag: str | None) -> dict:
    base = f"https://api.github.com/repos/{repo}/releases/"
    url = base + (f"tags/{urllib.parse.quote(tag, safe='')}" if tag else "latest")
    return json.loads(_get(url, "application/vnd.github+json"))


def _ui_asset(release: dict) -> dict | None:
    for asset in release.get("assets") or []:
        name = asset.get("name", "")
        if name.startswith(ASSET_PREFIX) and name.endswith(".zip"):
            return asset
    return None


def extract_ui(zip_bytes: bytes, app_dir: str, release_tag: str = "") -> int:
    """Unpack the release zip into app_dir; returns the number of files.

    Every entry must sit under dashboard/static/app/ and stay there: absolute paths,
    "..", drive letters and oversized archives are refused before anything is written.
    The files go to a temporary folder first and replace app_dir in one step, so a
    failed unpack never leaves a half-built UI behind.
    """
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        members, total = [], 0
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if not name.startswith(ZIP_ROOT):
                raise ValueError(f"unexpected entry outside {ZIP_ROOT}: {info.filename!r}")
            rel = name[len(ZIP_ROOT):]
            if not rel or info.is_dir():
                continue
            norm = posixpath.normpath(rel)
            if norm.startswith("..") or posixpath.isabs(norm) or ":" in norm:
                raise ValueError(f"unsafe path in archive: {info.filename!r}")
            total += info.file_size
            if total > MAX_UNPACKED_BYTES:
                raise ValueError("archive unpacks to more than the size limit")
            members.append((info, norm))
        if not any(norm == "index.html" for _i, norm in members):
            raise ValueError("archive has no index.html")

        parent = os.path.dirname(os.path.abspath(app_dir))
        os.makedirs(parent, exist_ok=True)
        staging = tempfile.mkdtemp(prefix=".app-", dir=parent)
        try:
            for info, norm in members:
                dest = os.path.join(staging, *norm.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with zf.open(info) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
            with open(os.path.join(staging, RELEASE_MARKER), "w", encoding="utf-8") as f:
                f.write(release_tag + "\n")
            if os.path.isdir(app_dir):
                shutil.rmtree(app_dir)
            os.replace(staging, app_dir)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    return len(members)


def fetch_ui(app_dir: str, project_root: str, log=print) -> bool:
    """Download and unpack the UI. Never raises: on any failure it logs one line."""
    repo = os.getenv("LOGSIM_UI_REPO", "").strip() or DEFAULT_REPO
    tag = os.getenv("LOGSIM_UI_RELEASE", "").strip() or _git_tag(project_root)
    try:
        try:
            release = _release(repo, tag)
        except urllib.error.HTTPError as e:
            if not (tag and e.code == 404):
                raise
            release = _release(repo, None)  # the tag has no published release
        name = release.get("tag_name", "?")
        asset = _ui_asset(release)
        if asset is None:
            log(f"[dashboard] Release {name} has no dashboard UI download yet; "
                "serving the classic dashboard.")
            return False
        log(f"[dashboard] Downloading the new dashboard from release {name}...")
        data = _get(asset["browser_download_url"], "application/octet-stream")
        count = extract_ui(data, app_dir, name)
        log(f"[dashboard] New dashboard installed ({count} files, release {name}). "
            "Reload the page to use it; the classic dashboard stays at /classic.")
        return True
    except Exception as e:  # network, GitHub rate limit, bad archive: all non-fatal
        if _is_cert_error(e):
            log("[dashboard] Could not download the new dashboard: GitHub's certificate could "
                "not be verified. This is usually a proxy that inspects HTTPS. Set "
                "LOGSIM_CA_BUNDLE in .env to a .pem file with your proxy's root certificate, "
                f"or put {ASSET_PREFIX}<version>.zip from the release page in the LogSim "
                "folder and restart. Serving the classic dashboard; set LOGSIM_UI_AUTO_DOWNLOAD=0 to stop "
                f"trying. ({e})")
        else:
            log(f"[dashboard] Could not download the new dashboard ({type(e).__name__}: {e}); "
                "serving the classic dashboard. Set LOGSIM_UI_AUTO_DOWNLOAD=0 to stop trying.")
        return False


def needs_fetch(app_dir: str, project_root: str) -> bool:
    """True when the UI is missing, or was downloaded for a different release.

    Only a downloaded UI carries the .release marker: Docker images and local
    `npm run build` output are never replaced.
    """
    if not os.path.isfile(os.path.join(app_dir, "index.html")):
        return True
    try:
        with open(os.path.join(app_dir, RELEASE_MARKER), encoding="utf-8") as f:
            installed = f.read().strip()
    except OSError:
        return False
    wanted = os.getenv("LOGSIM_UI_RELEASE", "").strip() or _git_tag(project_root)
    return bool(wanted) and wanted != installed


def _local_candidates(project_root: str):
    """Release UI the user already has in the LogSim folder, newest first: the zip itself, or
    the folder Windows "Extract All" makes (logsim-dashboard-ui-<tag>/dashboard/static/app)."""
    try:
        names = os.listdir(project_root)
    except OSError:
        return []
    found = []
    for name in names:
        if not name.lower().startswith(ASSET_PREFIX):
            continue
        path = os.path.join(project_root, name)
        if name.lower().endswith(".zip") and os.path.isfile(path):
            found.append(("zip", path, name[len(ASSET_PREFIX):-4]))
        elif os.path.isdir(path):
            # Extract All may nest once more: <name>/<name>/dashboard/static/app
            for root in (path, os.path.join(path, name)):
                if os.path.isfile(os.path.join(root, *ZIP_ROOT.split("/"), "index.html")):
                    found.append(("dir", os.path.join(root, *ZIP_ROOT.strip("/").split("/")),
                                  name[len(ASSET_PREFIX):]))
                    break
    found.sort(key=lambda c: os.path.getmtime(c[1]), reverse=True)
    return found


def _zip_dir(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for root, _dirs, files in os.walk(src):
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, src).replace(os.sep, "/")
                zf.write(full, ZIP_ROOT + rel)
    return buf.getvalue()


def install_local(app_dir: str, project_root: str, log=print) -> bool:
    """Install the UI from a release zip (or its extracted folder) left in the LogSim folder.
    Goes through the same checks as a download. Never raises."""
    for kind, path, tag in _local_candidates(project_root):
        try:
            if kind == "zip":
                with open(path, "rb") as f:
                    data = f.read(MAX_DOWNLOAD_BYTES + 1)
                if len(data) > MAX_DOWNLOAD_BYTES:
                    raise ValueError("zip is larger than the size limit")
            else:
                data = _zip_dir(path)
            count = extract_ui(data, app_dir, tag)
        except Exception as e:
            log(f"[dashboard] Could not install the new dashboard from {path} "
                f"({type(e).__name__}: {e}).")
            continue
        shown = os.path.relpath(path, project_root).split(os.sep)[0]
        log(f"[dashboard] New dashboard installed from {shown} "
            f"({count} files). The classic dashboard stays at /classic.")
        return True
    return False


def start_background_fetch(app_dir: str, project_root: str, log=print) -> threading.Thread | None:
    """Install the UI if it is missing: from a release zip in the LogSim folder if there is
    one, otherwise by downloading it in the background (when downloads are allowed)."""
    if not os.path.isfile(os.path.join(app_dir, "index.html")):
        if install_local(app_dir, project_root, log):
            return None
    if not enabled() or not needs_fetch(app_dir, project_root):
        return None
    t = threading.Thread(target=fetch_ui, args=(app_dir, project_root, log),
                         name="ui-fetch", daemon=True)
    t.start()
    return t
