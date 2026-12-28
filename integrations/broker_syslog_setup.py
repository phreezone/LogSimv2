"""Enable the syslog ports LogSim needs on a Broker VM. Uses the XSIAM_API_* values in .env.

    python integrations/broker_syslog_setup.py

Lists the brokers and asks for a device ID, then shows that broker's applets and its syslog
configuration. It asks before replacing an existing port, and again before sending anything.

The ports are those under "Syslog sources" in docs/setup/4-connect-your-tenant.md. The
config endpoint replaces the whole syslog configuration, so the entries you keep are sent
back with the changes.

After a change is accepted, it checks every 30 seconds that the ports are configured and
accept a TCP connection from this machine. It stops when all of them do, or after 5 checks,
and then shows the latest configuration of every applet.
"""
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from integrations.xsiam_client import XsiamClient, XsiamError  # noqa: E402  (also loads .env)

# port, protocol, format, vendor, product (None: the field is not sent)
LISTENERS = [
    (514, "TCP", "CEF", None, None),
    (1514, "TCP", "CISCO", "Cisco", "ASA"),
    (1515, "TCP", "RAW", "apache", "httpd"),
    (1516, "TCP", "RAW", "infoblox", "infoblox"),
    (1518, "TCP", "RAW", "VMware", "ESXi"),
    (1520, "TCP", "RAW", "linux", "linux"),
    (1521, "TCP", "RAW", "microsoft", "dhcp"),
    (1522, "TCP", "RAW", "microsoft", "dns"),
]


CHECK_EVERY = 30  # seconds
CHECK_LIMIT = 5

# The applet names the broker API accepts.
APPLETS = ["syslog", "kafka", "db", "ftp", "file", "csv", "wec", "netflow", "network_mapper",
           "local_agent_settings"]


def desired_sources() -> list:
    """The port table as SyslogDataSource objects."""
    return [{"protocol": protocol.lower(), "port": str(port),
             "network_settings": [{"source_network": "Any", "format": fmt,
                                   **({"vendor": vendor} if vendor else {}),
                                   **({"product": product} if product else {})}]}
            for port, protocol, fmt, vendor, product in LISTENERS]


def get(client, path: str):
    r = client._session.get(f"{client.base}/public_api/v1/{path}",
                            headers=client._sign(), timeout=client.timeout)
    if r.status_code != 200:
        raise XsiamError(f"GET {path}: HTTP {r.status_code}: {r.text[:600]}")
    return r.json()["reply"]


def post(client, path: str, sources: list):
    # Not client._post: it drops the trailing slash these paths have.
    return client._session.post(f"{client.base}/public_api/v1/{path}", headers=client._sign(),
                                json={"request_data": {"syslog_data_sources": sources}},
                                timeout=client.timeout, allow_redirects=False)


def ask_broker(client) -> tuple:
    """List the brokers and ask for one. Enter takes the one at SYSLOG_HOST, if found.

    Returns (device_id, broker record); the record is {} for an ID that is not listed."""
    brokers = get(client, "brokers/") or []
    host = os.getenv("SYSLOG_HOST", "").strip()
    wanted = set()
    if host:
        try:
            wanted = {i[4][0] for i in socket.getaddrinfo(host, None)}
        except OSError:
            wanted = {host}

    print(f"{len(brokers)} broker(s):")
    default = ""
    for b in brokers:
        match = b.get("external_interface") in wanted
        if match:
            default = str(b.get("device_id"))
        print(f"  {b.get('device_id')}  {b.get('device_name')}  {b.get('status')}  "
              f"ip={b.get('external_interface')}{'  <- SYSLOG_HOST' if match else ''}")

    hint = f" [{default}]" if default else ""
    device_id = input(f"\nBroker device ID{hint}: ").strip() or default
    return device_id, next((b for b in brokers if str(b.get("device_id")) == device_id), {})


def show_applets(broker: dict) -> bool:
    """Print the broker's applets; True if syslog is one of them."""
    apps = broker.get("apps") or []
    print(f"\nActive applets: {'' if apps else 'none reported'}")
    for app in apps:
        print(f"  {app.get('name')}  {app.get('status')}")
        for err in app.get("errors") or []:
            print(f"    {err.get('classification')}: {err.get('message')}")
    return any(str(app.get("name")).lower() == "syslog" for app in apps)


def with_defaults(settings: list) -> list:
    """An omitted vendor or product means "auto" to the API, so compare them as equal."""
    return [{"vendor": "auto", "product": "auto", **n} for n in settings or []]


def describe(source: dict) -> str:
    rows = "; ".join(" ".join(f"{k.replace('_network', '')}={v}" for k, v in n.items())
                     for n in source.get("network_settings") or [])
    return f"{source['port']}/{source['protocol']}  {rows}"


def confirm(question: str) -> bool:
    return input(f"{question} [y/N]: ").strip().lower() == "y"


def is_listening(host: str, port: int) -> bool:
    """True if a TCP connection opens. Nothing is sent."""
    try:
        with socket.create_connection((host, port), timeout=5):
            return True
    except OSError:
        return False


def show_all_applets(client, device_id: str) -> None:
    """Print every applet's current status and configuration. Read-only."""
    print("\nLatest applet configuration:")
    try:
        brokers = get(client, "brokers/") or []
        show_applets(next((b for b in brokers if str(b.get("device_id")) == device_id), {}))
    except (XsiamError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Could not read the applet status: {exc}")
    for name in APPLETS:
        try:
            config = get(client, f"brokers/{device_id}/applets/{name}/")
            print(f"\n{name}:\n{json.dumps(config, indent=2)}")
        except (XsiamError, OSError, ValueError, KeyError) as exc:
            print(f"\n{name}: not available ({str(exc)[:200]})")


def wait_until_listening(client, device_id: str, host: str) -> int:
    ports = [port for port, *_ in LISTENERS]
    print(f"\nChecking {host or '(no broker address)'} (broker {device_id}) every {CHECK_EVERY}s. Ctrl+C stops the "
          "check; the change stays.")
    try:
        for attempt in range(1, CHECK_LIMIT + 1):
            time.sleep(CHECK_EVERY)
            try:
                brokers = get(client, "brokers/") or []
                apps = next((b.get("apps") or [] for b in brokers
                             if str(b.get("device_id")) == device_id), [])
                status = next((str(a.get("status")) for a in apps
                               if str(a.get("name")).lower() == "syslog"), "not listed")
                configured = {str(c["port"]) for c in
                              get(client, f"brokers/{device_id}/applets/syslog/")["syslog_data_sources"] or []
                              if c["protocol"].lower() == "tcp"}
            except (XsiamError, OSError, ValueError, KeyError, TypeError) as exc:
                print(f"  check {attempt}: could not read the broker: {exc}")
                continue
            unconfigured = [p for p in ports if str(p) not in configured]
            closed = [p for p in ports if not host or not is_listening(host, p)]
            print(f"  check {attempt}: applet={status}  not configured={unconfigured or 'none'}  "
                  f"not listening={closed or 'none'}")
            busy = status.lower() in ("activating", "deactivating", "updating", "error")
            if not unconfigured and not closed and not busy:
                print("All syslog ports are enabled and listening.")
                return 0
    except KeyboardInterrupt:
        print("\nStopped checking. The change was already sent.")
        return 1
    print(f"Gave up after {CHECK_LIMIT} checks. Look at the applet in the XSIAM UI, and check "
          "that this machine can reach the broker on those ports.")
    return 1


def enable_ports(client, device_id: str, active: bool, host: str) -> int:
    path = f"brokers/{device_id}/applets/syslog/"
    try:
        current = get(client, path)["syslog_data_sources"] or []
        readable = True
    except XsiamError as exc:
        if active:  # writing without the current entries would wipe them
            raise
        print(f"\nNo syslog configuration could be read: {exc}")
        current, readable = [], False

    print(f"\nSyslog configuration: {'' if current else 'none'}")
    for c in current:
        print(f"  {describe(c)}")

    have = {(c["protocol"].lower(), str(c["port"])): c for c in current}
    add, replace = [], {}
    print("\nPorts LogSim needs:")
    for want in desired_sources():
        key = (want["protocol"], want["port"])
        old = have.get(key)
        if old is None:
            add.append(want)
            print(f"  add      {describe(want)}")
        elif with_defaults(old["network_settings"]) == with_defaults(want["network_settings"]):
            print(f"  exists   {describe(want)}")
        else:
            print(f"\n  Port {want['port']}/{want['protocol']} is already configured differently.")
            print(f"    current: {describe(old)}")
            print(f"    new:     {describe(want)}")
            if confirm("  Overwrite it?"):
                replace[key] = want
            else:
                print("  Keeping the current entry.")

    if not add and not replace and active:
        print("\nNothing to change.")
        return 0
    if any(c["protocol"] == "secure_TCP" for c in current):
        print("Not sent: the applet has a secure_TCP entry. The API does not return its "
              "certificate and key, so replacing the config could lose them. Use the UI.")
        return 1
    enable = "" if active else "Enable the syslog applet, "
    if not confirm(f"\n{enable}{'add' if enable else 'Add'} {len(add)} and overwrite "
                   f"{len(replace)} port(s) on {device_id}?"):
        print("Nothing was changed.")
        return 0

    # A null min_tls_ver is in the GET reply but not allowed in a request.
    body = [replace.get((c["protocol"].lower(), str(c["port"])))
            or {k: v for k, v in c.items() if v is not None} for c in current] + add
    endpoints = ["config/", "activate/"] if active else ["activate/", "config/"]
    if not readable:  # never replace a configuration that was not read
        endpoints = ["activate/"]
    for endpoint in endpoints:
        r = post(client, path + endpoint, body)
        print(f"{endpoint.strip('/')}: HTTP {r.status_code}: {r.text[:600]}")
        if r.status_code != 409:  # 409: wrong endpoint for the applet's state, or offline
            break
    if r.status_code != 200:
        return 1
    print("Accepted. It applies asynchronously.")
    result = wait_until_listening(client, device_id, host)
    show_all_applets(client, device_id)
    return result


def main() -> int:
    try:
        import dotenv  # noqa: F401  (xsiam_client skips .env silently without it)
    except ImportError:
        print(f"python-dotenv is not installed for {sys.executable}, so .env was not loaded.\n"
              f"Install it with: {sys.executable} -m pip install --user python-dotenv")
        return 1
    try:
        client = XsiamClient(timeout=30)
        device_id, broker = ask_broker(client)
        if not device_id:
            print("No device ID given.")
            return 1
        host = broker.get("external_interface") or os.getenv("SYSLOG_HOST", "").strip()
        return enable_ports(client, device_id, show_applets(broker), host)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled. Nothing was changed.")
        return 1
    except (XsiamError, OSError, ValueError, KeyError, TypeError) as exc:  # requests errors are OSError
        print(f"Could not set up the syslog applet: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
