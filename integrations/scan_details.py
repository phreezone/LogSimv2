"""What a finding is about, for scanners that spell it out: product, vendor, CPE, installed version,
path, fix and what was seen. Shared by the Rapid7 and Tenable servers, so both name the same thing.

On a real machine all of it comes from what the tenant's own scanners recorded (real_assets.py);
what they did not record is left out, not made up.
"""
import re

from modules import vuln_feed as feed, vuln_scanner as scanner

# Names that Cortex's scanners use for common software -> (the product's own name, CPE).
_KNOWN = [(re.compile(p, re.I), name, cpe) for p, name, cpe in (
    (r"firefox", "Mozilla Firefox", "a:mozilla:firefox"), (r"thunderbird", "Mozilla Thunderbird", "a:mozilla:thunderbird"),
    (r"google chrome|^chrome", "Google Chrome", "a:google:chrome"), (r"microsoft edge", "Microsoft Edge", "a:microsoft:edge_chromium"),
    (r"vmware[ _]tools", "VMware Tools", "a:vmware:tools"), (r"libre ?office", "LibreOffice", "a:libreoffice:libreoffice"),
    (r"jquery", "jQuery", "a:jquery:jquery"), (r"7-?zip", "7-Zip", "a:7-zip:7-zip"), (r"winrar", "WinRAR", "a:rarlab:winrar"),
    (r"notepad\+\+", "Notepad++", "a:notepad-plus-plus:notepad\\+\\+"), (r"openssl", "OpenSSL", "a:openssl:openssl"),
    (r"openssh", "OpenSSH", "a:openbsd:openssh"), (r"node\.?js", "Node.js", "a:nodejs:node.js"),
    (r"^python", "Python", "a:python:python"), (r"^curl", "curl", "a:haxx:curl"), (r"^sudo", "sudo", "a:sudo_project:sudo"),
    (r"apache tomcat|^tomcat", "Apache Tomcat", "a:apache:tomcat"), (r"log4j", "Apache Log4j", "a:apache:log4j"))]
_MAKERS = {"mozilla": "Mozilla", "libreoffice": "The Document Foundation", "jquery": "jQuery", "7-zip": "Igor Pavlov",
           "rarlab": "RARLAB", "openbsd": "OpenBSD", "openssl": "OpenSSL", "gnu": "GNU", "adobe": "Adobe", "zoom": "Zoom"}
_SERVICE = {22: "SSH server", 23: "Telnet server", 25: "SMTP server", 80: "Web server", 443: "Web server", 3389: "Remote Desktop service"}

# Versions the Linux distributions ship. Their fixes keep the number, so it follows from the release.
_PACKAGED = {
    "Ubuntu 22.04": {"openssh": "8.9p1", "openssl": "3.0.2", "sudo": "1.9.9", "polkit": "0.105", "glibc": "2.35",
                     "apache_httpd": "2.4.52", "php": "8.1.2"},
    "Ubuntu 24.04": {"openssh": "9.6p1", "openssl": "3.0.13", "sudo": "1.9.15p5", "polkit": "124", "glibc": "2.39",
                     "apache_httpd": "2.4.58", "php": "8.3.6"},
    "Red Hat Enterprise Linux 9": {"openssh": "8.7p1", "openssl": "3.0.7", "sudo": "1.9.5p2", "polkit": "0.117", "glibc": "2.34",
                                   "apache_httpd": "2.4.57"},
    "CentOS Linux 7": {"openssh": "7.4p1", "openssl": "1.0.2k", "sudo": "1.8.23", "polkit": "0.112", "glibc": "2.17",
                       "apache_httpd": "2.4.6", "php": "5.4.16"},
}


def packaged_version(dev, key):
    """The version of a distribution's package on this device, or None."""
    name = dev.get("os_name") or ""
    return next((v.get(key) for release, v in _PACKAGED.items() if name.startswith(release)), None)


def maker_name(maker):
    return _MAKERS.get(maker) or scanner._MAKER.get(maker) or maker.replace("_", " ").title()


def known(name):
    """(the product's own name, CPE) for software as a real scanner names it."""
    return next(((n, cpe) for p, n, cpe in _KNOWN if p.search(name)), (re.sub(r" (x64|x86|\(64-bit\))$", "", name), None))


def month(f):
    return scanner._date(f["pub"]).strftime("%B %Y")


def describe(f, dev):
    """{name, vendor, cpe, version, fixed, path, update, distro, seen, solution} of a finding.
    update: what fixes it is a Microsoft security update. distro: a package of this distribution.
    seen: what a real scanner recorded, or None. cpe has the form "a:vendor:product", or None."""
    os_name = dev.get("os_name") or ""
    out = {"version": f["version"], "fixed": f["fixed"], "path": f.get("path"), "distro": None, "update": False,
           "seen": f.get("seen"), "solution": f.get("solution")}
    if f["key"]:
        cpe = feed.product(f["key"])
        name = re.sub(r" [\d.]+$", "", f["software"])
        out["update"] = cpe.split(":")[1] == "microsoft"
        if f["package"] or f["key"] == "linux_kernel":
            out["distro"] = next((d for d in ("Ubuntu", "CentOS", "Red Hat") if d in os_name), None)
            if out["distro"]:
                out["version"] = out["version"] or packaged_version(dev, f["key"])
                out["fixed"] = None             # the feed has the maker's number, the distribution's fix another
    elif f["software"] == "Operating system":
        cpe, name = None, "Operating system"
        if f.get("update") and "Windows" in os_name:
            name = os_name if os_name.startswith("Microsoft") else f"Microsoft {os_name}"
            cpe = "o:microsoft:" + re.sub(r"[^a-z0-9]+", "_", name.lower().removeprefix("microsoft ")).strip("_")
            out["update"] = True
        elif f["port"]:
            name = _SERVICE.get(int(f["port"])) or f"Service on port {f['port']}"
    else:
        name, cpe = known(f["software"])
    vendor = cpe.split(":")[1] if cpe else ""
    if not out["seen"] and f["evidence"].endswith("affected according to the check for this CVE."):
        out["seen"] = f"The check for {f['cve']} reported {name if name != 'Operating system' else 'the operating system'} as affected."
    return dict(out, name=name, cpe=cpe, vendor=maker_name(vendor) if vendor else None)
