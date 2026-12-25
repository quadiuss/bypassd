"""Programs and websites that skip bypass and connect straight to the network.

Some sites only open on the local network (a campus portal, a lab server), and some programs
are better left alone. They are listed in config.json:

    "exclude": {"sites": ["example.edu"], "apps": [{"exe": "app.exe", "name": "App"}]}

A site covers its subdomains. On Windows, excluded sites also go into the proxy setting's own
exception list, so programs do not even contact bypass for them. An excluded program is
recognised by the process that opened the connection; its traffic is passed on untouched.

A running session re-reads the file when it changes, so the list applies without a restart.
"""
import ipaddress
import json
import os
import re
import threading
import time

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalise_site(text):
    """'https://www.Example.edu:8443/page' -> 'www.example.edu'. ValueError if it is no site."""
    if not isinstance(text, str):
        raise ValueError("Type a website, for example library.example.edu.")
    s = text.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#\s]", s, maxsplit=1)[0].rsplit("@", 1)[-1]
    if s.startswith("*."):
        s = s[2:]
    s = s.strip(".")
    if s.startswith("["):
        s = s[1:].split("]")[0]
    elif s.count(":") == 1:
        s = s.split(":")[0]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode()
    except UnicodeError:
        s = ""
    labels = s.split(".")
    if len(s) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        raise ValueError("That doesn't look like a website. Try something like library.example.edu.")
    return s


def is_local(ip):
    """An address on this PC or the local network (private, link-local, carrier NAT): there is
    no internet filter in between, and nothing to work around."""
    try:
        return not ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


class Exclusions:
    def __init__(self, data=None, path=None, clock=time.monotonic):
        self.path, self.clock = path, clock
        self.sites, self.apps = (), {}
        self.version = 0
        self._stamp, self._checked = None, float("-inf")
        self._lock = threading.Lock()
        self._load(data or {})
        if path:
            self.refresh(force=True)

    def _load(self, data):
        sites = []
        for s in data.get("sites") or []:
            try:
                sites.append(normalise_site(s))
            except ValueError:
                continue
        apps = {}
        for a in data.get("apps") or []:
            exe = (a.get("exe") if isinstance(a, dict) else a) or ""
            if isinstance(exe, str) and exe.strip():
                exe = exe.strip().lower()
                apps[exe] = (a.get("name") if isinstance(a, dict) else None) or exe
        new = (tuple(dict.fromkeys(sites)), apps)
        if new != (self.sites, self.apps):
            self.sites, self.apps = new
            self.version += 1
            return True
        return False

    def refresh(self, force=False):
        """Re-read the config file if it changed (looked at most once a second). True if the
        list is different now. An unreadable file keeps the list as it was."""
        if not self.path:
            return False
        with self._lock:
            now = self.clock()
            if not force and now - self._checked < 1:
                return False
            self._checked = now
            try:
                st = os.stat(self.path)
                stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
                if stamp == self._stamp:
                    return False
                with open(self.path, encoding="utf-8") as fh:
                    data = json.load(fh).get("exclude") or {}
                self._stamp = stamp
                return self._load(data)
            except (OSError, ValueError, AttributeError):
                return False

    def site(self, host):
        """The listed site that covers `host`, or None."""
        h = (host or "").lower().rstrip(".")
        for s in self.sites:
            if h == s or h.endswith("." + s):
                return s
        return None

    def app(self, exe):
        """The listed program's name for an .exe name, or None."""
        return self.apps.get((exe or "").lower())

    def override_entries(self):
        """The sites in the form of the Windows proxy setting's exception list."""
        out = []
        for s in self.sites:
            out.append(f"[{s}]" if ":" in s else s)
            if not re.fullmatch(r"[\d.]+|.*:.*", s):
                out.append("*." + s)
        return out
