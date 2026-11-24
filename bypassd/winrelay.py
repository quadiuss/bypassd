"""The local relay on Windows: a certificate authority that only this PC trusts, only for the
sites you choose.

Some sites cannot be reached by splitting: the network intercepts them and presents its own
certificate (IISc does this for Ubisoft's dmx.upc.ubisoft.com). The relay ends the app's TLS
here, with a certificate from this CA, and connects to the real server without naming it,
checking the real server's certificate itself (public roots and the real name).

For that the app must trust this CA. bypass creates it on this PC (the key never leaves it),
limited by X.509 name constraints to the relay sites, so it cannot vouch for any other site
even if its key were stolen, and adds it to the CURRENT USER's Root store (no admin; Windows
shows one confirmation dialog). Removing the last relay site, `bypass relay --off` or
uninstalling bypass removes it again.
"""
import json
import os
import shutil
import subprocess
import sys

from .ca import LeafIssuer, init_ca
from . import x509lite

IS_WINDOWS = sys.platform == "win32"
RELAY_CN = "bypass relay CA (this PC only)"
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def relay_domains(cfg):
    return sorted({r["suffix"].lower() for r in cfg.get("rules", []) if r.get("mode") == "decoy"})


class CertStore:
    """certutil on the current user's Root store (BYPASSD_CERT_STORE=machine: the machine's,
    for CI, where no one can click the confirmation dialog; needs admin)."""

    def __init__(self, machine=None):
        self.machine = os.environ.get("BYPASSD_CERT_STORE") == "machine" if machine is None else machine

    @staticmethod
    def available():
        return bool(shutil.which("certutil"))

    def _certutil(self, *args):
        cmd = ["certutil"] + ([] if self.machine else ["-user"]) + list(args)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=300, creationflags=_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def add(self, crt):
        return self._certutil("-addstore", "Root", crt)

    def remove(self, thumbprint):
        return self._certutil("-delstore", "Root", thumbprint)

    def has(self, thumbprint):
        return self._certutil("-verifystore", "Root", thumbprint)


def _paths(sd):
    d = os.path.join(sd, "ca")
    return d, os.path.join(d, "ca.crt"), os.path.join(sd, "relay.json")


def _load(sd):
    try:
        with open(_paths(sd)[2]) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _save(sd, data):
    path = _paths(sd)[2]
    with open(path + ".tmp", "w") as fh:
        json.dump(data, fh)
    os.replace(path + ".tmp", path)


def _drop_files(sd):
    d, _, marker = _paths(sd)
    shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(os.path.join(sd, "leaves"), ignore_errors=True)   # leaves of the old CA
    try:
        os.unlink(marker)
    except OSError:
        pass


def _remove(store, thumb, out):
    """Remove the CA from Windows; True once it is really gone (the user may decline the
    confirmation dialog, or certutil may be missing)."""
    store.remove(thumb)
    if store.has(thumb):
        out("bypass: the relay certificate is STILL trusted by Windows (the removal was declined\n"
            "        or failed). Run `bypass relay --off` again, or remove it in certmgr.msc:\n"
            f"        Trusted Root Certification Authorities > \"{RELAY_CN}\" ({thumb}).")
        return False
    return True


def off(sd, store=None, out=print):
    store = store or CertStore()
    data = _load(sd)
    if data and data.get("thumbprint"):
        if not _remove(store, data["thumbprint"], out):
            return 1                 # keep relay.json: it is the only record of the thumbprint
        out("bypass: removed the relay certificate from Windows.")
    _drop_files(sd)
    return 0


def ensure(sd, domains, store=None, out=print):
    """Make the relay CA match `domains` and be trusted. Returns 'off', 'ok' or 'declined'."""
    store = store or CertStore()
    domains = sorted({d.lower() for d in domains})
    if not domains:
        if _load(sd):
            return "off" if off(sd, store, out) == 0 else "declined"
        return "off"
    if not store.available():
        out("bypass: certutil (part of Windows) was not found, so the relay certificate cannot be\n"
            "        installed. The relay sites will not work.")
        return "declined"
    d, crt, _ = _paths(sd)
    data = _load(sd)
    if data and data.get("domains") == domains and os.path.exists(crt):
        if store.has(data["thumbprint"]):
            return "ok"
    else:
        # New CA for the new list (name constraints are part of the certificate).
        if data and data.get("thumbprint") and not _remove(store, data["thumbprint"], out):
            return "declined"        # never forget a CA that Windows still trusts
        _drop_files(sd)
        crt_path, key_path = init_ca(d, domains, cn=RELAY_CN, pure=True)
        import secrets as _s
        data = {"domains": domains, "crl_port": 20000 + _s.randbelow(20000)}  # below Windows'
        _save(sd, data)                                                      # reserved ranges
        refresh_crl(sd, force=True)
        leaves = LeafIssuer(crt_path, key_path, os.path.join(sd, "leaves"))
        for x in domains:            # made now: a 2048-bit key takes a second or two in Python
            leaves.leaf(x)
        with open(crt) as fh:
            data["thumbprint"] = x509lite.thumbprint(fh.read())
        _save(sd, data)
    out("bypass: Windows will now ask whether to install a certificate from\n"
        f"        \"{RELAY_CN}\". It was made on this PC and can only vouch for:\n"
        + "".join(f"          {x}\n" for x in domains)
        + "        Click Yes. (Undo any time: bypass relay --off)")
    if store.add(crt):
        return "ok"
    out("bypass: the certificate was not installed (the dialog was declined?). The relay sites\n"
        "        will not work until you run the command again and click Yes.")
    return "declined"


def crl_path(sd):
    return os.path.join(_paths(sd)[0], "bypass-relay.crl")


def crl_port(sd):
    """The local port the revocation list is served on (fixed per CA: it is inside the leaves)."""
    data = _load(sd) or {}
    return data.get("crl_port")


def refresh_crl(sd, force=False, max_age=7 * 86400):
    """Write the CA's (empty) revocation list. Valid 30 days; renewed when older than a week,
    at the start of each run that uses the relay. Leaves point to http://127.0.0.1:<port>/,
    served by serve_crl while bypass runs (Windows does not read file:/// lists, and caches a
    fetched list until it expires)."""
    import time
    d = _paths(sd)[0]
    path = crl_path(sd)
    try:
        if not force and time.time() - os.path.getmtime(path) < max_age:
            return path
    except OSError:
        pass
    with open(os.path.join(d, "ca.crt")) as fh:
        ca = fh.read()
    with open(os.path.join(d, "ca.key")) as fh:
        key = fh.read()
    with open(path + ".tmp", "wb") as fh:
        fh.write(x509lite.make_crl(ca, key))
    os.replace(path + ".tmp", path)
    port = crl_port(sd)
    if port:
        with open(os.path.join(d, "crl.url"), "w") as fh:
            fh.write(f"http://127.0.0.1:{port}/bypass-relay.crl")
    return path


class CrlServer:
    """Serves the revocation list on 127.0.0.1:<port>. If another bypass run already serves
    it (port taken), this one does nothing."""

    def __init__(self, sd):
        self.sd, self.sock = sd, None

    def start(self):
        import socket
        import threading
        port = crl_port(self.sd)
        if not port:
            return self
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port))
            s.listen(8)
        except OSError:
            s.close()
            return self
        self.sock = s
        threading.Thread(target=self._loop, daemon=True).start()
        return self

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(5)
                c.recv(4096)
                with open(crl_path(self.sd), "rb") as fh:
                    body = fh.read()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n"
                          b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
            except OSError:
                pass
            finally:
                c.close()

    def stop(self):
        if self.sock:
            self.sock.close()


def status(sd, store=None, domains=None):
    """'off', 'ok', 'not trusted', or 'stale' (the CA was made for other relay sites)."""
    data = _load(sd)
    if not data:
        return "off"
    if domains is not None and data.get("domains") != sorted({d.lower() for d in domains}):
        return "stale"
    if not os.path.exists(os.path.join(_paths(sd)[0], "ca.key")):
        return "stale"
    return "ok" if (store or CertStore()).has(data["thumbprint"]) else "not trusted"


if __name__ == "__main__":
    # python -m bypassd.winrelay serve <state dir>: serve the revocation list (tests, CI)
    if len(sys.argv) == 3 and sys.argv[1] == "serve":
        import time
        CrlServer(sys.argv[2]).start()
        while True:
            time.sleep(60)
