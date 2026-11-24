"""Local CA with name constraints, and per-host leaf issuance via openssl.

The CA is limited (X.509 nameConstraints) to the domains in the config, so a
leaked key can only mint certificates for those names if a client enforces
constraints (OpenSSL and most modern TLS stacks do).
"""
import os
import secrets
import shutil
import subprocess
import threading

_lock = threading.Lock()


def _run(args, **kw):
    subprocess.run(args, check=True, capture_output=True, timeout=60, **kw)


def pure_python():
    """Make certificates in Python (x509lite) when the openssl command is missing (the
    Windows bundle), or when BYPASSD_PURE_X509=1 (tests)."""
    return os.environ.get("BYPASSD_PURE_X509") == "1" or not shutil.which("openssl")


def init_ca(ca_dir, constrained_domains, cn="bypassd local CA", pure=None):
    os.makedirs(ca_dir, mode=0o700, exist_ok=True)
    crt = os.path.join(ca_dir, "ca.crt")
    key = os.path.join(ca_dir, "ca.key")
    if os.path.exists(crt) and os.path.exists(key):
        return crt, key
    if pure_python() if pure is None else pure:
        from . import x509lite
        cert_pem, key_pem = x509lite.make_ca(cn, constrained_domains)
        x509lite.write_private(key, key_pem)
        with open(crt, "w") as fh:
            fh.write(cert_pem)
        return crt, key
    # each permitted subtree needs its own "permitted;" prefix in OpenSSL syntax
    permitted = ",".join(f"permitted;DNS:{d}" for d in constrained_domains)
    exts = [
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
        "subjectKeyIdentifier=hash",
        f"nameConstraints=critical,{permitted}",
    ]
    args = ["openssl", "req", "-x509", "-newkey", "rsa:4096", "-nodes", "-days", "3650",
            "-sha256", "-keyout", key, "-out", crt, "-subj", f"/CN={cn}/O=bypassd"]
    for e in exts:
        args += ["-addext", e]
    _run(args)
    os.chmod(key, 0o600)
    return crt, key


def _expires_soon(crt, margin=86400):
    """True if the certificate file ends within `margin` seconds (or cannot be read)."""
    import ssl
    import time
    try:
        not_after = ssl._ssl._test_decode_cert(crt)["notAfter"]
        return ssl.cert_time_to_seconds(not_after) - time.time() < margin
    except (OSError, ValueError, KeyError, AttributeError):
        return True


class LeafIssuer:
    def __init__(self, ca_crt, ca_key, leaf_dir):
        self.ca_crt, self.ca_key, self.leaf_dir = ca_crt, ca_key, leaf_dir
        os.makedirs(leaf_dir, mode=0o700, exist_ok=True)
        self._cache = {}
        self._ca_stamp = self._stamp()

    def _crl_url(self):
        """Set by the Windows relay (crl.url next to the CA): leaves then name the CA's
        revocation list, which Windows apps that check revocation need."""
        try:
            with open(os.path.join(os.path.dirname(self.ca_crt), "crl.url")) as fh:
                return fh.read().strip() or None
        except OSError:
            return None

    def _made_by_python(self):
        """Leaves are made by the same tool as their CA: x509lite writes PKCS#1 keys."""
        try:
            with open(self.ca_key) as fh:
                return "BEGIN RSA PRIVATE KEY" in fh.read(64)
        except OSError:
            return pure_python()

    def _fresh(self, host):
        hit = self._cache.get(host)
        if hit and os.path.exists(hit[0]) and self._ca_stamp == self._stamp():
            return hit
        return None

    def _stamp(self):
        try:
            return os.path.getmtime(self.ca_crt)
        except OSError:
            return None

    def leaf(self, host):
        """Return (cert_path, key_path) for host, issuing it if needed. A CA replaced while
        the proxy runs (a relay site added on Windows) is noticed: its leaves are re-made."""
        hit = self._fresh(host)
        if hit:
            return hit
        with _lock:
            hit = self._fresh(host)
            if hit:
                return hit
            if self._ca_stamp != self._stamp():
                self._cache.clear()
                self._ca_stamp = self._stamp()
            # ".v2": leaves since 0.6.1 carry key identifiers (strict clients, e.g. Python
            # 3.13+, refuse a leaf without an Authority Key Identifier); older ones are re-issued.
            crt = os.path.join(self.leaf_dir, host + ".v2.crt")
            key = os.path.join(self.leaf_dir, host + ".v2.key")
            os.makedirs(self.leaf_dir, mode=0o700, exist_ok=True)
            stale = not (os.path.exists(crt) and os.path.exists(key)) or _expires_soon(crt) \
                or os.path.getmtime(crt) < (self._ca_stamp or 0)          # made by an older CA
            if stale and self._made_by_python():
                from . import x509lite
                with open(self.ca_crt) as fh:
                    ca_pem = fh.read()
                with open(self.ca_key) as fh:
                    ca_key = fh.read()
                cert_pem, key_pem = x509lite.make_leaf(host, ca_pem, ca_key, crl_url=self._crl_url())
                tmp = os.path.join(self.leaf_dir, f".tmp-{host}-{os.getpid()}")
                x509lite.write_private(tmp + ".key", key_pem)
                with open(tmp + ".crt", "w") as fh:
                    fh.write(cert_pem)
                os.replace(tmp + ".key", key)
                os.replace(tmp + ".crt", crt)
            elif stale:
                tmp = os.path.join(self.leaf_dir, f".tmp-{host}-{os.getpid()}")
                ext = tmp + ".ext"
                with open(ext, "w") as fh:
                    fh.write(f"subjectAltName=DNS:{host}\nbasicConstraints=CA:FALSE\n"
                             "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
                             "keyUsage=digitalSignature,keyEncipherment\n"
                             "extendedKeyUsage=serverAuth\n")
                _run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp + ".key",
                      "-out", tmp + ".csr", "-subj", f"/CN={host}"])
                _run(["openssl", "x509", "-req", "-in", tmp + ".csr", "-CA", self.ca_crt,
                      "-CAkey", self.ca_key, "-set_serial", "0x" + secrets.token_hex(8),
                      "-out", tmp + ".crt", "-days", "30", "-sha256", "-extfile", ext])
                os.replace(tmp + ".key", key)
                os.replace(tmp + ".crt", crt)
                for f in (tmp + ".csr", ext):
                    os.unlink(f)
            self._cache[host] = (crt, key)
            return crt, key


def build_bundle(system_bundle, ca_crt, out_path):
    """Public roots plus the local CA. Needed for env vars that REPLACE the default bundle."""
    with open(system_bundle, "rb") as a, open(ca_crt, "rb") as b:
        data = a.read() + b"\n" + b.read()
    tmp = f"{out_path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, out_path)
    return out_path
