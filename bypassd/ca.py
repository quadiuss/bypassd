"""Local CA with name constraints, and per-host leaf issuance via openssl.

The CA is limited (X.509 nameConstraints) to the domains in the config, so a
leaked key can only mint certificates for those names if a client enforces
constraints (OpenSSL and most modern TLS stacks do).
"""
import os
import secrets
import subprocess
import threading

_lock = threading.Lock()


def _run(args, **kw):
    subprocess.run(args, check=True, capture_output=True, timeout=60, **kw)


def init_ca(ca_dir, constrained_domains):
    os.makedirs(ca_dir, mode=0o700, exist_ok=True)
    crt = os.path.join(ca_dir, "ca.crt")
    key = os.path.join(ca_dir, "ca.key")
    if os.path.exists(crt) and os.path.exists(key):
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
            "-sha256", "-keyout", key, "-out", crt, "-subj", "/CN=bypassd local CA/O=bypassd"]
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

    def leaf(self, host):
        """Return (cert_path, key_path) for host, issuing it if needed."""
        if host in self._cache:
            return self._cache[host]
        with _lock:
            if host in self._cache:
                return self._cache[host]
            # ".v2": leaves since 0.6.1 carry key identifiers (strict clients, e.g. Python
            # 3.13+, refuse a leaf without an Authority Key Identifier); older ones are re-issued.
            crt = os.path.join(self.leaf_dir, host + ".v2.crt")
            key = os.path.join(self.leaf_dir, host + ".v2.key")
            if not (os.path.exists(crt) and os.path.exists(key)) or _expires_soon(crt):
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
