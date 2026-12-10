"""Runtime reachability probes, per host. Decides which mode actually works.

A candidate counts as working only if (a) the TLS handshake completes with the
given SNI and (b) an HTTP request for the host returns a 2xx or 3xx status.
A completed handshake alone is not enough: an edge can accept a decoy SNI and
still answer 403 for the real Host.
"""
import json
import os
import socket
import ssl
import struct
import threading
import time

from . import hostdial

SO_MARK = 36


def _mark(s, mark):
    try:
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
    except OSError:
        pass
    return s


def http_ok(ip, port, sni, host, path="/", timeout=5, mark=1):
    """True if TLS(sni) to ip completes and GET path with Host:host returns 2xx/3xx."""
    raw = _mark(socket.socket(socket.AF_INET, socket.SOCK_STREAM), mark)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False          # we test reachability, the app verifies the cert
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=sni)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bypassd-probe\r\n"
                  "Connection: close\r\n\r\n".encode())
        line = s.recv(256).split(b"\r\n")[0].decode("latin1", "replace")
        s.close()
        parts = line.split()
        return len(parts) >= 2 and parts[1].isdigit() and 200 <= int(parts[1]) < 400
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


# ---------------------------------------------------------------- split (desync) strategies
#
# A DPI box that resets or intercepts a TLS connection often inspects only the first packet or
# the first TLS record. Splitting the ClientHello changes what it sees. The server reassembles
# the bytes, so the TLS session is the real one, with the real certificate.
SPLIT_STRATEGIES = ("plain", "tcp1", "tls1", "tlssni", "head8", "bytewise", "bytewise_slow")
# head8: the first 8 bytes one per write, then the rest. Measured from the host side (see
# hostdial): 6+ single-byte pieces 10 ms apart pass the inspection reliably; 8 leaves a margin.
HEAD_SHORT = 8
# Covers the TLS record header, handshake header, version and random (43 bytes). Measured inside
# the namespace: shorter heads fail, and 43 bytes with 10 ms pauses works reliably (pasta merges
# writes that arrive closer together than that).
BYTEWISE_HEAD = 43


def _split_record(rec, at):
    """Split one TLS record into two valid records at payload offset `at`."""
    typ, ver = rec[0], rec[1:3]
    payload = rec[5:5 + struct.unpack("!H", rec[3:5])[0]]
    a, b = payload[:at], payload[at:]
    return (bytes([typ]) + ver + struct.pack("!H", len(a)) + a,
            bytes([typ]) + ver + struct.pack("!H", len(b)) + b)


def split_hello(hello, host, strategy):
    """Chunks to send the client's ClientHello in, for one strategy. Falls back to a TCP split."""
    if strategy == "plain":
        return [hello]
    if strategy == "head8":
        head = [hello[i:i + 1] for i in range(min(HEAD_SHORT, len(hello)))]
        return head + [hello[HEAD_SHORT:]] if len(hello) > HEAD_SHORT else head
    if strategy in ("bytewise", "bytewise_slow"):
        # The first BYTEWISE_HEAD bytes one per write (each becomes its own TCP segment, so the
        # inspection box never sees the start of the handshake in one piece); the rest in one write.
        head = [hello[i:i + 1] for i in range(min(BYTEWISE_HEAD, len(hello)))]
        return head + [hello[BYTEWISE_HEAD:]] if len(hello) > BYTEWISE_HEAD else head
    tcp1 = [hello[:1], hello[1:]]
    if strategy == "tcp1" or hello[:1] != b"\x16" or len(hello) < 6:
        return tcp1
    if struct.unpack("!H", hello[3:5])[0] != len(hello) - 5:
        return tcp1                      # more than one record: keep it simple
    if strategy == "tls1":
        at = 1
    elif strategy == "tlssni":
        pos = hello.find(host.encode())
        if pos < 6:
            return tcp1
        at = pos - 5
    else:
        return tcp1
    return list(_split_record(hello, at))


def gap_for(strategy):
    """Pause between split writes: long enough that each write stays its own segment through the
    namespace bridge (pasta merges closer writes). The needed pause differs by host, so there is
    a fast and a slow variant; the probe picks whichever works."""
    return {"head8": 0.01, "bytewise": 0.01, "bytewise_slow": 0.03}.get(strategy, 0.05)


def split_socket(ip, port, strategy, timeout):
    """A connected socket for sending a split ClientHello. From the host side when the launcher
    offers it (writes stay separate segments), otherwise from inside the namespace."""
    if strategy != "plain" and hostdial.available():
        try:
            s = hostdial.connect(ip, port, timeout)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return s
        except OSError:
            pass
    s = _mark(socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM), 1)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
    except OSError:
        s.close()
        raise
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def send_split(sock, hello, host, strategy):
    chunks = split_hello(hello, host, strategy)
    for i, chunk in enumerate(chunks):
        sock.sendall(chunk)
        if i + 1 < len(chunks):
            time.sleep(gap_for(strategy))


# A server that does not support the key exchange the client guessed answers the first
# ClientHello with a HelloRetryRequest: a ServerHello whose random is this fixed value. The
# client then sends a second ClientHello, which names the site again.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def is_hello_retry(data):
    """True if `data` starts with a HelloRetryRequest record."""
    return len(data) >= 43 and data[0] == 22 and data[5] == 2 and data[11:43] == HRR_RANDOM


def _is_client_hello_record(rec):
    return len(rec) > 5 and rec[0] == 22 and rec[5] == 1


def send_flight(sock, data, host, strategy):
    """Send what the TLS library wrote. A ClientHello record in it (the second one, after a
    HelloRetryRequest) is split like the first; everything else goes as it is."""
    i = 0
    while i + 5 <= len(data):
        end = i + 5 + int.from_bytes(data[i + 3:i + 5], "big")
        rec = data[i:end]
        if strategy != "plain" and _is_client_hello_record(rec):
            if i:
                sock.sendall(data[:i])
            send_split(sock, rec, host, strategy)
            if end < len(data):
                sock.sendall(data[end:])
            return
        i = end
    sock.sendall(data)


def client_handshake(obj, inc, out, raw, host, strategy):
    """Finish a client handshake over memory buffers. Whatever the TLS library writes is sent
    after EVERY step: after a HelloRetryRequest it writes a second ClientHello, which must go
    out before waiting for the server again (otherwise both sides wait until the timeout).
    True when done, False if the server closed."""
    while True:
        try:
            obj.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        pending = out.read()
        if pending:
            send_flight(raw, pending, host, strategy)
        if done:
            return True
        data = raw.recv(65536)
        if not data:
            return False
        inc.write(data)


def resend_split_hello(c, up, host, strategy, timeout=10):
    """The app got a HelloRetryRequest through a split connection: its second ClientHello
    (often after a ChangeCipherSpec record) names the site too, so it is split as well. Data
    is passed on record by record until that ClientHello. False if the app closed."""
    buf = b""
    c.settimeout(timeout)
    try:
        while True:
            while len(buf) >= 5:
                end = 5 + int.from_bytes(buf[3:5], "big")
                if len(buf) < end:
                    break
                rec, buf = buf[:end], buf[end:]
                if _is_client_hello_record(rec):
                    send_split(up, rec, host, strategy)
                    if buf:
                        up.sendall(buf)
                    return True
                up.sendall(rec)
            if buf and buf[0] not in (20, 21, 22, 23):
                up.sendall(buf)         # not TLS records: nothing to split
                return True
            d = c.recv(65536)
            if not d:
                if buf:
                    up.sendall(buf)
                return False
            buf += d
    finally:
        c.settimeout(None)


_VERIFY_CTX = None
_VERIFY_LOCK = threading.Lock()


def verify_context():
    """One shared verifying TLS context. Building one loads the whole system CA store (tens of
    ms of CPU); a race runs many checks at once, so making one per check stalled all of them."""
    global _VERIFY_CTX
    with _VERIFY_LOCK:
        if _VERIFY_CTX is None:
            _VERIFY_CTX = ssl.create_default_context()
        return _VERIFY_CTX


_RELAY_CTX = None


def relay_context():
    """Verifies the chain against the public roots but not the name: the relay asks with a
    decoy name (or none) and checks the certificate against the real one itself."""
    global _RELAY_CTX
    with _VERIFY_LOCK:
        if _RELAY_CTX is None:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
            # Measured at IISc (2026-11-24): a nameless TLS 1.3 handshake from Python to Ubisoft's
            # DMX is cut, the same handshake in TLS 1.2 gets the real certificate.
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            _RELAY_CTX = ctx
        return _RELAY_CTX


def cert_matches(cert, host):
    """Is `cert` (SSLSocket.getpeercert()) valid for `host`? DNS SANs, one-label wildcards."""
    host = host.lower().rstrip(".")
    names = [v.lower() for k, v in (cert or {}).get("subjectAltName", ()) if k == "DNS"]
    for n in names:
        if n == host:
            return True
        if n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:] and n.count(".") >= 2:
            return True
    return False


def relay_ok(ip, port, sni, host, path=None, timeout=5, mark=1):
    """Does `ip` answer a handshake that asks for `sni` (None: no name) with a certificate the
    public roots accept and that is valid for the real `host`? (A network that intercepts would
    present its own certificate: refused.)"""
    raw = _mark(socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM), mark)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        s = relay_context().wrap_socket(raw, server_hostname=sni or None)
        ok = cert_matches(s.getpeercert(), host)
        s.close()
        return ok
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def verified_tls(ip, host, strategy="plain", timeout=6, port=443):
    """Does a TLS handshake to `host` at `ip`, ClientHello sent per `strategy`, complete with a
    certificate the public roots accept? True / "intercepted" / False (reset, EOF, timeout).
    One round trip shorter than verified_http: used by the race, where speed matters."""
    try:
        raw = split_socket(ip, port, strategy, timeout)
    except OSError:
        return False
    try:
        ctx = verify_context()
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname=host)
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        send_split(raw, out.read(), host, strategy)
        return client_handshake(obj, inc, out, raw, host, strategy)
    except ssl.SSLCertVerificationError:
        return "intercepted"
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def verified_http(ip, host, path="/", strategy="plain", timeout=6, any_status=False):
    """Does a verified TLS session to `host` at `ip` complete, with the ClientHello sent per
    `strategy`, and does GET `path` answer? The certificate MUST verify for `host`: a network
    that substitutes its own certificate fails here.

    any_status=False  the answer must be 2xx/3xx (proves the content is served)
    any_status=True   any HTTP status counts (proves the path is not blocked: a real server
                      answered over a verified session; a 403 for "/" is still reachable)
    """
    try:
        raw = split_socket(ip, 443, strategy, timeout)
    except OSError:
        return False
    try:
        ctx = verify_context()
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname=host)
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = out.read()
        send_split(raw, hello, host, strategy)
        if not client_handshake(obj, inc, out, raw, host, strategy):
            return False
        obj.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bypassd-probe\r\n"
                  "Connection: close\r\n\r\n".encode())
        raw.sendall(out.read())
        line = b""
        while b"\r\n" not in line:
            try:
                chunk = obj.read(256)
            except ssl.SSLWantReadError:
                data = raw.recv(65536)
                if not data:
                    break
                inc.write(data)
                continue
            if not chunk:
                break
            line += chunk
        parts = line.split(b"\r\n")[0].decode("latin1", "replace").split()
        if len(parts) < 2 or not parts[1].isdigit():
            return False
        code = int(parts[1])
        return 100 <= code < 600 if any_status else 200 <= code < 400
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def _socks_connect(socks, host, port, timeout):
    """Open a SOCKS5 CONNECT by domain name (the exit resolves the name, not us)."""
    from .socks5 import connect
    phost, pport = socks.rsplit(":", 1)
    return connect(phost, int(pport), host, port, timeout=timeout)


def http_ok_socks(socks, host, path="/", timeout=20):
    """True if TLS(host) through a SOCKS5 exit completes and GET path returns 2xx/3xx.

    This is the same test as http_ok, but the connection goes through a tunnel tier.
    """
    try:
        raw = _socks_connect(socks, host, 443, timeout)
    except OSError:
        return False
    try:
        raw.settimeout(timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bypassd-probe\r\n"
                  "Connection: close\r\n\r\n".encode())
        line = s.recv(256).split(b"\r\n")[0].decode("latin1", "replace")
        s.close()
        parts = line.split()
        return len(parts) >= 2 and parts[1].isdigit() and 200 <= int(parts[1]) < 400
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def v4_addresses(host, first_ip=None):
    """First IP (the one the client resolved) followed by all other A records."""
    ips = [first_ip] if first_ip and ":" not in first_ip else []
    try:
        for a in socket.gethostbyname_ex(host)[2]:
            if a not in ips:
                ips.append(a)
    except OSError:
        pass
    return ips


class Cache:
    """Verdicts persisted to disk. Entries expire, because CDN mappings move."""

    def __init__(self, path, ttl=600):
        self.path, self.ttl = path, ttl
        self.lock = threading.RLock()   # proxy threads read and write concurrently
        self.data = {}
        try:
            with open(path) as fh:
                self.data = json.load(fh)
        except (OSError, ValueError):
            self.data = {}
        self._clean_stale_tmp()

    def _clean_stale_tmp(self, age=3600):
        """Temp files of saves that were cut short (a killed run) are removed after an hour."""
        import glob
        for f in glob.glob(glob.escape(self.path) + ".*.tmp"):
            try:
                if time.time() - os.path.getmtime(f) > age:
                    os.unlink(f)
            except OSError:
                pass

    def get(self, key):
        with self.lock:
            e = self.data.get(key)
        if e and time.time() - e["t"] < e.get("ttl", self.ttl):
            return e["v"]
        return None

    def put(self, key, value, ttl=None):
        entry = {"t": time.time(), "v": value}
        if ttl is not None:
            entry["ttl"] = ttl
        with self.lock:
            self.data[key] = entry
            self._save()

    def delete(self, key):
        with self.lock:
            if self.data.pop(key, None) is not None:
                self._save()

    def _save(self):
        # Caller holds the lock. Serialize a snapshot: another thread changing the dict while
        # json.dump walks it raised "dictionary changed size during iteration".
        text = json.dumps(dict(self.data))
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            with open(tmp, "w") as fh:
                fh.write(text)
            for attempt in range(5):
                try:
                    os.replace(tmp, self.path)
                    return
                except PermissionError:  # Windows: another process has the file open briefly
                    time.sleep(0.05 * (attempt + 1))
        except OSError:
            pass                         # a verdict not saved is relearned; never break a flow
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


def direct_status(ip, port, host, timeout=6, mark=1):
    """Can this host be reached directly with a certificate the public roots accept?

    "ok"          handshake verified
    "blocked"     reset / EOF / timeout before or during the handshake
    "intercepted" a certificate that does not verify (e.g. the network's own inspection CA)
    """
    raw = _mark(socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM), mark)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        s = verify_context().wrap_socket(raw, server_hostname=host)
        s.close()
        return "ok"
    except ssl.SSLCertVerificationError:
        return "intercepted"
    except (OSError, ssl.SSLError):
        return "blocked"
    finally:
        try:
            raw.close()
        except OSError:
            pass
