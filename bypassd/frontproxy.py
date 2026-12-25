"""Explicit-proxy front end: SOCKS5 and HTTP (CONNECT and plain) on 127.0.0.1.

Used where there is no network namespace to capture traffic in (Windows), and anywhere a program
can simply be pointed at a proxy. Every HTTPS connection goes through the same per-site chain as
the transparent proxy (direct, split, Tor), so the behaviour is the same; only the way traffic
reaches the proxy differs.
"""
import ipaddress
import re
import socket
import struct
import sys
import threading
import time

from .proxy import Proxy, dial, is_sinkhole, log, pipe

TLS_PORTS = {443}


def resolve(host, port):
    """An address for host, IPv4 first (networks without working IPv6 make v6 dials hang)."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    for attempt in range(2):
        for fam in (socket.AF_INET, socket.AF_INET6):
            try:
                ip = socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)[0][4][0]
                _RESOLVED[host] = ip
                return ip
            except OSError:
                continue
        if attempt == 0:
            time.sleep(0.4)             # a DNS hiccup (seen on Windows: many names at once)
    if host in _RESOLVED:
        return _RESOLVED[host]          # the last address that worked, rather than failing
    raise OSError(f"cannot resolve {host}")


_RESOLVED = {}


def dial_any(host, ip, port):
    """Connect to `ip`; if it does not answer, try the name's other addresses, as a program
    connecting by itself would."""
    try:
        return dial(ip, port, timeout=8)
    except OSError as first:
        try:
            infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except OSError:
            raise first from None
        others = list(dict.fromkeys(i[4][0] for i in infos if i[4][0] != ip))
        others.sort(key=lambda a: ":" in a)
        for other in others[:2]:
            try:
                return dial(other, port, timeout=6)
            except OSError:
                continue
        raise first from None


def _recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            raise ConnectionError("client closed")
        buf += d
    return buf


def _split_hostport(s, default):
    if s.startswith("["):                       # [v6]:port
        h, _, p = s[1:].partition("]")
        return h, int(p[1:]) if p.startswith(":") else default
    if s.count(":") == 1:
        h, p = s.split(":")
        return h, int(p)
    return s, default


class FrontProxy(Proxy):
    def handle(self, c):
        try:
            c.settimeout(30)
            first = c.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first == b"\x05":
                self._socks5(c)
            else:
                self._http(c)
        except Exception as e:  # one bad flow is not fatal
            log(f"front conn error: {type(e).__name__}: {e}")
        finally:
            try:
                c.close()
            except OSError:
                pass

    # ------------------------------------------------------------------ protocols

    def _socks5(self, c):
        _ver, n = _recv_exact(c, 2)
        methods = _recv_exact(c, n)
        if 0 not in methods:
            c.sendall(b"\x05\xff")
            return
        c.sendall(b"\x05\x00")
        ver, cmd, _rsv, atyp = _recv_exact(c, 4)
        if atyp == 1:
            host = socket.inet_ntoa(_recv_exact(c, 4))
        elif atyp == 3:
            host = _recv_exact(c, _recv_exact(c, 1)[0]).decode("idna")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, _recv_exact(c, 16))
        else:
            c.sendall(b"\x05\x08\x00\x01" + bytes(6))
            return
        port = struct.unpack("!H", _recv_exact(c, 2))[0]
        if ver != 5 or cmd != 1:                 # CONNECT only
            c.sendall(b"\x05\x07\x00\x01" + bytes(6))
            return
        self._connect(c, host, port,
                      ok=b"\x05\x00\x00\x01" + bytes(6),
                      fail=b"\x05\x04\x00\x01" + bytes(6))

    def _http(self, c):
        rd = _Reader(c)
        upstreams = {}
        try:
            while True:
                try:
                    c.settimeout(60)                        # idle between requests
                    head = rd.head()
                    c.settimeout(None)                      # a slow reader is not an error
                except (ConnectionError, socket.timeout):
                    return                                  # client done (keep-alive closed or idle)
                line, *headers = head.split("\r\n")
                method, target, version = line.split(" ", 2)
                if method.upper() == "CONNECT":
                    host, port = _split_hostport(target, 443)
                    self._connect(c, host, port,
                                  ok=b"HTTP/1.1 200 Connection established\r\n\r\n",
                                  fail=b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                                  early=rd.take())
                    return
                if not self._forward(c, rd, method, target, version, headers, upstreams):
                    return
        finally:
            for up in upstreams.values():
                try:
                    up.close()
                except OSError:
                    pass

    def _forward(self, c, rd, method, target, version, headers, upstreams):
        """One plain-HTTP request and its response. False when the client connection must end."""
        if not target.lower().startswith("http://"):
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        hostport, path = re.match(r"([^/?#]*)(.*)", target[7:], re.S).groups()
        path = path if path.startswith("/") else "/" + path      # http://host?query is allowed
        host, port = _split_hostport(hostport, 80)
        hdr = _Headers(headers)
        try:
            ip = resolve(host, port)
        except OSError as e:
            log(f"{host}:{port} {e}")
            ip = None
        if ip is None or is_sinkhole(ip):
            c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        key = (host, port)

        def connect():
            try:
                s = dial_any(host, ip, port)
            except OSError as e:
                log(f"{host}:{port} connect failed: {type(e).__name__}")
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return None
            upstreams[key] = s              # no read timeout: long polls and slow streams are fine
            return s

        reused = key in upstreams
        up = upstreams.get(key) or connect()
        if up is None:
            return False
        client_close = hdr.wants_close(version)
        upgrade = "upgrade" in hdr.get("connection", "").lower() and hdr.get("upgrade")
        kept = [h for h in headers if not h.lower().startswith(("proxy-connection:", "proxy-authorization:",
                                                                  "host:", "expect:"))]
        req = "\r\n".join([f"{method} {path} {version}", f"Host: {hostport}", *kept]) + "\r\n\r\n"
        has_body = ("chunked" in hdr.get("transfer-encoding").lower()
                    or hdr.get("content-length", "0") not in ("", "0"))
        if has_body and "100-continue" in hdr.get("expect").lower():
            c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")       # it waits for this before the body
        try:
            up.sendall(req.encode("latin1"))
            _copy_body(rd, up, hdr, request=True)
            urd = _Reader(up)
            rhead = urd.head()
        except ConnectionError:            # closed or reset; a timeout is not retried
            if not reused or has_body or method.upper() not in ("GET", "HEAD", "OPTIONS"):
                raise
            # The server closed an idle kept-alive connection before answering: a safe request
            # (no body, no side effects) is sent once more on a new connection.
            upstreams.pop(key).close()
            up = connect()
            if up is None:
                return False
            up.sendall(req.encode("latin1"))
            urd = _Reader(up)
            rhead = urd.head()
        while True:
            c.sendall(rhead.encode("latin1") + b"\r\n\r\n")
            status = int(rhead.split(" ", 2)[1])
            if status == 101 and upgrade:               # WebSocket and friends: raw bytes from here
                if urd.buf:
                    c.sendall(urd.take())
                if rd.buf:
                    up.sendall(rd.take())
                self._splice(c, up)
                upstreams.pop(key, None)
                return False
            if 100 <= status < 200:
                rhead = urd.head()
                continue
            break
        log(f"{host}:{port} -> plain http {method} {status}")   # `bypass report`: is port 80 used?
        rhdr = _Headers(rhead.split("\r\n")[1:])
        no_body = method.upper() == "HEAD" or status in (204, 304)
        complete = True if no_body else _copy_body(urd, c, rhdr, request=False)
        if not complete or rhdr.wants_close(rhead.split(" ", 1)[0]) or urd.buf:
            upstreams.pop(key).close()
        return complete and not client_close

    # ------------------------------------------------------------------ routing

    def client_program(self, c):
        """The listed (excluded) program this connection comes from, or None. Windows only."""
        if not self.exclusions.apps:
            return None
        from . import wintcp
        try:
            return wintcp.excluded_client(c.getpeername()[1], self.listen_port, self.exclusions)
        except (OSError, AttributeError):
            return None

    def _connect(self, c, host, port, ok, fail, early=b""):
        try:
            ip = resolve(host, port)
        except OSError as e:
            log(f"{host}:{port} {e}")
            c.sendall(fail)
            return
        if is_sinkhole(ip):
            c.sendall(fail)            # blocked by a DNS filter: refuse at once
            return
        hint = None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            hint = host.lower().rstrip(".")
        why = self.leave_alone(ip, hint, c) or (None if port in TLS_PORTS else "not a TLS port")
        if why:
            try:
                up = dial_any(host, ip, port)
            except OSError as e:
                log(f"{host}:{port} connect failed: {type(e).__name__}")
                c.sendall(fail)
                return
            log(f"{host}:{port} -> passthrough ({why})")
            c.sendall(ok)
            if early:
                up.sendall(early)
            self._splice(c, up)
            return
        # HTTPS: answer the client first, then read its ClientHello and run the per-site chain.
        c.sendall(ok)
        if early:
            c = _Prefixed(c, early)
        self.route(c, ip, port, hint)

    @staticmethod
    def _splice(c, up):
        c.settimeout(None)
        up.settimeout(None)
        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join()
        up.close()

    # ------------------------------------------------------------------ server

    def serve_forever(self, port, host="127.0.0.1", ready=None):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform != "win32":
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(256)
        self.listen_port = srv.getsockname()[1]
        log(f"proxy on {host}:{self.listen_port} (SOCKS5 and HTTP)")
        if ready:
            ready(self.listen_port)
        self.start_prewarm()
        self._srv = srv
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def start(self, port=0, host="127.0.0.1"):
        """Serve in a background thread; returns the port once listening."""
        got = threading.Event()
        box = {}

        def ready(p):
            box["port"] = p
            got.set()

        threading.Thread(target=self.serve_forever, args=(port, host, ready), daemon=True).start()
        if not got.wait(10):
            raise OSError("proxy did not start")
        return box["port"]

    def stop(self):
        srv = getattr(self, "_srv", None)
        if srv is not None:
            srv.close()


class _Reader:
    """Buffered reads from a socket: whole header blocks, exact lengths, lines."""

    def __init__(self, sock):
        self.s, self.buf = sock, b""

    def _more(self):
        d = self.s.recv(65536)
        if not d:
            raise ConnectionError("closed")
        self.buf += d

    def head(self, limit=65536):
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > limit:
                raise ValueError("header block too large")
            self._more()
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        return head.decode("latin1")

    def line(self):
        while b"\r\n" not in self.buf:
            if len(self.buf) > 4096:
                raise ValueError("line too long")
            self._more()
        ln, self.buf = self.buf.split(b"\r\n", 1)
        return ln

    def chunks(self, n):
        """Yield exactly n bytes, as they arrive."""
        while n > 0:
            if not self.buf:
                self._more()
            part, self.buf = self.buf[:n], self.buf[n:]
            n -= len(part)
            yield part

    def until_close(self):
        if self.buf:
            yield self.take()
        while True:
            d = self.s.recv(65536)
            if not d:
                return
            yield d

    def take(self):
        out, self.buf = self.buf, b""
        return out


class _Headers:
    def __init__(self, lines):
        self.d = {}
        for h in lines:
            k, _, v = h.partition(":")
            self.d.setdefault(k.strip().lower(), v.strip())

    def get(self, k, default=""):
        return self.d.get(k, default)

    def wants_close(self, version):
        conn = self.get("connection").lower()
        if "close" in conn:
            return True
        return version.upper() == "HTTP/1.0" and "keep-alive" not in conn


def _copy_body(src, dst, hdr, request):
    """Copy one message body from reader src to socket dst. False when its end is the
    connection's end (no length given), so the connection cannot be reused."""
    if "chunked" in hdr.get("transfer-encoding").lower():
        while True:
            size_line = src.line()
            dst.sendall(size_line + b"\r\n")
            size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                while True:                              # trailers, then the blank line
                    t = src.line()
                    dst.sendall(t + b"\r\n")
                    if not t:
                        return True
            for part in src.chunks(size + 2):
                dst.sendall(part)
    length = hdr.get("content-length")
    if length.isdigit():
        for part in src.chunks(int(length)):
            dst.sendall(part)
        return True
    if request:
        return True                                      # a request without a length has no body
    for part in src.until_close():
        dst.sendall(part)
    return False


class _Prefixed:
    """A socket whose first reads return bytes the client already sent (after CONNECT)."""

    def __init__(self, sock, prefix):
        self._s, self._p = sock, prefix

    def recv(self, n, *flags):
        if self._p:
            out, self._p = self._p[:n], self._p[n:]
            return out
        return self._s.recv(n, *flags)

    def __getattr__(self, name):
        return getattr(self._s, name)
