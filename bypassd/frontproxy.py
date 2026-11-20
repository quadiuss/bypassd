"""Explicit-proxy front end: SOCKS5 and HTTP (CONNECT and plain) on 127.0.0.1.

Used where there is no network namespace to capture traffic in (Windows), and anywhere a program
can simply be pointed at a proxy. Every HTTPS connection goes through the same per-site chain as
the transparent proxy (direct, split, Tor), so the behaviour is the same; only the way traffic
reaches the proxy differs.
"""
import ipaddress
import socket
import struct
import sys
import threading

from .proxy import Proxy, dial, is_sinkhole, log, pipe

TLS_PORTS = {443}


def resolve(host, port):
    """An address for host, IPv4 first (networks without working IPv6 make v6 dials hang)."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            return socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)[0][4][0]
        except OSError:
            continue
    raise OSError(f"cannot resolve {host}")


def _recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            raise ConnectionError("client closed")
        buf += d
    return buf


def _read_head(c, limit=65536):
    """HTTP request head (up to the blank line) and any bytes after it."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d:
            raise ConnectionError("client closed")
        buf += d
        if len(buf) > limit:
            raise ValueError("request head too large")
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head.decode("latin1"), rest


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
        head, rest = _read_head(c)
        line, *headers = head.split("\r\n")
        method, target, version = line.split(" ", 2)
        if method.upper() == "CONNECT":
            host, port = _split_hostport(target, 443)
            self._connect(c, host, port,
                          ok=b"HTTP/1.1 200 Connection established\r\n\r\n",
                          fail=b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                          early=rest)
            return
        # Plain HTTP through the proxy: absolute URI -> origin form, forwarded unchanged.
        if not target.lower().startswith("http://"):
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        hostport, _, path = target[7:].partition("/")
        host, port = _split_hostport(hostport, 80)
        kept = [h for h in headers if not h.lower().startswith(("proxy-connection:", "proxy-authorization:"))]
        req = "\r\n".join([f"{method} /{path} {version}", *kept]) + "\r\n\r\n"
        up = dial(resolve(host, port), port)
        up.sendall(req.encode("latin1") + rest)
        self._splice(c, up)

    # ------------------------------------------------------------------ routing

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
        if port not in TLS_PORTS:
            try:
                up = dial(ip, port)
            except OSError as e:
                log(f"{host}:{port} connect failed: {type(e).__name__}")
                c.sendall(fail)
                return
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
