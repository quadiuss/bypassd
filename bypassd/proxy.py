"""Transparent TLS proxy: reads the original destination, parses SNI, applies policy.

Modes per connection:
  passthrough  bytes spliced unchanged to the original destination
  decoy        TLS terminated locally (leaf signed by our CA), re-dialed to the
               chosen edge IP with a decoy SNI, plaintext relayed
  tunnel       bytes handed to the configured SOCKS5 exit, which dials the host
Upstream sockets carry SO_MARK so the nft redirect rule skips them.
"""
import argparse
import os
import socket
import ssl
import struct
import sys
import threading
import time

from . import sni as sniparse
from .ca import LeafIssuer
from .policy import Policy, load_config
from .probe import SPLIT_STRATEGIES, _mark
from .socks5 import connect as socks_connect

SO_ORIGINAL_DST = 80          # SOL_IP
IP6T_SO_ORIGINAL_DST = 80     # SOL_IPV6
LOG_LOCK = threading.Lock()
_LOG_STREAM = None             # None: stderr. The Windows launcher runs the proxy in-process.


def set_log_stream(stream):
    global _LOG_STREAM
    _LOG_STREAM = stream


def log(*a):
    with LOG_LOCK:
        print(time.strftime("%H:%M:%S"), "[bypassd]", *a, file=_LOG_STREAM or sys.stderr, flush=True)


def orig_dst(c):
    if c.family == socket.AF_INET6:
        raw = c.getsockopt(socket.IPPROTO_IPV6, IP6T_SO_ORIGINAL_DST, 28)
        return socket.inet_ntop(socket.AF_INET6, raw[8:24]), struct.unpack("!H", raw[2:4])[0]
    raw = c.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    return socket.inet_ntoa(raw[4:8]), struct.unpack("!H", raw[2:4])[0]


def dial(ip, port, mark=1, timeout=15):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = _mark(socket.socket(fam, socket.SOCK_STREAM), mark)
    s.settimeout(timeout)
    s.connect((ip, port))
    s.settimeout(None)
    return s


def pipe(a, b):
    """Copy a -> b until a ends, then pass the end on (half-close), so the peer sees it."""
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


HELPER_COMMS = {"tor"}   # bypass's own helpers: their traffic is never inspected or rerouted


def _hex_addr(ip, port, v6):
    if not v6:
        return "%08X:%04X" % (struct.unpack("<I", socket.inet_aton(ip))[0], port)
    raw = socket.inet_pton(socket.AF_INET6, ip)
    words = "".join("%08X" % struct.unpack("<I", raw[i:i + 4])[0] for i in range(0, 16, 4))
    return f"{words}:{port:04X}"


def owner_is_helper(c):
    """True if the client end of this redirected connection belongs to a helper process (Tor)."""
    try:
        peer_ip, peer_port = c.getpeername()[:2]
    except OSError:
        return False
    v6 = ":" in peer_ip
    if v6 and peer_ip.startswith("::ffff:"):
        peer_ip, v6 = peer_ip[7:], False
    want = _hex_addr(peer_ip, peer_port, v6)
    inode = None
    for table in (("/proc/net/tcp6",) if v6 else ("/proc/net/tcp",)):
        try:
            with open(table) as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if parts[1] == want:
                        inode = parts[9]
                        break
        except OSError:
            pass
    if not inode:
        return False
    target = f"socket:[{inode}]"
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as fh:
                if fh.read().strip() not in HELPER_COMMS:
                    continue
            for fd in os.listdir(f"/proc/{pid}/fd"):
                if os.readlink(f"/proc/{pid}/fd/{fd}") == target:
                    return True
        except OSError:
            pass
    return False


class Proxy:
    listen_port = None

    def __init__(self, cfg, state_dir):
        self.cfg = cfg
        self.policy = Policy(cfg, os.path.join(state_dir, "verdicts.json"))
        self.leaves = LeafIssuer(os.path.join(state_dir, "ca", "ca.crt"),
                                 os.path.join(state_dir, "ca", "ca.key"),
                                 os.path.join(state_dir, "leaves"))

    def handle(self, c):
        try:
            c.settimeout(30)
            ip, port = orig_dst(c)
            if port == self.listen_port and ip in ("127.0.0.1", "::1"):
                # Not a redirected flow: a direct connection to our own listener
                # (e.g. a readiness probe). Passing it through would dial ourselves forever.
                return
            if owner_is_helper(c):
                # Tor's own relay connections: splice untouched, no checks, no rerouting.
                self.plain_splice(c, ip, port)
                return
            self.route(c, ip, port)
        except Exception as e:  # keep the proxy alive; one bad flow is not fatal
            log(f"conn error: {type(e).__name__}: {e}")
        finally:
            try:
                c.close()
            except OSError:
                pass

    def route(self, c, ip, port, hint=None):
        """Pick and run the method for one TLS flow to ip:port. `hint` is the name the client
        asked for (SOCKS5/CONNECT front end); the ClientHello's SNI wins when present.
        Does not close `c`: the caller owns it."""
        host = hint or ip
        try:
            c.settimeout(30)
            hello = sniparse.read_client_hello(c)
            name = (sniparse.parse_sni(hello) if hello[:1] == b"\x16" else None) or hint
            host = name or ip
            if ":" in ip and name:
                # IPv6 destination with a known name: use the name's IPv4 address.
                # (On networks without working IPv6 the v6 dial would hang.)
                try:
                    v4 = socket.gethostbyname(name)
                    log(f"{name}: v6 {ip} -> v4 {v4}")
                    ip = v4
                except OSError as e:
                    log(f"{name}: v4 lookup failed: {e}")
            d = self.policy.decide(host, ip, port)
            if (d.mode == "passthrough" and name and d.reason.startswith("no rule")
                    and self.cfg.get("verify_unknown", True)):
                # Not in the list: verify the direct connection once; blocked or intercepted
                # sites join the chain automatically.
                status = self.policy.check_direct(name, ip, port)
                if status != "ok":
                    self.policy.forget(name, port)
                    d = self.policy.decide_unlisted_blocked(name, ip, port)
                    d_note = f" (direct: {status})"
                else:
                    d_note = ""
            else:
                d_note = ""
            # The 30 s limit is only for reading the ClientHello. A spliced connection may sit
            # idle for minutes (keep-alive, websockets) and must keep working afterwards.
            c.settimeout(None)
            self.dispatch(c, d, ip, port, hello, host, name, d_note)
        except Exception as e:  # keep the proxy alive; one bad flow is not fatal
            log(f"conn error ({host}): {type(e).__name__}: {e}")

    def plain_splice(self, c, ip, port):
        up = dial(ip, port)
        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join()
        up.close()

    def split_passthrough(self, c, ip, port, hello, strategy, host=None):
        """Send the client's ClientHello split (see probe.split_hello), then splice untouched.
        If the network still resets it before the server answers, the same ClientHello is sent
        again on a new connection with the next stronger strategy (the server never saw it)."""
        from .probe import send_split, split_socket
        order = list(SPLIT_STRATEGIES)
        later = order[order.index(strategy) + 1:] if strategy in order else []
        sni = self._sni_of(hello)
        up, first, used = None, b"", strategy
        # The network resets a small share of splits at random: try the cached strategy twice
        # before moving to a slower one, so one unlucky reset does not slow every later
        # connection to this host for the next hour.
        for used in [strategy, strategy] + later[:2]:
            try:
                up = split_socket(ip, port, used, timeout=10)
                send_split(up, hello, sni, used)
                first = up.recv(65536)
            except OSError as e:
                log(f"{host or ip}:{port} split ({used}) failed: {type(e).__name__}")
                first = b""
            if first:
                break
            if up is not None:
                up.close()
                up = None
        if not first:
            log(f"{host or ip}:{port} unreachable: every split attempt was reset")
            return
        if used != strategy and host:
            log(f"{host}:{port} -> split now uses {used}")
            self.policy.remember_split(host, port, ip, used)
        up.settimeout(None)
        c.sendall(first)
        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join()
        up.close()

    @staticmethod
    def _sni_of(hello):
        return sniparse.parse_sni(hello) or ""

    def policy_tiers_available(self):
        return bool(self.cfg.get("desync_socks5") or self.cfg.get("tunnel_socks5"))

    def dispatch(self, c, d, ip, port, hello, host, name, note=""):
        log(f"{host}:{port} -> {d.mode}"
            + (f" via {d.via}" if d.mode == "tunnel" and d.via else "")
            + (f" via {d.ip} sni={d.decoy}" if d.mode == "decoy" else "")
            + f" ({d.reason}){note}")
        if d.mode == "passthrough":
            self.passthrough(c, ip, port, hello, host, name)
        elif d.mode == "split":
            self.split_passthrough(c, d.ip, port, hello, d.via or "tcp1", name)
        elif d.mode == "decoy":
            self.decoy(c, d.ip, port, hello, name or ip, d.decoy)
        elif d.mode == "tunnel":
            self.tunnel(c, host, port, hello, d.via or "tor")
        else:
            log(f"{host}:{port} unreachable: {d.reason}")

    def passthrough(self, c, ip, port, hello, host=None, name=None):
        host = host or ip
        is_tls = hello[:1] == b"\x16"
        first = None
        try:
            up = dial(ip, port, timeout=10)
            up.sendall(hello)
            if is_tls:
                # A TLS server always answers a ClientHello. A reset, EOF or silence here
                # means the network blocked this connection: run the chain for it.
                up.settimeout(10)
                first = up.recv(65536)
                if not first:
                    raise ConnectionResetError("closed before the server answered")
                up.settimeout(None)
        except OSError as e:
            if not is_tls or not name:
                if is_tls:
                    log(f"{host}:{port} unreachable ({type(e).__name__}); no name to retry with")
                return
            self.policy.forget(name, port)
            d = self.policy.decide_unlisted_blocked(name, ip, port)
            if d.mode == "passthrough":
                log(f"{host}:{port} unreachable ({type(e).__name__})")
                return
            self.dispatch(c, d, ip, port, hello, host, name,
                          f" (direct: reset, {type(e).__name__})")
            return
        if first:
            c.sendall(first)
        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join()
        up.close()

    def tunnel(self, c, host, port, hello, via="tor"):
        endpoint = self.cfg.get("desync_socks5") if via == "desync" else self.cfg.get("tunnel_socks5")
        proxy_host, proxy_port = endpoint.rsplit(":", 1)
        up = socks_connect(proxy_host, int(proxy_port), host, port)
        up.sendall(hello)
        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join()
        up.close()

    def decoy(self, c, edge_ip, port, hello, host, decoy_sni):
        crt, key = self.leaves.leaf(host)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = sctx.wrap_bio(inc, out, server_side=True)
        inc.write(hello)

        def flush():
            d = out.read()
            if d:
                c.sendall(d)

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                flush()
                d = c.recv(65536)
                if not d:
                    self._untrusted(host, port)
                    return
                inc.write(d)
            except ssl.SSLError:
                self._untrusted(host, port)
                return
        flush()
        log(f"{host}: local TLS up; dialing {edge_ip}")

        up_raw = dial(edge_ip, port)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        up = ctx.wrap_socket(up_raw, server_hostname=decoy_sni)
        # Application data that arrived in the same packet as the client's Finished is
        # already buffered in the TLS engine. Drain it now, or it is never forwarded.
        while True:
            try:
                pt = tls.read(65536)
            except (ssl.SSLWantReadError, ssl.SSLZeroReturnError):
                break
            if not pt:
                break
            up.sendall(pt)
        lock = threading.Lock()
        sent = {"n": 0}

        def c2u():
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    with lock:
                        inc.write(d)
                        while True:
                            try:
                                pt = tls.read(65536)
                            except ssl.SSLWantReadError:
                                break
                            except ssl.SSLZeroReturnError:
                                return
                            if not pt:
                                return
                            sent["n"] += len(pt)
                            up.sendall(pt)
            except OSError:
                pass
            finally:
                try:
                    up.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def u2c():
            try:
                while True:
                    d = up.recv(65536)
                    if not d:
                        break
                    with lock:
                        tls.write(d)
                        flush()
            except OSError:
                pass
            finally:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        t = threading.Thread(target=u2c, daemon=True)
        t.start()
        c2u()
        t.join()
        up.close()
        log(f"{host}: relay finished")
        if sent["n"] == 0:
            # Client completed the handshake with the relay's key, then closed without a request.
            if self.policy.mark_pin_suspect(host, port):
                log(f"{host}: no request after decoy handshake; switched to tunnel (possible pinning)")
            else:
                log(f"{host}: no request after decoy handshake (possible pinning); no tunnel configured")

    def _untrusted(self, host, port):
        switched = self.policy.mark_untrusted(host, port)
        log(f"{host}:{port} untrusted-cert (the app rejected the bypass certificate"
            + ("; next connections use the tunnel)" if switched else ")"))

    def serve(self, port):
        self.listen_port = port
        servers = []
        for fam, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((addr, port))
                s.listen(256)
                servers.append(s)
            except OSError as e:
                log(f"listen {addr}:{port} skipped: {e}")

        def loop(s):
            while True:
                c, _ = s.accept()
                threading.Thread(target=self.handle, args=(c,), daemon=True).start()

        for s in servers[:-1]:
            threading.Thread(target=loop, args=(s,), daemon=True).start()
        if not servers:
            log(f"could not listen on port {port}; exiting")
            sys.exit(2)
        log(f"listening on port {port} ({len(servers)} sockets)")
        loop(servers[-1])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bypassd-proxy")
    ap.add_argument("--config", default=None)
    ap.add_argument("--state", required=True)
    ap.add_argument("--port", type=int, default=8898)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    Proxy(cfg, args.state).serve(args.port)


if __name__ == "__main__":
    main()
