"""Host-side dialing for split connections.

Inside the namespace every TCP connection is re-originated by pasta, which merges our carefully
spaced writes into fewer segments. A split ClientHello then needs dozens of slow pieces (~1.3 s
per connection). Sockets opened on the host side do not go through pasta: a handful of small
pieces 10 ms apart is enough (~0.07 s).

The launcher (outside the namespace) serves a Unix socket in a private directory. The proxy
(inside) asks it to connect to ip:port and receives the connected socket as a file descriptor.
Pathname Unix sockets are reachable across network namespaces, and the 0700 directory keeps
other users out.
"""
import os
import socket
import threading

ENV = "BYPASSD_HOSTDIAL"
_path = os.environ.get(ENV)


def available():
    return bool(_path)


def set_path(path):
    """Tests and the proxy can point the client side at a server explicitly."""
    global _path
    _path = path


def connect(ip, port, timeout=10):
    """A TCP socket connected to ip:port from the host's network, or OSError."""
    if not _path:
        raise OSError("no host dialer")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as u:
        u.settimeout(timeout + 2)
        u.connect(_path)
        u.sendall(f"{ip} {int(port)}\n".encode())
        msg, fds, _flags, _addr = socket.recv_fds(u, 256, 1)
    if not fds:
        raise OSError(msg.decode(errors="replace").strip() or "host dialer refused")
    s = socket.socket(fileno=fds[0])
    s.settimeout(timeout)
    return s


# ------------------------------------------------------------------ server (runs on the host)

def _handle(conn):
    with conn:
        try:
            conn.settimeout(15)
            line = b""
            while not line.endswith(b"\n") and len(line) < 128:
                d = conn.recv(128)
                if not d:
                    return
                line += d
            ip, port = line.decode().split()
            port = int(port)
            if not 0 < port < 65536:
                raise ValueError("bad port")
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_STREAM)
            try:
                s.settimeout(10)
                s.connect((ip, port))
                socket.send_fds(conn, [b"ok"], [s.fileno()])
            finally:
                s.close()
        except (OSError, ValueError) as e:
            try:
                conn.sendall(f"error {type(e).__name__}: {e}".encode())
            except OSError:
                pass


def serve(path):
    """Start serving on `path` in a background thread. Returns the listening socket (close it to stop)."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(64)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv
