"""Minimal SOCKS5 CONNECT client (RFC 1928, no-auth), used as the tunnel backend.

The tunnel exit is whatever SOCKS5 endpoint the user configures (ssh -D, a VPS,
a Tor client, etc.). bypassd does not ship or choose an exit.
"""
import socket
import struct


class SocksError(OSError):
    pass


def connect(proxy_host, proxy_port, dest_host, dest_port, timeout=15):
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")                 # ver 5, one method: no-auth
        ver, method = s.recv(2)
        if ver != 5 or method != 0:
            raise SocksError(f"socks5 method negotiation failed: {ver}/{method}")
        name = dest_host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", dest_port)
        s.sendall(req)
        head = _recv_exact(s, 4)
        if head[1] != 0:
            raise SocksError(f"socks5 connect to {dest_host}:{dest_port} refused (rep={head[1]})")
        atyp = head[3]
        if atyp == 1:
            _recv_exact(s, 4 + 2)
        elif atyp == 4:
            _recv_exact(s, 16 + 2)
        elif atyp == 3:
            n = _recv_exact(s, 1)[0]
            _recv_exact(s, n + 2)
        s.settimeout(None)
        return s
    except Exception:
        s.close()
        raise


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise SocksError("socks5 connection closed early")
        buf += d
    return buf
